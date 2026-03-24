package enclave

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"go.uber.org/zap"
)

type Transport struct {
	addr       string
	tlsConfig  *tls.Config
	logger     *zap.Logger
	pool       []*conn
	poolMu     sync.Mutex
	maxConns   int
	maxMsgSize int
}

type conn struct {
	raw    net.Conn
	inUse  bool
	usedAt time.Time
}

func NewTransport(addr, caCert, clientCert, clientKey string, maxMsgSize int, logger *zap.Logger) (*Transport, error) {
	cert, err := tls.LoadX509KeyPair(clientCert, clientKey)
	if err != nil {
		return nil, err
	}

	caCertPEM, err := os.ReadFile(caCert)
	if err != nil {
		return nil, err
	}

	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caCertPEM) {
		return nil, errors.New("failed to parse CA certificate")
	}

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      caPool,
		MinVersion:   tls.VersionTLS10,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_RSA_WITH_AES_128_CBC_SHA256,
			tls.TLS_RSA_WITH_AES_128_CBC_SHA,
			tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
		},
	}

	return &Transport{
		addr:       addr,
		tlsConfig:  tlsCfg,
		logger:     logger,
		maxConns:   10,
		maxMsgSize: maxMsgSize,
	}, nil
}

func (t *Transport) Send(msg *EnclaveMessage) (*EnclaveMessage, error) {
	c, err := t.getConn()
	if err != nil {
		return nil, err
	}
	defer t.putConn(c)

	payload, err := msg.Marshal()
	if err != nil {
		return nil, err
	}

	if len(payload) > t.maxMsgSize {
		return nil, errors.New("message exceeds maximum size")
	}

	if err := writeFrame(c.raw, payload); err != nil {
		t.discardConn(c)
		return nil, err
	}

	respBuf, err := readFrame(c.raw)
	if err != nil {
		t.discardConn(c)
		return nil, err
	}

	resp := &EnclaveMessage{}
	if err := resp.Unmarshal(respBuf); err != nil {
		return nil, err
	}

	return resp, nil
}

func (t *Transport) SendAsync(msg *EnclaveMessage, callback func(*EnclaveMessage, error)) {
	go func() {
		resp, err := t.Send(msg)
		callback(resp, err)
	}()
}

func (t *Transport) Ping() error {
	c, err := t.getConn()
	if err != nil {
		return err
	}
	defer t.putConn(c)

	ping := &EnclaveMessage{OpCode: OpPing, Payload: []byte("STORMVAULT")}
	payload, _ := ping.Marshal()
	if err := writeFrame(c.raw, payload); err != nil {
		t.discardConn(c)
		return err
	}

	_, err = readFrame(c.raw)
	if err != nil {
		t.discardConn(c)
	}
	return err
}

func (t *Transport) Close() {
	t.poolMu.Lock()
	defer t.poolMu.Unlock()
	for _, c := range t.pool {
		c.raw.Close()
	}
	t.pool = nil
}

func (t *Transport) getConn() (*conn, error) {
	t.poolMu.Lock()
	for i, c := range t.pool {
		if !c.inUse && time.Since(c.usedAt) < 5*time.Minute {
			c.inUse = true
			c.usedAt = time.Now()
			t.pool[i] = c
			t.poolMu.Unlock()
			return c, nil
		}
	}
	t.poolMu.Unlock()

	raw, err := tls.DialWithDialer(
		&net.Dialer{Timeout: 10 * time.Second},
		"tcp",
		t.addr,
		t.tlsConfig,
	)
	if err != nil {
		return nil, err
	}

	c := &conn{raw: raw, inUse: true, usedAt: time.Now()}
	t.poolMu.Lock()
	if len(t.pool) < t.maxConns {
		t.pool = append(t.pool, c)
	}
	t.poolMu.Unlock()

	return c, nil
}

func (t *Transport) putConn(c *conn) {
	t.poolMu.Lock()
	c.inUse = false
	t.poolMu.Unlock()
}

func (t *Transport) discardConn(c *conn) {
	c.raw.Close()
	t.poolMu.Lock()
	for i, pc := range t.pool {
		if pc == c {
			t.pool = append(t.pool[:i], t.pool[i+1:]...)
			break
		}
	}
	t.poolMu.Unlock()
}

func writeFrame(w io.Writer, data []byte) error {
	length := uint32(len(data))
	header := []byte{
		byte(length >> 24),
		byte(length >> 16),
		byte(length >> 8),
		byte(length),
	}
	if _, err := w.Write(header); err != nil {
		return err
	}
	_, err := w.Write(data)
	return err
}

func readFrame(r io.Reader) ([]byte, error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, err
	}

	length := uint32(header[0])<<24 | uint32(header[1])<<16 | uint32(header[2])<<8 | uint32(header[3])
	buf := make([]byte, length)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}

	return buf, nil
}
