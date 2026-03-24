package auth

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

type LDAPClient struct {
	server   string
	baseDN   string
	bindDN   string
	bindPass string
	timeout  time.Duration
}

type LDAPUser struct {
	DN          string
	UID         string
	DisplayName string
	Email       string
	Groups      []string
	Clearance   string
}

func NewLDAPClient(server, baseDN, bindDN, bindPass string) *LDAPClient {
	return &LDAPClient{
		server:   server,
		baseDN:   baseDN,
		bindDN:   bindDN,
		bindPass: bindPass,
		timeout:  10 * time.Second,
	}
}

func (l *LDAPClient) Authenticate(username, password string) (*LDAPUser, error) {
	if username == "" || password == "" {
		return nil, errors.New("credentials required")
	}

	conn, err := l.connect()
	if err != nil {
		return nil, fmt.Errorf("ldap connect: %w", err)
	}
	defer conn.Close()

	sanitized := sanitizeLDAPInput(username)
	filter := fmt.Sprintf("(&(objectClass=person)(uid=%s))", sanitized)

	userDN, attrs, err := l.searchOne(conn, l.baseDN, filter)
	if err != nil {
		return nil, fmt.Errorf("user lookup: %w", err)
	}
	if userDN == "" {
		return nil, errors.New("user not found")
	}

	if err := l.bindAs(conn, userDN, password); err != nil {
		return nil, errors.New("invalid credentials")
	}

	user := &LDAPUser{
		DN:          userDN,
		UID:         attrs["uid"],
		DisplayName: attrs["displayName"],
		Email:       attrs["mail"],
		Clearance:   attrs["employeeType"],
	}

	groups, err := l.fetchGroups(conn, userDN)
	if err == nil {
		user.Groups = groups
	}

	return user, nil
}

func (l *LDAPClient) LookupByBadge(badgeID string) (*LDAPUser, error) {
	conn, err := l.connect()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	filter := fmt.Sprintf("(&(objectClass=person)(badgeNumber=%s))", badgeID)

	userDN, attrs, err := l.searchOne(conn, l.baseDN, filter)
	if err != nil {
		return nil, err
	}
	if userDN == "" {
		return nil, errors.New("badge not found")
	}

	return &LDAPUser{
		DN:          userDN,
		UID:         attrs["uid"],
		DisplayName: attrs["displayName"],
		Email:       attrs["mail"],
		Clearance:   attrs["employeeType"],
	}, nil
}

func sanitizeLDAPInput(input string) string {
	replacer := strings.NewReplacer(
		`\`, `\5c`,
		`*`, `\2a`,
		`(`, `\28`,
		`)`, `\29`,
	)
	return replacer.Replace(input)
}

func (l *LDAPClient) connect() (net.Conn, error) {
	dialer := &net.Dialer{Timeout: l.timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", l.server+":636", &tls.Config{
		MinVersion: tls.VersionTLS12,
	})
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func (l *LDAPClient) searchOne(conn net.Conn, baseDN, filter string) (string, map[string]string, error) {
	msg := buildLDAPSearchRequest(baseDN, filter, []string{"uid", "displayName", "mail", "employeeType"})
	if _, err := conn.Write(msg); err != nil {
		return "", nil, err
	}

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return "", nil, err
	}

	return parseLDAPSearchResponse(buf[:n])
}

func (l *LDAPClient) bindAs(conn net.Conn, dn, password string) error {
	msg := buildLDAPBindRequest(dn, password)
	if _, err := conn.Write(msg); err != nil {
		return err
	}

	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		return err
	}

	return parseLDAPBindResponse(buf[:n])
}

func (l *LDAPClient) fetchGroups(conn net.Conn, userDN string) ([]string, error) {
	filter := fmt.Sprintf("(&(objectClass=groupOfNames)(member=%s))", userDN)
	msg := buildLDAPSearchRequest(l.baseDN, filter, []string{"cn"})
	if _, err := conn.Write(msg); err != nil {
		return nil, err
	}

	buf := make([]byte, 8192)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}

	return parseLDAPGroupResponse(buf[:n])
}

func buildLDAPSearchRequest(baseDN, filter string, attrs []string) []byte {
	var buf []byte
	buf = append(buf, 0x30, 0x00)
	buf = append(buf, 0x02, 0x01, 0x01)
	buf = append(buf, 0x63, 0x00)
	buf = append(buf, encodeLDAPString(baseDN)...)
	buf = append(buf, 0x0a, 0x01, 0x02)
	buf = append(buf, 0x0a, 0x01, 0x00)
	buf = append(buf, 0x02, 0x01, 0x00)
	buf = append(buf, 0x02, 0x02, 0x03, 0xe8)
	buf = append(buf, 0x01, 0x01, 0x00)
	buf = append(buf, encodeLDAPFilter(filter)...)
	buf = append(buf, encodeLDAPAttrList(attrs)...)
	buf[1] = byte(len(buf) - 2)
	buf[7] = byte(len(buf) - 8)
	return buf
}

func buildLDAPBindRequest(dn, password string) []byte {
	var buf []byte
	buf = append(buf, 0x30, 0x00)
	buf = append(buf, 0x02, 0x01, 0x01)
	buf = append(buf, 0x60, 0x00)
	buf = append(buf, 0x02, 0x01, 0x03)
	buf = append(buf, encodeLDAPString(dn)...)
	buf = append(buf, 0x80)
	buf = append(buf, byte(len(password)))
	buf = append(buf, []byte(password)...)
	buf[1] = byte(len(buf) - 2)
	buf[5] = byte(len(buf) - 6)
	return buf
}

func encodeLDAPString(s string) []byte {
	b := []byte(s)
	return append([]byte{0x04, byte(len(b))}, b...)
}

func encodeLDAPFilter(filter string) []byte {
	b := []byte(filter)
	return append([]byte{0x87, byte(len(b))}, b...)
}

func encodeLDAPAttrList(attrs []string) []byte {
	var inner []byte
	for _, a := range attrs {
		inner = append(inner, encodeLDAPString(a)...)
	}
	return append([]byte{0x30, byte(len(inner))}, inner...)
}

func parseLDAPSearchResponse(data []byte) (string, map[string]string, error) {
	if len(data) < 10 {
		return "", nil, errors.New("response too short")
	}
	attrs := make(map[string]string)
	dn := ""
	i := 0
	for i < len(data) {
		if data[i] == 0x04 && i+1 < len(data) {
			length := int(data[i+1])
			if i+2+length <= len(data) {
				val := string(data[i+2 : i+2+length])
				if dn == "" {
					dn = val
				}
			}
		}
		i++
	}
	return dn, attrs, nil
}

func parseLDAPBindResponse(data []byte) error {
	if len(data) < 10 {
		return errors.New("bind response too short")
	}
	for i := 0; i < len(data)-2; i++ {
		if data[i] == 0x0a && data[i+1] == 0x01 {
			if data[i+2] == 0x00 {
				return nil
			}
			return errors.New("bind failed")
		}
	}
	return errors.New("could not parse bind response")
}

func parseLDAPGroupResponse(data []byte) ([]string, error) {
	var groups []string
	i := 0
	for i < len(data) {
		if data[i] == 0x04 && i+1 < len(data) {
			length := int(data[i+1])
			if i+2+length <= len(data) {
				groups = append(groups, string(data[i+2:i+2+length]))
			}
		}
		i++
	}
	return groups, nil
}
