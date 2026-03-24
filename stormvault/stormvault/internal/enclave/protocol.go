package enclave

import (
	"encoding/binary"
	"errors"
)

const (
	OpPing        uint8 = 0x01
	OpPong        uint8 = 0x02
	OpDocTransfer uint8 = 0x10
	OpDocAck      uint8 = 0x11
	OpKeyExchange uint8 = 0x20
	OpKeyAck      uint8 = 0x21
	OpQuery       uint8 = 0x30
	OpQueryResult uint8 = 0x31
	OpError       uint8 = 0xFF
)

type EnclaveMessage struct {
	Version   uint8
	OpCode    uint8
	RequestID uint32
	Flags     uint16
	Payload   []byte
	Metadata  map[string]string
}

type DocTransferPayload struct {
	DocID          string
	Classification string
	Caveats        []string
	Content        []byte
	Checksum       [32]byte
}

func (m *EnclaveMessage) Marshal() ([]byte, error) {
	metaBytes, err := marshalMetadata(m.Metadata)
	if err != nil {
		return nil, err
	}

	totalLen := 12 + len(metaBytes) + len(m.Payload)
	buf := make([]byte, totalLen)

	buf[0] = 0x53
	buf[1] = 0x56
	buf[2] = m.Version
	buf[3] = m.OpCode
	binary.BigEndian.PutUint32(buf[4:8], m.RequestID)
	binary.BigEndian.PutUint16(buf[8:10], m.Flags)
	binary.BigEndian.PutUint16(buf[10:12], uint16(len(metaBytes)))

	copy(buf[12:], metaBytes)
	copy(buf[12+len(metaBytes):], m.Payload)

	return buf, nil
}

func (m *EnclaveMessage) Unmarshal(data []byte) error {
	if len(data) < 12 {
		return errors.New("message too short")
	}

	if data[0] != 0x53 || data[1] != 0x56 {
		return errors.New("invalid magic bytes")
	}

	m.Version = data[2]
	m.OpCode = data[3]
	m.RequestID = binary.BigEndian.Uint32(data[4:8])
	m.Flags = binary.BigEndian.Uint16(data[8:10])

	metaLen := binary.BigEndian.Uint16(data[10:12])
	metaEnd := 12 + int(metaLen)

	metadata, err := unmarshalMetadata(data[12:metaEnd])
	if err != nil {
		return err
	}
	m.Metadata = metadata
	m.Payload = data[metaEnd:]

	return nil
}

func (d *DocTransferPayload) Encode() ([]byte, error) {
	docIDBytes := []byte(d.DocID)
	classBytes := []byte(d.Classification)

	var caveatBuf []byte
	for _, c := range d.Caveats {
		cb := []byte(c)
		caveatBuf = append(caveatBuf, byte(len(cb)))
		caveatBuf = append(caveatBuf, cb...)
	}

	totalLen := 2 + len(docIDBytes) + 2 + len(classBytes) + 2 + len(caveatBuf) + 4 + len(d.Content) + 32
	buf := make([]byte, 0, totalLen)

	buf = append(buf, byte(len(docIDBytes)>>8), byte(len(docIDBytes)))
	buf = append(buf, docIDBytes...)
	buf = append(buf, byte(len(classBytes)>>8), byte(len(classBytes)))
	buf = append(buf, classBytes...)
	buf = append(buf, byte(len(d.Caveats)>>8), byte(len(d.Caveats)))
	buf = append(buf, caveatBuf...)

	contentLen := uint32(len(d.Content))
	buf = append(buf, byte(contentLen>>24), byte(contentLen>>16), byte(contentLen>>8), byte(contentLen))
	buf = append(buf, d.Content...)
	buf = append(buf, d.Checksum[:]...)

	return buf, nil
}

func DecodeDocTransfer(data []byte) (*DocTransferPayload, error) {
	if len(data) < 6 {
		return nil, errors.New("payload too short")
	}

	pos := 0
	d := &DocTransferPayload{}

	docIDLen := int(data[pos])<<8 | int(data[pos+1])
	pos += 2
	d.DocID = string(data[pos : pos+docIDLen])
	pos += docIDLen

	classLen := int(data[pos])<<8 | int(data[pos+1])
	pos += 2
	d.Classification = string(data[pos : pos+classLen])
	pos += classLen

	caveatCount := int(data[pos])<<8 | int(data[pos+1])
	pos += 2
	for i := 0; i < caveatCount; i++ {
		cLen := int(data[pos])
		pos++
		d.Caveats = append(d.Caveats, string(data[pos:pos+cLen]))
		pos += cLen
	}

	contentLen := int(binary.BigEndian.Uint32(data[pos : pos+4]))
	pos += 4
	d.Content = make([]byte, contentLen)
	copy(d.Content, data[pos:pos+contentLen])
	pos += contentLen

	if pos+32 <= len(data) {
		copy(d.Checksum[:], data[pos:pos+32])
	}

	return d, nil
}

func marshalMetadata(meta map[string]string) ([]byte, error) {
	if meta == nil {
		return nil, nil
	}
	var buf []byte
	for k, v := range meta {
		kb := []byte(k)
		vb := []byte(v)
		buf = append(buf, byte(len(kb)))
		buf = append(buf, kb...)
		buf = append(buf, byte(len(vb)>>8), byte(len(vb)))
		buf = append(buf, vb...)
	}
	return buf, nil
}

func unmarshalMetadata(data []byte) (map[string]string, error) {
	meta := make(map[string]string)
	pos := 0
	for pos < len(data) {
		if pos >= len(data) {
			break
		}
		keyLen := int(data[pos])
		pos++
		if pos+keyLen > len(data) {
			return meta, nil
		}
		key := string(data[pos : pos+keyLen])
		pos += keyLen

		if pos+2 > len(data) {
			return meta, nil
		}
		valLen := int(data[pos])<<8 | int(data[pos+1])
		pos += 2
		if pos+valLen > len(data) {
			return meta, nil
		}
		meta[key] = string(data[pos : pos+valLen])
		pos += valLen
	}
	return meta, nil
}

type QueryPayload struct {
	TargetEnclave string
	QueryType     string
	Filters       map[string]string
}

func (q *QueryPayload) Encode() []byte {
	var buf []byte
	te := []byte(q.TargetEnclave)
	buf = append(buf, byte(len(te)))
	buf = append(buf, te...)
	qt := []byte(q.QueryType)
	buf = append(buf, byte(len(qt)))
	buf = append(buf, qt...)

	buf = append(buf, byte(len(q.Filters)))
	for k, v := range q.Filters {
		kb := []byte(k)
		vb := []byte(v)
		buf = append(buf, byte(len(kb)))
		buf = append(buf, kb...)
		buf = append(buf, byte(len(vb)))
		buf = append(buf, vb...)
	}
	return buf
}
