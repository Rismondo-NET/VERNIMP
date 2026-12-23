package tlsprobe

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
)

// SQL Server negotiates TLS inside its own protocol (MS-TDS 2.2.6.5): one
// pre-login message asks for encryption, and the TLS handshake then travels in
// further pre-login packets. The probe ends after the handshake, before a login.
const (
	tdsHeader   = 8
	tdsPrelogin = 0x12
	tdsReply    = 0x04
	tdsLast     = 0x01
	tdsPacket   = 4096
)

var errTDS = errors.New("SQL Server did not accept a TLS request. An instance that requires strict encryption answers only direct TLS")

func tdsTLS(conn io.ReadWriter) error {
	// Options VERSION (0) and ENCRYPTION (1) with their offsets and lengths,
	// the end mark, the version 0.0.0.0 and "encryption on" (1).
	request := []byte{0, 0, 11, 0, 6, 1, 0, 17, 0, 1, 0xff, 0, 0, 0, 0, 0, 0, 1}
	wrapped := &tdsConn{raw: conn}
	if _, err := wrapped.Write(request); err != nil {
		return errTDS
	}
	answer, err := wrapped.message()
	if err != nil {
		return errTDS
	}
	for at := 0; at+5 <= len(answer) && answer[at] != 0xff; at += 5 {
		offset, size := int(binary.BigEndian.Uint16(answer[at+1:])), int(binary.BigEndian.Uint16(answer[at+3:]))
		if answer[at] != 1 {
			continue
		}
		// 1: on, 3: required. 0 and 2 leave the connection without TLS.
		if size == 1 && offset < len(answer) && (answer[offset] == 1 || answer[offset] == 3) {
			return nil
		}
		return errTDS
	}
	return errTDS
}

// tdsConn carries TLS records in pre-login packets.
type tdsConn struct {
	net.Conn
	raw  io.ReadWriter
	left int  // unread bytes of the current packet
	last bool // the current packet ends its message
}

func wrapTDS(conn net.Conn) net.Conn { return &tdsConn{Conn: conn, raw: conn} }

func (c *tdsConn) Write(b []byte) (int, error) {
	written := 0
	for {
		part := b[written:min(len(b), written+tdsPacket-tdsHeader)]
		packet := make([]byte, tdsHeader, tdsHeader+len(part))
		packet[0] = tdsPrelogin
		if written+len(part) == len(b) {
			packet[1] = tdsLast
		}
		binary.BigEndian.PutUint16(packet[2:], uint16(tdsHeader+len(part)))
		if _, err := c.raw.Write(append(packet, part...)); err != nil {
			return written, err
		}
		if written += len(part); written == len(b) {
			return written, nil
		}
	}
}

func (c *tdsConn) next() error {
	var header [tdsHeader]byte
	if _, err := io.ReadFull(c.raw, header[:]); err != nil {
		return err
	}
	size := int(binary.BigEndian.Uint16(header[2:]))
	if (header[0] != tdsPrelogin && header[0] != tdsReply) || size <= tdsHeader || size > 8*tdsPacket {
		return errTDS
	}
	c.left, c.last = size-tdsHeader, header[1]&tdsLast != 0
	return nil
}

func (c *tdsConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	if c.left == 0 {
		if err := c.next(); err != nil {
			return 0, err
		}
	}
	n, err := c.raw.Read(b[:min(len(b), c.left)])
	c.left -= n
	return n, err
}

// message reads one short message whole.
func (c *tdsConn) message() ([]byte, error) {
	var out []byte
	for !c.last {
		if err := c.next(); err != nil {
			return nil, err
		}
		if len(out)+c.left > tdsPacket {
			return nil, errTDS
		}
		part := make([]byte, c.left)
		if _, err := io.ReadFull(c.raw, part); err != nil {
			return nil, err
		}
		out, c.left = append(out, part...), 0
	}
	return out, nil
}
