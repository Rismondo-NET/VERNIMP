// Package mysqlwire is the small part of the MySQL client protocol that the
// Linux agent needs to load new certificate files into a running MySQL or
// MariaDB server: the handshake, TLS on the connection, a sign-in without a
// password, and text queries.
//
// It never sends a password. The only sign-in it can complete is one that the
// server grants from the operating system user of the local socket (MySQL
// auth_socket, MariaDB unix_socket). The protocol follows
// https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_connection_phase.html
// and
// https://mariadb.com/docs/server/reference/clientserver-protocol/1-connecting/connection.
package mysqlwire

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
)

// Capability flags of the protocol.
const (
	clientLongPassword  = 0x00000001
	clientProtocol41    = 0x00000200
	clientSSL           = 0x00000800
	clientTransactions  = 0x00002000
	clientSecureConn    = 0x00008000
	clientPluginAuth    = 0x00080000
	maxPacket           = 1 << 20 // larger answers are refused
	utf8mb4GeneralCI    = 45
	errAccessDenied     = 1045 // ER_ACCESS_DENIED_ERROR
	errAccessDeniedNoPw = 1698 // ER_ACCESS_DENIED_NO_PASSWORD_ERROR
	errParse            = 1064 // ER_PARSE_ERROR, also for a statement the server does not know
)

// Flavours of the server.
const (
	MySQL   = "mysql"
	MariaDB = "mariadb"
)

var (
	// ErrNoTLS says that the server does not offer TLS on this connection.
	ErrNoTLS = errors.New("the server does not offer TLS on its local socket")
	// ErrSignIn says that the server refused the sign-in without a password.
	ErrSignIn = errors.New("the server refused the sign-in through the local socket")
	// ErrProtocol is an answer that does not follow the protocol.
	ErrProtocol = errors.New("the server answered outside the MySQL protocol")
)

// SignInError is a refused sign-in, with what the handshake said.
type SignInError struct {
	Server Server
	err    error
}

func (e *SignInError) Error() string { return e.err.Error() }
func (e *SignInError) Unwrap() error { return e.err }

// ServerError is an error packet of the server.
type ServerError struct {
	Code    int
	Message string
}

func (e *ServerError) Error() string { return fmt.Sprintf("server error %d: %s", e.Code, e.Message) }

// UnknownStatement reports a statement that the server does not know.
func UnknownStatement(err error) bool {
	var s *ServerError
	return errors.As(err, &s) && s.Code == errParse
}

// Server is what the handshake tells about the server.
type Server struct {
	Version string // as sent, for example 8.0.36-28 or 5.5.5-10.11.6-MariaDB
	Flavour string
	TLS     bool // CLIENT_SSL was offered
}

// Release is the version without the prefix that MariaDB sends for old clients.
func (s Server) Release() string {
	if s.Flavour == MariaDB {
		return strings.TrimPrefix(s.Version, "5.5.5-")
	}
	return s.Version
}

// AtLeast compares the numeric part of the release with major.minor.patch.
func (s Server) AtLeast(major, minor, patch int) bool {
	parts := strings.SplitN(s.Release(), ".", 3)
	if len(parts) < 3 {
		return false
	}
	want := []int{major, minor, patch}
	for i, part := range parts {
		digits := part
		if j := strings.IndexFunc(part, func(r rune) bool { return r < '0' || r > '9' }); j >= 0 {
			digits = part[:j]
		}
		n, err := strconv.Atoi(digits)
		if err != nil {
			return false
		}
		if n != want[i] {
			return n > want[i]
		}
	}
	return true
}

// Reload is the statement that loads the TLS files again and keeps every
// connection, or "" for a release that has none. MySQL 8.0.16:
// https://dev.mysql.com/doc/refman/8.0/en/alter-instance.html. MariaDB 10.4.1:
// https://mariadb.com/docs/server/reference/sql-statements/administrative-sql-statements/flush-commands/flush.
// Without NO ROLLBACK ON ERROR, MySQL keeps the previous context if the new
// files do not work.
func (s Server) Reload() string {
	switch {
	case s.Flavour == MariaDB && s.AtLeast(10, 4, 1):
		return "FLUSH SSL"
	case s.Flavour == MySQL && s.AtLeast(8, 0, 16):
		return "ALTER INSTANCE RELOAD TLS"
	}
	return ""
}

// Conn is a signed-in connection.
type Conn struct {
	raw       net.Conn
	rw        io.ReadWriter
	seq       byte
	server    Server
	presented *x509.Certificate
	stop      func() bool
	signedIn  bool
}

// Open reads the handshake on conn, starts TLS with config if it is not nil,
// and signs in as user without a password. It owns conn and closes it on an
// error. The deadline of ctx applies to every step.
func Open(ctx context.Context, conn net.Conn, user string, config *tls.Config) (*Conn, error) {
	c := &Conn{raw: conn, rw: conn}
	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	}
	c.stop = context.AfterFunc(ctx, func() { _ = conn.Close() })
	if err := c.open(ctx, user, config); err != nil {
		c.stop()
		_ = conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if errors.Is(err, ErrSignIn) {
			return nil, &SignInError{Server: c.server, err: err}
		}
		return nil, err
	}
	return c, nil
}

// Server is what the handshake said.
func (c *Conn) Server() Server { return c.server }

// Presented is the leaf certificate of the TLS handshake, or nil without TLS.
func (c *Conn) Presented() *x509.Certificate { return c.presented }

// Close ends the connection with COM_QUIT.
func (c *Conn) Close() {
	c.stop()
	if c.signedIn {
		c.signedIn, c.seq = false, 0
		_ = c.write([]byte{0x01})
	}
	_ = c.raw.Close()
}

func (c *Conn) open(ctx context.Context, user string, config *tls.Config) error {
	greeting, err := c.read()
	if err != nil {
		return err
	}
	if len(greeting) > 0 && greeting[0] == 0xff {
		return parseError(greeting)
	}
	caps, plugin, err := c.handshake(greeting)
	if err != nil {
		return err
	}
	if caps&clientProtocol41 == 0 || caps&clientSecureConn == 0 {
		return ErrProtocol
	}
	mine := uint32(clientLongPassword | clientProtocol41 | clientTransactions | clientSecureConn)
	if caps&clientPluginAuth != 0 {
		mine |= clientPluginAuth
	}
	if config != nil {
		if !c.server.TLS {
			return ErrNoTLS
		}
		mine |= clientSSL
		if err := c.write(header(mine)); err != nil {
			return err
		}
		t := tls.Client(c.raw, config)
		if err := t.HandshakeContext(ctx); err != nil {
			return err
		}
		if peers := t.ConnectionState().PeerCertificates; len(peers) > 0 {
			c.presented = peers[0]
		}
		c.rw = t
	}
	response := header(mine)
	response = append(append(response, user...), 0, 0) // name, then an empty answer
	if mine&clientPluginAuth != 0 {
		response = append(append(response, plugin...), 0)
	}
	if err := c.write(response); err != nil {
		return err
	}
	return c.signIn()
}

// handshake reads the initial packet of protocol version 10.
func (c *Conn) handshake(p []byte) (caps uint32, plugin string, err error) {
	if len(p) < 1 || p[0] != 10 {
		return 0, "", ErrProtocol
	}
	end := bytes.IndexByte(p[1:], 0)
	if end < 0 {
		return 0, "", ErrProtocol
	}
	c.server.Version = string(p[1 : 1+end])
	c.server.Flavour = MySQL
	if strings.Contains(strings.ToLower(c.server.Version), "mariadb") {
		c.server.Flavour = MariaDB
	}
	rest := p[2+end:]
	// connection id (4), scramble (8), filler (1), lower flags (2)
	if len(rest) < 15 {
		return 0, "", ErrProtocol
	}
	caps = uint32(binary.LittleEndian.Uint16(rest[13:15]))
	rest = rest[15:]
	if len(rest) >= 16 {
		caps |= uint32(binary.LittleEndian.Uint16(rest[3:5])) << 16
		scramble := int(rest[5])
		rest = rest[16:]
		if caps&clientSecureConn != 0 {
			skip := max(13, scramble-8)
			if len(rest) < skip {
				return 0, "", ErrProtocol
			}
			rest = rest[skip:]
		}
		if caps&clientPluginAuth != 0 {
			if end := bytes.IndexByte(rest, 0); end >= 0 {
				plugin = string(rest[:end])
			} else {
				plugin = string(rest)
			}
		}
	}
	c.server.TLS = caps&clientSSL != 0
	return caps, plugin, nil
}

// signIn follows the answers until the server accepts or refuses. A request to
// change the method is answered with an empty answer, which is what a client
// without a password sends. A request for more data, such as a password, ends
// the attempt.
func (c *Conn) signIn() error {
	for range 4 {
		p, err := c.read()
		if err != nil {
			return err
		}
		switch {
		case len(p) == 0:
			return ErrProtocol
		case p[0] == 0x00:
			return nil
		case p[0] == 0xff:
			err := parseError(p)
			var s *ServerError
			if errors.As(err, &s) && (s.Code == errAccessDenied || s.Code == errAccessDeniedNoPw) {
				return fmt.Errorf("%w: %s", ErrSignIn, s.Message)
			}
			return err
		case p[0] == 0xfe:
			if err := c.write(nil); err != nil {
				return err
			}
		case p[0] == 0x01 && len(p) == 2 && p[1] == 0x03:
			// caching_sha2_password: the cache had the answer, OK follows.
		default:
			return ErrSignIn
		}
	}
	return ErrProtocol
}

// Exec runs a statement that returns no rows.
func (c *Conn) Exec(statement string) error {
	rows, err := c.Query(statement)
	if err == nil && rows != nil {
		return ErrProtocol
	}
	return err
}

// Query runs a statement and returns its rows as text. A NULL value is "".
// Rows is nil for a statement without a result set.
func (c *Conn) Query(statement string) ([][]string, error) {
	c.seq = 0
	if err := c.write(append([]byte{0x03}, statement...)); err != nil {
		return nil, err
	}
	p, err := c.read()
	if err != nil {
		return nil, err
	}
	switch {
	case len(p) == 0:
		return nil, ErrProtocol
	case p[0] == 0x00:
		return nil, nil
	case p[0] == 0xff:
		return nil, parseError(p)
	}
	columns, _, ok := lengthEncoded(p)
	if !ok || columns == 0 || columns > 64 {
		return nil, ErrProtocol
	}
	for range columns {
		if _, err := c.read(); err != nil {
			return nil, err
		}
	}
	if p, err := c.read(); err != nil || !eof(p) {
		return nil, errors.Join(ErrProtocol, err)
	}
	rows := [][]string{}
	for len(rows) < 1024 {
		p, err := c.read()
		if err != nil {
			return nil, err
		}
		if eof(p) {
			return rows, nil
		}
		if p[0] == 0xff {
			return nil, parseError(p)
		}
		row := make([]string, 0, columns)
		for range columns {
			if len(p) > 0 && p[0] == 0xfb {
				row, p = append(row, ""), p[1:]
				continue
			}
			n, used, ok := lengthEncoded(p)
			if !ok || uint64(len(p)-used) < n {
				return nil, ErrProtocol
			}
			row, p = append(row, string(p[used:used+int(n)])), p[used+int(n):]
		}
		rows = append(rows, row)
	}
	return nil, ErrProtocol
}

func eof(p []byte) bool { return len(p) > 0 && len(p) < 9 && p[0] == 0xfe }

func header(caps uint32) []byte {
	out := make([]byte, 32)
	binary.LittleEndian.PutUint32(out[0:], caps)
	binary.LittleEndian.PutUint32(out[4:], maxPacket)
	out[8] = utf8mb4GeneralCI
	return out
}

func lengthEncoded(p []byte) (n uint64, used int, ok bool) {
	if len(p) == 0 {
		return 0, 0, false
	}
	switch p[0] {
	case 0xfc:
		if len(p) < 3 {
			return 0, 0, false
		}
		return uint64(binary.LittleEndian.Uint16(p[1:])), 3, true
	case 0xfd:
		if len(p) < 4 {
			return 0, 0, false
		}
		return uint64(p[1]) | uint64(p[2])<<8 | uint64(p[3])<<16, 4, true
	case 0xfe:
		if len(p) < 9 {
			return 0, 0, false
		}
		return binary.LittleEndian.Uint64(p[1:]), 9, true
	case 0xfb, 0xff:
		return 0, 0, false
	}
	return uint64(p[0]), 1, true
}

func parseError(p []byte) error {
	if len(p) < 3 || p[0] != 0xff {
		return ErrProtocol
	}
	code := int(binary.LittleEndian.Uint16(p[1:3]))
	message := p[3:]
	if len(message) >= 6 && message[0] == '#' {
		message = message[6:]
	}
	return &ServerError{Code: code, Message: printable(message)}
}

// printable keeps a message of the server to one plain line.
func printable(b []byte) string {
	text := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, string(b))
	if len(text) > 200 {
		text = text[:200]
	}
	return strings.TrimSpace(text)
}

func (c *Conn) read() ([]byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(c.rw, h[:]); err != nil {
		return nil, err
	}
	n := int(h[0]) | int(h[1])<<8 | int(h[2])<<16
	if n > maxPacket {
		return nil, ErrProtocol
	}
	c.seq = h[3] + 1
	p := make([]byte, n)
	if _, err := io.ReadFull(c.rw, p); err != nil {
		return nil, err
	}
	return p, nil
}

func (c *Conn) write(p []byte) error {
	out := make([]byte, 4, 4+len(p))
	out[0], out[1], out[2], out[3] = byte(len(p)), byte(len(p)>>8), byte(len(p)>>16), c.seq
	c.seq++
	_, err := c.rw.Write(append(out, p...))
	return err
}
