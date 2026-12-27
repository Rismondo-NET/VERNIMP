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

	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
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

// ServerError is an error packet of the server. Its text is left out on
// purpose: it can quote configuration, and nothing may copy it into a journal.
type ServerError struct{ Code int }

func (e *ServerError) Error() string { return fmt.Sprintf("server error %d", e.Code) }

// Server is what the handshake tells about the server.
type Server struct {
	Version string // as sent, for example 8.0.36-28 or 5.5.5-10.11.6-MariaDB
	Flavour string
	TLS     bool // CLIENT_SSL was offered
}

// Release is the numeric part of the version, such as 10.11.6, or "" if the
// server sent something else. MariaDB sends a prefix for old clients.
func (s Server) Release() string {
	text := s.Version
	if s.Flavour == MariaDB {
		text = strings.TrimPrefix(text, "5.5.5-")
	}
	if i := strings.IndexFunc(text, func(r rune) bool { return r != '.' && (r < '0' || r > '9') }); i >= 0 {
		text = text[:i]
	}
	if len(text) > 20 {
		return ""
	}
	return text
}

// AtLeast compares the numeric part of the release with major.minor.patch.
func (s Server) AtLeast(major, minor, patch int) bool {
	parts := strings.Split(s.Release(), ".")
	if len(parts) < 3 {
		return false
	}
	for i, want := range []int{major, minor, patch} {
		n, err := strconv.Atoi(parts[i])
		if err != nil {
			return false
		}
		if n != want {
			return n > want
		}
	}
	return true
}

// Reload is the statement that loads the TLS files again and keeps every
// connection, or "" for a release that has none. MySQL 8.0.16:
// https://dev.mysql.com/doc/refman/8.0/en/alter-instance.html. MariaDB 10.4.1:
// https://mariadb.com/docs/server/reference/sql-statements/administrative-sql-statements/flush-commands/flush.
// Without NO ROLLBACK ON ERROR, MySQL keeps the previous context if the new
// files do not work. MySQL never writes its statement to the binary log.
// MariaDB does so for every FLUSH without LOCAL, and its replicas would then
// load their files too.
func (s Server) Reload() string {
	switch {
	case s.Flavour == MariaDB && s.AtLeast(10, 4, 1):
		return "FLUSH LOCAL SSL"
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

// Observe reads the handshake on conn and the certificate that the server
// presents. It ends the connection before a sign-in, so it is only for the
// local socket and for a certificate that is not known yet: the caller then
// signs in on a connection that accepts exactly this one.
func Observe(ctx context.Context, conn net.Conn) (Server, *x509.Certificate, error) {
	defer conn.Close()
	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	}
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	c := &Conn{raw: conn, rw: conn}
	if _, _, err := c.greet(); err != nil {
		return c.server, nil, err
	}
	if !c.server.TLS {
		return c.server, nil, ErrNoTLS
	}
	if err := c.write(header(clientLongPassword | clientProtocol41 | clientTransactions | clientSecureConn | clientSSL)); err != nil {
		return c.server, nil, err
	}
	seen, err := netguard.ObserveTLS(ctx, conn, "", nil)
	if err != nil {
		return c.server, nil, err
	}
	if len(seen.Certificates) == 0 {
		return c.server, nil, ErrProtocol
	}
	return c.server, seen.Certificates[0], nil
}

func (c *Conn) greet() (caps uint32, plugin string, err error) {
	greeting, err := c.next()
	if err != nil {
		return 0, "", err
	}
	return c.handshake(greeting)
}

func (c *Conn) open(ctx context.Context, user string, config *tls.Config) error {
	caps, plugin, err := c.greet()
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
	if err := c.signIn(); err != nil {
		return err
	}
	c.signedIn = true
	return nil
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
			return okPacket(p)
		case p[0] == 0xff:
			err := parseError(p)
			var s *ServerError
			if errors.As(err, &s) && (s.Code == errAccessDenied || s.Code == errAccessDeniedNoPw) {
				return ErrSignIn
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

// Exec runs a statement that returns no rows. Only a complete OK packet counts
// as done and only an error packet as refused. After any other error it is not
// known whether the server ran the statement.
func (c *Conn) Exec(statement string) error {
	p, err := c.ask(statement)
	if err != nil {
		return err
	}
	return okPacket(p)
}

// Row runs a query whose result is one row with this number of columns, as
// text. NULL is "".
func (c *Conn) Row(statement string, columns int) ([]string, error) {
	p, err := c.ask(statement)
	if err != nil {
		return nil, err
	}
	if n, used, ok := lengthEncoded(p); !ok || used != len(p) || n != uint64(columns) {
		return nil, ErrProtocol
	}
	for range columns {
		p, err := c.next()
		if err != nil {
			return nil, err
		}
		if !bytes.HasPrefix(p, []byte("\x03def")) { // the catalog of every column
			return nil, ErrProtocol
		}
	}
	if err := c.end(); err != nil {
		return nil, err
	}
	if p, err = c.next(); err != nil {
		return nil, err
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
	if len(p) != 0 {
		return nil, ErrProtocol
	}
	return row, c.end()
}

// ask sends a query and returns the first packet of the answer.
func (c *Conn) ask(statement string) ([]byte, error) {
	c.seq = 0
	if err := c.write(append([]byte{0x03}, statement...)); err != nil {
		return nil, err
	}
	return c.next()
}

// next reads a packet that must have contents and turns an error packet into
// an error.
func (c *Conn) next() ([]byte, error) {
	p, err := c.read()
	if err != nil {
		return nil, err
	}
	if len(p) == 0 {
		return nil, ErrProtocol
	}
	if p[0] == 0xff {
		return nil, parseError(p)
	}
	return p, nil
}

// end reads the packet that ends the columns or the rows: a marker, the
// warnings and the status.
func (c *Conn) end() error {
	p, err := c.next()
	if err == nil && (len(p) != 5 || p[0] != 0xfe || moreResults(p[3:])) {
		return ErrProtocol
	}
	return err
}

// okPacket checks a whole OK packet: the marker, two numbers, the status and
// the warnings. A text can follow.
func okPacket(p []byte) error {
	if len(p) == 0 || p[0] != 0x00 {
		return ErrProtocol
	}
	p = p[1:]
	for range 2 {
		_, used, ok := lengthEncoded(p)
		if !ok {
			return ErrProtocol
		}
		p = p[used:]
	}
	if len(p) < 4 || moreResults(p) {
		return ErrProtocol
	}
	return nil
}

// moreResults reads the status flag that announces another answer. The agent
// never asks for two.
func moreResults(status []byte) bool { return binary.LittleEndian.Uint16(status)&0x0008 != 0 }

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
	return &ServerError{Code: int(binary.LittleEndian.Uint16(p[1:3]))}
}

func (c *Conn) read() ([]byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(c.rw, h[:]); err != nil {
		return nil, err
	}
	n := int(h[0]) | int(h[1])<<8 | int(h[2])<<16
	if n > maxPacket || h[3] != c.seq {
		return nil, ErrProtocol
	}
	c.seq++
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
