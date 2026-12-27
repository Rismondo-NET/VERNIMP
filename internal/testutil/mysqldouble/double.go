// Package mysqldouble is a small stand-in for the local socket of a MySQL or
// MariaDB server. It speaks enough of the protocol for the agent: the
// handshake, TLS, a sign-in without a password and text queries. It is not a
// database. Statements it does not know get the parse error of the servers.
package mysqldouble

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"
)

// Server is the behaviour of the double. Its fields can change between
// connections; a connection reads them under the lock.
type Server struct {
	mu sync.Mutex
	// Version is what the handshake sends, for example 8.0.36 or
	// 5.5.5-10.11.6-MariaDB.
	Version string
	// Certificate is what TLS presents. Nil means that TLS is not offered.
	Certificate *tls.Certificate
	// Users that sign in without a password. Any other name is refused.
	Users []string
	// AuthSwitch asks the client to change the method once, as MariaDB does
	// for root with mysql_native_password OR unix_socket.
	AuthSwitch bool
	// Variables answer SELECT @@GLOBAL.<name>. A missing one is an unknown
	// system variable, and Null is NULL.
	Variables map[string]string
	// Reload runs for the reload statement of the flavour. It returns the
	// error code it fails with, 0, or Lost to end the connection without an
	// answer. The connection counts as open until it returns.
	Reload func(statement string) int
	// Statements counts what was run, for the test.
	Statements []string
	// Signins counts sign-in attempts by user name.
	Signins map[string]int
	last    uint32
	open    map[uint32]string // the account of each connection
}

const (
	// Null is the value of a variable that is not set.
	Null = "\x00NULL"
	// Lost makes the double end the connection instead of an answer.
	Lost = -1
	// Diagnostic is in every error of the double. Real servers quote paths and
	// configuration there, so no journal may contain it.
	Diagnostic = "synthetic-server-diagnostic"
)

// Open returns how many connections are signed in now.
func (s *Server) Open() int {
	defer s.lock()()
	return len(s.open)
}

func (s *Server) lock() func() { s.mu.Lock(); return s.mu.Unlock }

// Set changes the double under its lock.
func (s *Server) Set(change func(*Server)) {
	defer s.lock()()
	change(s)
}

// Ran returns the statements run so far.
func (s *Server) Ran() []string {
	defer s.lock()()
	return append([]string(nil), s.Statements...)
}

// Serve answers one connection until the client ends it.
func (s *Server) Serve(conn net.Conn) {
	defer conn.Close()
	c := &session{rw: conn}
	unlock := s.lock()
	version, cert, switching := s.Version, s.Certificate, s.AuthSwitch
	s.last++
	id := s.last
	unlock()
	caps := uint32(0x00000200 | 0x00008000 | 0x00080000 | 0x00002000 | 0x00000001)
	if cert != nil {
		caps |= 0x00000800
	}
	greeting := []byte{10}
	greeting = append(append(greeting, version...), 0)
	greeting = binary.LittleEndian.AppendUint32(greeting, id)
	greeting = append(greeting, []byte("abcdefgh")...) // scramble part 1
	greeting = append(greeting, 0)
	greeting = binary.LittleEndian.AppendUint16(greeting, uint16(caps))
	greeting = append(greeting, 45, 2, 0)
	greeting = binary.LittleEndian.AppendUint16(greeting, uint16(caps>>16))
	greeting = append(greeting, 21)
	greeting = append(greeting, make([]byte, 10)...)
	greeting = append(greeting, []byte("ijklmnopqrst\x00")...)
	greeting = append(append(greeting, "caching_sha2_password"...), 0)
	if c.write(greeting) != nil {
		return
	}
	p, err := c.read()
	if err != nil || len(p) < 32 {
		return
	}
	if binary.LittleEndian.Uint32(p)&0x00000800 != 0 {
		if cert == nil {
			return
		}
		t := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS12})
		if t.Handshake() != nil {
			return
		}
		c.rw = t
		if p, err = c.read(); err != nil || len(p) < 32 {
			return
		}
	}
	user, _, _ := bytes.Cut(p[32:], []byte{0})
	name := string(user)
	unlock = s.lock()
	if s.Signins == nil {
		s.Signins = map[string]int{}
	}
	s.Signins[name]++
	allowed := false
	for _, u := range s.Users {
		allowed = allowed || u == name
	}
	if s.open == nil {
		s.open = map[uint32]string{}
	}
	if allowed {
		s.open[id] = name
	}
	unlock()
	defer func() { defer s.lock()(); delete(s.open, id) }()
	if switching {
		if c.write(append(append([]byte{0xfe}, "mysql_native_password\x00"...), "abcdefghijklmnopqrst\x00"...)) != nil {
			return
		}
		if _, err := c.read(); err != nil {
			return
		}
	}
	if !allowed {
		_ = c.fail(1698, "28000", "Access denied for user '"+name+"'@'localhost'")
		return
	}
	if c.ok() != nil {
		return
	}
	for {
		c.seq = 0
		p, err := c.read()
		if err != nil || len(p) == 0 || p[0] == 0x01 {
			return
		}
		if p[0] != 0x03 || s.query(c, id, string(p[1:])) != nil {
			return
		}
	}
}

func (s *Server) query(c *session, id uint32, statement string) error {
	unlock := s.lock()
	s.Statements = append(s.Statements, statement)
	reload, flavour := s.Reload, "mysql"
	if strings.Contains(strings.ToLower(s.Version), "mariadb") {
		flavour = "mariadb"
	}
	var values []string
	unknown := ""
	var connection uint32
	var user string
	if statement == "SELECT CONNECTION_ID()" {
		values = []string{fmt.Sprint(id)}
	} else if _, err := fmt.Sscanf(statement, "SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE ID = %d AND USER = %s", &connection, &user); err == nil {
		// Without the right PROCESS, an account sees only its own connections.
		seen := s.open[connection] != "" && user == "'"+s.open[connection]+"'" && s.open[id] == s.open[connection]
		values = []string{map[bool]string{false: "0", true: "1"}[seen]}
	} else if rest, ok := strings.CutPrefix(statement, "SELECT "); ok {
		for _, item := range strings.Split(rest, ", ") {
			name, ok := strings.CutPrefix(item, "@@GLOBAL.")
			value, known := s.Variables[name]
			if !ok || !known {
				unknown = item
				break
			}
			values = append(values, value)
		}
	}
	unlock()
	switch {
	case strings.HasPrefix(statement, "SELECT "):
		if unknown != "" {
			return c.fail(1193, "HY000", "Unknown system variable '"+unknown+"'")
		}
		return c.rows(values)
	case statement == "ALTER INSTANCE RELOAD TLS" && flavour == "mysql",
		statement == "FLUSH LOCAL SSL" && flavour == "mariadb":
		if reload != nil {
			switch code := reload(statement); code {
			case 0:
			case Lost:
				return errors.New("lost")
			default:
				return c.fail(code, "HY000", "Failed to set up SSL")
			}
		}
		return c.ok()
	}
	return c.fail(1064, "42000", "You have an error in your SQL syntax")
}

type session struct {
	rw  io.ReadWriter
	seq byte
}

func (c *session) read() ([]byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(c.rw, h[:]); err != nil {
		return nil, err
	}
	n := int(h[0]) | int(h[1])<<8 | int(h[2])<<16
	if h[3] != c.seq {
		return nil, errors.New("sequence")
	}
	c.seq++
	p := make([]byte, n)
	_, err := io.ReadFull(c.rw, p)
	return p, err
}

func (c *session) write(p []byte) error {
	out := []byte{byte(len(p)), byte(len(p) >> 8), byte(len(p) >> 16), c.seq}
	c.seq++
	_, err := c.rw.Write(append(out, p...))
	return err
}

func (c *session) ok() error { return c.write([]byte{0x00, 0, 0, 2, 0, 0, 0}) }

func (c *session) fail(code int, state, message string) error {
	p := binary.LittleEndian.AppendUint16([]byte{0xff}, uint16(code))
	return c.write(append(append(append(append(p, '#'), state...), message...), " "+Diagnostic...))
}

func (c *session) rows(values []string) error {
	if err := c.write([]byte{byte(len(values))}); err != nil {
		return err
	}
	for range values {
		if err := c.write([]byte{3, 'd', 'e', 'f', 0, 0, 0, 1, 'v', 0}); err != nil {
			return err
		}
	}
	if err := c.write([]byte{0xfe, 0, 0, 2, 0}); err != nil {
		return err
	}
	var row []byte
	for _, v := range values {
		switch {
		case v == Null:
			row = append(row, 0xfb)
			continue
		case len(v) < 0xfb:
			row = append(row, byte(len(v)))
		default:
			row = binary.LittleEndian.AppendUint16(append(row, 0xfc), uint16(len(v)))
		}
		row = append(row, v...)
	}
	if err := c.write(row); err != nil {
		return err
	}
	return c.write([]byte{0xfe, 0, 0, 2, 0})
}

// Certificate makes a self-signed certificate for name, with a new key.
func Certificate(name string, serial int64) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return sign(name, serial, key)
}

// Renew makes another certificate with the key of c, as a renewal that keeps
// the key does.
func Renew(c *tls.Certificate, serial int64) (*tls.Certificate, error) {
	return sign(c.Leaf.Subject.CommonName, serial, c.PrivateKey.(*ecdsa.PrivateKey))
}

func sign(name string, serial int64, key *ecdsa.PrivateKey) (*tls.Certificate, error) {
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}

// Listen serves connections on a new address of 127.0.0.1 until close is
// called. A pipe has no buffer, and TLS needs one to end a handshake that the
// client refuses, so the double uses a real connection.
func (s *Server) Listen() (addr string, close func(), err error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	return l.Addr().String(), s.ServeAll(l), nil
}

// ServeAll serves every connection of l until close is called.
func (s *Server) ServeAll(l net.Listener) (close func()) {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() { defer wg.Done(); s.Serve(conn) }()
		}
	}()
	return func() { _ = l.Close(); wg.Wait() }
}

// SignedIn returns how often a name tried to sign in.
func (s *Server) SignedIn(name string) int {
	defer s.lock()()
	return s.Signins[name]
}
