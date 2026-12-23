package tlsprobe

import (
	"bufio"
	"errors"
	"io"
	"net"
	"strings"
)

// A preface sends only the fixed bytes that lead to TLS. It never signs in.
// Errors name the protocol and never repeat what the peer sent.
type preface struct {
	name  string
	start func(io.ReadWriter) error
	wrap  func(net.Conn) net.Conn // carries the TLS records after start, if set
	// endsWithoutClient is set for a service that ends the handshake if the
	// caller has no certificate. Only then does an ended handshake count, and
	// only after the server has proved its key.
	endsWithoutClient bool
}

func prefaceFor(protocol string) (p preface, ok bool) {
	switch protocol {
	case "":
		return preface{}, true
	case "smtp_starttls":
		return preface{name: "SMTP STARTTLS", start: smtpStartTLS}, true
	case "postgresql_starttls":
		return preface{name: "the PostgreSQL TLS request", start: postgresqlTLS}, true
	case "ftp_starttls":
		return preface{name: "FTP AUTH TLS", start: ftpAuthTLS}, true
	case "tds":
		return preface{name: "the SQL Server pre-login", start: tdsTLS, wrap: wrapTDS}, true
	case "zabbix_tls":
		return preface{name: "Zabbix TLS", endsWithoutClient: true}, true
	}
	return preface{}, false
}

// postgresqlTLS sends the SSLRequest message: its length and its code.
// The server answers with one byte, S or N.
func postgresqlTLS(conn io.ReadWriter) error {
	if _, err := io.WriteString(conn, "\x00\x00\x00\x08\x04\xd2\x16\x2f"); err != nil {
		return errors.New("PostgreSQL TLS request failed")
	}
	var answer [1]byte
	if _, err := io.ReadFull(conn, answer[:]); err != nil || answer[0] != 'S' {
		return errors.New("PostgreSQL did not accept TLS")
	}
	return nil
}

func ftpAuthTLS(conn io.ReadWriter) error {
	r := bufio.NewReaderSize(conn, 512)
	if !ftpReply(r, "220") || r.Buffered() != 0 {
		return errors.New("FTP greeting failed")
	}
	if _, err := io.WriteString(conn, "AUTH TLS\r\n"); err != nil || !ftpReply(r, "234") || r.Buffered() != 0 {
		return errors.New("FTP did not accept AUTH TLS")
	}
	return nil
}

// ftpReply reads one reply of at most 32 lines of 512 octets. The lines
// between the first and the last need no code (RFC 959, section 4.2).
func ftpReply(r *bufio.Reader, code string) bool {
	for i := range 32 {
		raw, err := r.ReadSlice('\n')
		if err != nil {
			return false
		}
		line, ok := strings.CutSuffix(string(raw), "\r\n")
		if !ok {
			return false
		}
		if line == code || strings.HasPrefix(line, code+" ") {
			return true
		}
		if i == 0 && !strings.HasPrefix(line, code+"-") {
			return false
		}
	}
	return false
}
