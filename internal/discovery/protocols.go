package discovery

import (
	"bufio"
	stdasn1 "encoding/asn1"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"

	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/cryptobyte/asn1"
)

// Each negotiator can send only the fixed preface needed to reach TLS.
// Direct TLS and LDAPS require no preface.
var negotiators = map[string]func(io.Writer, *bufio.Reader) error{
	"tls":                 nil,
	"ldaps":               nil,
	"smtp_starttls":       smtpStartTLS,
	"imap_starttls":       imapStartTLS,
	"pop3_starttls":       popStartTLS,
	"ftp_starttls":        ftpStartTLS,
	"ldap_starttls":       ldapStartTLS,
	"postgresql_starttls": postgresqlStartTLS,
	"xmpp_starttls":       nil, // requires the TLS name as the XMPP stream destination
	"rdp":                 rdpTLS,
}

var errNegotiation = errors.New("TLS negotiation refused")
var errLDAPEncoding = errors.New("LDAP response encoding is unsupported")

func negotiate(raw net.Conn, protocol string) error {
	return negotiateForName(raw, protocol, "")
}

func negotiateForName(raw net.Conn, protocol, name string) error {
	preface, ok := negotiators[protocol]
	if !ok {
		return errNegotiation
	}
	if preface == nil && protocol != "xmpp_starttls" {
		return nil
	}
	r := bufio.NewReaderSize(raw, 4096)
	var err error
	if protocol == "xmpp_starttls" {
		err = xmppStartTLS(raw, r, name)
	} else {
		err = preface(raw, r)
	}
	if err != nil {
		return err
	}
	// Each successful preface is followed by a client hello, so the peer
	// cannot already have sent more data.
	if r.Buffered() != 0 {
		return errNegotiation
	}
	return nil
}

func readLine(r *bufio.Reader) (string, error) {
	b, err := r.ReadSlice('\n')
	if err != nil {
		return "", err
	}
	line, ok := strings.CutSuffix(string(b), "\r\n")
	if !ok {
		return "", errNegotiation
	}
	return line, nil
}

func numberReply(r *bufio.Reader, code string, ftp bool) error {
	line, err := readLine(r)
	if err != nil {
		return err
	}
	if line == code || strings.HasPrefix(line, code+" ") {
		return nil
	}
	if !strings.HasPrefix(line, code+"-") {
		return errNegotiation
	}
	for range 31 {
		line, err = readLine(r)
		if err != nil {
			return err
		}
		if line == code || strings.HasPrefix(line, code+" ") {
			return nil
		}
		if !ftp && !strings.HasPrefix(line, code+"-") {
			return errNegotiation
		}
	}
	return errNegotiation
}

func send(w io.Writer, line string) error {
	_, err := io.WriteString(w, line)
	return err
}

func smtpStartTLS(w io.Writer, r *bufio.Reader) error {
	if err := numberReply(r, "220", false); err != nil {
		return err
	}
	if err := send(w, "EHLO vernimp.invalid\r\n"); err != nil {
		return err
	}
	if err := numberReply(r, "250", false); err != nil {
		return err
	}
	if err := send(w, "STARTTLS\r\n"); err != nil {
		return err
	}
	return numberReply(r, "220", false)
}

func ftpStartTLS(w io.Writer, r *bufio.Reader) error {
	if err := numberReply(r, "220", true); err != nil {
		return err
	}
	if err := send(w, "AUTH TLS\r\n"); err != nil {
		return err
	}
	return numberReply(r, "234", true)
}

func expectStatus(line, status string) bool {
	if len(line) < len(status) || !strings.EqualFold(line[:len(status)], status) {
		return false
	}
	return len(line) == len(status) || line[len(status)] == ' '
}

func imapStartTLS(w io.Writer, r *bufio.Reader) error {
	line, err := readLine(r)
	if err != nil {
		return err
	}
	if !expectStatus(line, "* OK") {
		return errNegotiation
	}
	if err := send(w, "a001 STARTTLS\r\n"); err != nil {
		return err
	}
	for range 32 {
		line, err := readLine(r)
		if err != nil {
			return err
		}
		if expectStatus(line, "a001 OK") {
			return nil
		}
		if !strings.HasPrefix(line, "* ") || expectStatus(line, "* BYE") {
			return errNegotiation
		}
	}
	return errNegotiation
}

func popStartTLS(w io.Writer, r *bufio.Reader) error {
	readOK := func() error {
		line, err := readLine(r)
		if err != nil {
			return err
		}
		if !expectStatus(line, "+OK") {
			return errNegotiation
		}
		return nil
	}
	if err := readOK(); err != nil {
		return err
	}
	if err := send(w, "STLS\r\n"); err != nil {
		return err
	}
	return readOK()
}

const (
	ldapStartTLSOID = "1.3.6.1.4.1.1466.20037"
	ldapApplication = asn1.Tag(0x40)
)

var ldapRequest = (ldapApplication | 23).Constructed()

func ldapStartTLS(w io.Writer, r *bufio.Reader) error {
	b := cryptobyte.NewBuilder(nil)
	b.AddASN1(asn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1Int64(1)
		b.AddASN1(ldapRequest, func(b *cryptobyte.Builder) {
			b.AddASN1(asn1.Tag(0).ContextSpecific(), func(b *cryptobyte.Builder) {
				b.AddBytes([]byte(ldapStartTLSOID))
			})
		})
	})
	request, err := b.Bytes()
	if err != nil {
		return err
	}
	if _, err := w.Write(request); err != nil {
		return err
	}
	// Let the ASN.1 library frame the response. Bound the total bytes even
	// when the peer sends a partial or malformed message.
	for n := 2; n <= r.Size(); n++ {
		prefix, err := r.Peek(n)
		if err != nil {
			return err
		}
		var frame stdasn1.RawValue
		rest, err := stdasn1.Unmarshal(prefix, &frame)
		if err != nil {
			if unsupportedLDAPEncoding(err) {
				return errLDAPEncoding
			}
			continue
		}
		if len(rest) != 0 {
			return errNegotiation
		}
		if err := ldapUpgradeAccepted(frame.FullBytes); err != nil {
			return err
		}
		_, err = r.Discard(n)
		return err
	}
	return errNegotiation
}

func unsupportedLDAPEncoding(err error) bool {
	var structure stdasn1.StructuralError
	if errors.As(err, &structure) {
		return structure.Msg == "non-minimal length" || structure.Msg == "superfluous leading zeros in length"
	}
	var syntax stdasn1.SyntaxError
	return errors.As(err, &syntax) && syntax.Msg == "indefinite length found (not DER)"
}

func ldapUpgradeAccepted(raw []byte) error {
	var msg struct {
		ID       int
		Response stdasn1.RawValue
	}
	if _, err := stdasn1.Unmarshal(raw, &msg); err != nil {
		if unsupportedLDAPEncoding(err) {
			return errLDAPEncoding
		}
		return errNegotiation
	}
	if msg.ID != 1 || msg.Response.Class != stdasn1.ClassApplication || msg.Response.Tag != 24 || !msg.Response.IsCompound {
		return errNegotiation
	}
	var result struct {
		Code       stdasn1.Enumerated
		MatchedDN  []byte
		Diagnostic []byte
	}
	if _, err := stdasn1.UnmarshalWithParams(msg.Response.FullBytes, &result, "application,tag:24"); err != nil {
		if unsupportedLDAPEncoding(err) {
			return errLDAPEncoding
		}
		return errNegotiation
	}
	if result.Code != 0 {
		return errNegotiation
	}
	return nil
}

func rdpTLS(w io.Writer, r *bufio.Reader) error {
	// TPKT and X.224 Connection Request, with RDP Negotiation Request
	// advertising TLS, CredSSP and CredSSP with Early User Authorization.
	// The exchange ends at TLS, before CredSSP or an RDP session starts.
	const request = "\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x0b\x00\x00\x00"
	if err := send(w, request); err != nil {
		return err
	}
	var response [len(request)]byte
	if _, err := io.ReadFull(r, response[:4]); err != nil {
		return err
	}
	if response[0] != 3 || response[1] != 0 || binary.BigEndian.Uint16(response[2:4]) != uint16(len(response)) {
		return errNegotiation
	}
	if _, err := io.ReadFull(r, response[4:]); err != nil {
		return err
	}
	if response[4] != 14 || response[5] != 0xd0 || response[11] != 2 || binary.LittleEndian.Uint16(response[13:15]) != 8 {
		return errNegotiation
	}
	switch binary.LittleEndian.Uint32(response[15:]) {
	case 1, 2, 8:
		return nil
	default:
		return errNegotiation
	}
}
