package tlsprobe

import (
	"crypto/tls"
	"io"
	"net"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

const (
	tdsRequest   = "\x12\x01\x00\x1a\x00\x00\x00\x00" + "\x00\x00\x0b\x00\x06\x01\x00\x11\x00\x01\xff" + "\x00\x00\x00\x00\x00\x00\x01"
	tdsReplyHead = "\x04\x01\x00\x1a\x00\x00\x01\x00" + "\x00\x00\x0b\x00\x06\x01\x00\x11\x00\x01\xff" + "\x10\x00\x03\xe8\x00\x00"
	tdsEncryptOn = tdsReplyHead + "\x01"
)

const sslRequest = "\x00\x00\x00\x08\x04\xd2\x16\x2f"

func TestProtocolPrefaces(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, protocol string
		replies        []string
		sent           string
		ok             bool
	}{
		{"postgresql accepts", "postgresql_starttls", []string{"S"}, sslRequest, true},
		{"postgresql without TLS", "postgresql_starttls", []string{"N"}, sslRequest, false},
		{"postgresql error message", "postgresql_starttls", []string{"E private detail"}, sslRequest, false},
		{"postgresql closes", "postgresql_starttls", nil, sslRequest, false},
		{"sql server accepts", "tds", []string{tdsEncryptOn}, tdsRequest, true},
		{"sql server requires", "tds", []string{tdsReplyHead + "\x03"}, tdsRequest, true},
		{"sql server without TLS", "tds", []string{tdsReplyHead + "\x02"}, tdsRequest, false},
		{"sql server login only", "tds", []string{tdsReplyHead + "\x00"}, tdsRequest, false},
		{"sql server cut short", "tds", []string{tdsEncryptOn[:20]}, tdsRequest, false},
		{"sql server offset outside", "tds", []string{"\x04\x01\x00\x0e\x00\x00\x01\x00\x01\x00\x40\x00\x01\xff"}, tdsRequest, false},
		{"sql server empty packet", "tds", []string{"\x04\x01\x00\x08\x00\x00\x01\x00"}, tdsRequest, false},
		{"sql server another protocol", "tds", []string{"HTTP/1.1 400 private detail\r\n\r\n"}, tdsRequest, false},
		{"sql server closes", "tds", nil, tdsRequest, false},
		{"ftp accepts", "ftp_starttls", []string{"220 ready\r\n", "234 go\r\n"}, "AUTH TLS\r\n", true},
		{"ftp long greeting", "ftp_starttls", []string{"220-hello\r\n welcome\r\n220 ready\r\n", "234\r\n"}, "AUTH TLS\r\n", true},
		{"ftp refuses", "ftp_starttls", []string{"220 ready\r\n", "530 private detail\r\n"}, "AUTH TLS\r\n", false},
		{"ftp busy", "ftp_starttls", []string{"421 private detail\r\n"}, "", false},
		{"ftp bare newline", "ftp_starttls", []string{"220 ready\n"}, "", false},
		{"ftp endless greeting", "ftp_starttls", []string{"220-hello\r\n" + strings.Repeat("more\r\n", 40) + "220 ready\r\n"}, "", false},
		{"ftp long line", "ftp_starttls", []string{"220 " + strings.Repeat("x", 600) + "\r\n"}, "", false},
		{"ftp data after the greeting", "ftp_starttls", []string{"220 ready\r\n234 go\r\n"}, "", false},
		{"ftp plaintext after the upgrade", "ftp_starttls", []string{"220 ready\r\n", "234 go\r\n530 private detail\r\n"}, "AUTH TLS\r\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, ok := prefaceFor(tc.protocol)
			if !ok || p.start == nil {
				t.Fatal("no preface")
			}
			s := &smtpScript{replies: tc.replies}
			err := p.start(s)
			if (err == nil) != tc.ok || s.sent.String() != tc.sent || err != nil && strings.Contains(err.Error(), "private detail") {
				t.Fatalf("sent %q, err %v", s.sent.String(), err)
			}
		})
	}
	if _, ok := prefaceFor("mysql_starttls"); ok {
		t.Fatal("an unknown protocol must be refused")
	}
}

// The certificate comes from the TLS connection that follows the preface, on
// a loopback listener that speaks the protocol.
func TestProbeObservesTheCertificateAfterThePreface(t *testing.T) {
	t.Parallel()
	source := httptest.NewTLSServer(nil)
	defer source.Close()
	leaf := source.Certificate()
	for protocol, steps := range map[string][][2]string{
		"postgresql_starttls": {{"", sslRequest}, {"S", ""}},
		"ftp_starttls":        {{"220 ready\r\n", "AUTH TLS\r\n"}, {"234 go\r\n", ""}},
		"tds":                 {{"", tdsRequest}, {tdsEncryptOn, ""}},
	} {
		t.Run(protocol, func(t *testing.T) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			served := make(chan error, 1)
			go func() {
				served <- func() error {
					conn, err := l.Accept()
					if err != nil {
						return err
					}
					defer conn.Close()
					for _, step := range steps {
						if _, err := io.WriteString(conn, step[0]); err != nil {
							return err
						}
						if _, err := io.ReadFull(conn, make([]byte, len(step[1]))); err != nil {
							return err
						}
					}
					if protocol == "tds" {
						conn = wrapTDS(conn) // the same framing in both directions
					}
					return tls.Server(conn, &tls.Config{Certificates: source.TLS.Certificates}).HandshakeContext(t.Context())
				}()
			}()
			p := Prober{Now: clock.Real().Now}
			got := p.Probe(t.Context(), (&netguard.Guard{}).Dialer(netguard.Policy{AllowLoopback: true}), Request{Host: "127.0.0.1",
				Port: l.Addr().(*net.TCPAddr).Port, Protocol: protocol, SNI: "example.com", Expected: pki.Fingerprint(leaf)})
			if got.Error != "" || !got.FingerprintMatch || !got.NameMatch {
				t.Fatalf("%+v", got)
			}
			if err := <-served; err != nil {
				t.Fatal(err)
			}
		})
	}
}
