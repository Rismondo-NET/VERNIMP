package tlsprobe

import (
	"bufio"
	"context"
	"crypto/x509"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/notifydouble"
)

type smtpScript struct {
	replies []string
	sent    strings.Builder
}

func (s *smtpScript) Write(p []byte) (int, error) { return s.sent.Write(p) }
func (s *smtpScript) Read(p []byte) (int, error) {
	if len(s.replies) == 0 {
		return 0, io.EOF
	}
	n := copy(p, s.replies[0])
	s.replies[0] = s.replies[0][n:]
	if s.replies[0] == "" {
		s.replies = s.replies[1:]
	}
	return n, nil
}

func TestSMTPBoundedDialogue(t *testing.T) {
	t.Parallel()
	const greeting = "220-welcome\r\n220 example.test\r\n"
	const offer = "250-example.test\r\n250-sTarTtLs\r\n250 SIZE 42\r\n"
	const ready = "220 go ahead\r\n"
	const ehlo = "EHLO vernimp.invalid\r\n"
	const both = ehlo + "STARTTLS\r\n"
	for _, tc := range []struct {
		name, greeting, offer, ready, sent string
		ok                                 bool
	}{
		{"multiline", greeting, offer, ready, both, true},
		{"limit", "220 " + strings.Repeat("x", 506) + "\r\n", offer, ready, both, true},
		{"overlong", "220 " + strings.Repeat("x", 507) + "\r\n", offer, ready, "", false},
		{"bare LF", "220 hello\n", offer, ready, "", false},
		{"invalid separator", "220Xhello\r\n", offer, ready, "", false},
		{"refused", "421 private detail\r\n", offer, ready, "", false},
		{"mixed codes", "220-hi\r\n250 ok\r\n", offer, ready, "", false},
		{"early reply", greeting + offer, offer, ready, "", false},
		{"no extension", greeting, "250 STARTTLS\r\n", ready, ehlo, false},
		{"unrelated text", greeting, "250-server\r\n250 XSTARTTLS\r\n", ready, ehlo, false},
		{"arguments", greeting, "250-server\r\n250 STARTTLS unsafe\r\n", ready, ehlo, false},
		{"duplicate", greeting, "250-server\r\n250-STARTTLS\r\n250 STARTTLS\r\n", ready, ehlo, false},
		{"control", greeting, "250-server\x00\r\n250 STARTTLS\r\n", ready, ehlo, false},
		{"unterminated", greeting, "250-server\r\n250-STARTTLS\r\n", "", ehlo, false},
		{"too many", greeting, strings.Repeat("250-extension\r\n", 32) + "250 STARTTLS\r\n", ready, ehlo, false},
		{"premature upgrade", greeting, offer + ready, ready, ehlo, false},
		{"declined", greeting, offer, "454 private detail\r\n", both, false},
		{"extra plaintext", greeting, offer, ready + "private detail", both, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &smtpScript{replies: []string{tc.greeting, tc.offer, tc.ready}}
			err := smtpStartTLS(s)
			if (err == nil) != tc.ok || s.sent.String() != tc.sent || err != nil && strings.Contains(err.Error(), "private detail") {
				t.Fatalf("sent %q, err %v", s.sent.String(), err)
			}
		})
	}
}

func TestSMTPProbeObservesOnlyAfterTLS(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	clk := clock.NewFake(time.Unix(1700000000, 0))
	server := notifydouble.StartSMTP(t, clk.Now(), notifydouble.SMTPOptions{Mode: "starttls"})
	certs, err := pki.ParseCertificatesPEM([]byte(server.Roots))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(certs[0])
	p := Prober{Now: clk.Now}
	g := &netguard.Guard{}
	d := g.Dialer(netguard.Policy{AllowLoopback: true})
	r := Request{Host: server.Host, Port: server.Port, Protocol: "smtp_starttls", Expected: pki.Fingerprint(certs[0]), Roots: roots}
	if got := p.Probe(ctx, g.Dialer(netguard.Policy{}), r); got.Error == "" || got.FingerprintMatch {
		t.Fatal("address policy bypassed")
	}
	if got := p.Probe(ctx, d, r); got.Error != "" || !got.FingerprintMatch || !got.NameMatch || got.ChainResult != ChainOK {
		t.Fatalf("expected live leaf: %+v", got)
	}
	r.SNI, r.Roots = "other.example.test", x509.NewCertPool()
	if got := p.Probe(ctx, d, r); !got.FingerprintMatch || got.NameMatch || got.ChainResult != ChainUntrusted {
		t.Fatalf("independent name and chain results lost: %+v", got)
	}
	r.Expected = "wrong"
	if got := p.Probe(ctx, d, r); got.FingerprintMatch || got.ServedLeafFingerprint == "" {
		t.Fatalf("wrong leaf: %+v", got)
	}
	r.Protocol = "unknown"
	if got := p.Probe(ctx, d, r); got.Error == "" {
		t.Fatal("unknown protocol accepted")
	}
	if count, auth, mail := server.Snapshot(); count != 3 || auth != 0 || len(mail) != 0 {
		t.Fatalf("connections %d, authenticated %d, messages %d", count, auth, len(mail))
	}
}

func TestSMTPProbeCancellationStopsGreeting(t *testing.T) {
	t.Parallel()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p := Prober{Now: clock.Real().Now, Timeout: 5 * time.Second}
	done := make(chan Result, 1)
	go func() {
		done <- p.Probe(ctx, (&netguard.Guard{}).Dialer(netguard.Policy{AllowLoopback: true}),
			Request{Host: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port, Protocol: "smtp_starttls"})
	}()
	bound, stop := clock.WithTimeout(t.Context(), 2*time.Second)
	defer stop()
	closeListener := context.AfterFunc(bound, func() { _ = l.Close() })
	defer closeListener()
	conn, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	cancel()
	select {
	case got := <-done:
		if got.Error == "" || got.ChainResult != ChainUnreachable || got.ServedLeafFingerprint != "" {
			t.Fatalf("%+v", got)
		}
	case <-bound.Done():
		t.Fatal("SMTP greeting ignored cancellation")
	}
}

func TestSMTPProbeRejectsPlaintextAfterUpgrade(t *testing.T) {
	t.Parallel()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	bound, stop := clock.WithTimeout(t.Context(), 3*time.Second)
	defer stop()
	closeListener := context.AfterFunc(bound, func() { _ = l.Close() })
	defer closeListener()
	p := Prober{Now: clock.Real().Now}
	done := make(chan Result, 1)
	go func() {
		done <- p.Probe(bound, (&netguard.Guard{}).Dialer(netguard.Policy{AllowLoopback: true}),
			Request{Host: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port, Protocol: "smtp_starttls"})
	}()
	conn, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	closeConn := context.AfterFunc(bound, func() { _ = conn.Close() })
	defer closeConn()
	r := bufio.NewReader(conn)
	for _, step := range [][2]string{
		{"220 mail\r\n", "EHLO vernimp.invalid\r\n"},
		{"250-mail\r\n250 STARTTLS\r\n", "STARTTLS\r\n"},
	} {
		if _, err := io.WriteString(conn, step[0]); err != nil {
			t.Fatal(err)
		}
		if line, err := r.ReadString('\n'); err != nil || line != step[1] {
			t.Fatalf("unexpected command %q, err %v", line, err)
		}
	}
	if _, err := io.WriteString(conn, "220 ready\r\n"); err != nil {
		t.Fatal(err)
	}
	if first, err := r.ReadByte(); err != nil || first != 0x16 {
		t.Fatalf("expected TLS ClientHello, got %x, err %v", first, err)
	}
	if _, err := io.WriteString(conn, "550 private detail\r\n"); err != nil {
		t.Fatal(err)
	}
	got := <-done
	if got.Error != "TLS handshake failed after SMTP STARTTLS" || got.ChainResult != ChainUnreachable || got.FingerprintMatch || got.ServedLeafFingerprint != "" {
		t.Fatalf("plaintext after upgrade: %+v", got)
	}
}
