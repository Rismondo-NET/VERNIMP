package tlsprobe

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

const zabbix = "zabbix_tls"

// serveOnce hands one loopback connection to serve and closes it afterwards.
func serveOnce(t *testing.T, serve func(net.Conn)) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if conn, err := l.Accept(); err == nil {
			defer conn.Close()
			serve(conn)
		}
	}()
	t.Cleanup(func() { l.Close(); <-done })
	return l.Addr().(*net.TCPAddr).Port
}

func observe(ctx context.Context, protocol string, port int, leaf *x509.Certificate) Result {
	p := Prober{Now: clock.Real().Now}
	return p.Probe(ctx, (&netguard.Guard{}).Dialer(netguard.Policy{AllowLoopback: true}),
		Request{Host: "127.0.0.1", Port: port, Protocol: protocol, SNI: "example.com", Expected: pki.Fingerprint(leaf)})
}

func observed(r Result, leaf *x509.Certificate) bool {
	return r.Error == "" && r.FingerprintMatch && r.ServedLeafFingerprint == pki.Fingerprint(leaf)
}

func testIdentity(t *testing.T) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	source := httptest.NewTLSServer(nil)
	defer source.Close()
	return source.TLS.Certificates[0], source.Certificate()
}

// demanding is what Zabbix does: SSL_VERIFY_PEER with
// SSL_VERIFY_FAIL_IF_NO_PEER_CERT, TLS 1.2 or later.
func demanding(cert tls.Certificate, version uint16) *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert, MinVersion: version, MaxVersion: version}
}

func TestServerThatNeedsAClientCertificate(t *testing.T) {
	t.Parallel()
	cert, leaf := testIdentity(t)
	for _, tc := range []struct {
		name, protocol string
		version        uint16
		want           bool
	}{
		{"Zabbix, TLS 1.2", zabbix, tls.VersionTLS12, true},
		{"Zabbix, TLS 1.3", zabbix, tls.VersionTLS13, true},
		// Every other service keeps its rule: the handshake has to complete. In
		// TLS 1.3 it does so on this side before the server can object.
		{"direct TLS 1.2", "", tls.VersionTLS12, false},
		{"direct TLS 1.3", "", tls.VersionTLS13, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			refused := make(chan error, 1)
			port := serveOnce(t, func(c net.Conn) {
				refused <- tls.Server(c, demanding(cert, tc.version)).HandshakeContext(t.Context())
			})
			got := observe(t.Context(), tc.protocol, port, leaf)
			if observed(got, leaf) != tc.want || !tc.want && got.ChainResult != ChainUnreachable {
				t.Fatalf("%+v", got)
			}
			if err := <-refused; err == nil {
				t.Fatal("the server accepted a caller without a certificate")
			}
		})
	}
	// A server that does not ask completes the handshake as before.
	port := serveOnce(t, func(c net.Conn) {
		_ = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, MaxVersion: tls.VersionTLS12}).HandshakeContext(t.Context())
	})
	if got := observe(t.Context(), zabbix, port, leaf); !observed(got, leaf) {
		t.Fatalf("%+v", got)
	}
}

// The certificate is public, so anybody can present it. Without its key there
// is no observation.
func TestCertificateWithoutItsKeyIsNotObserved(t *testing.T) {
	t.Parallel()
	cert, leaf := testIdentity(t)
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	stolen := tls.Certificate{Certificate: cert.Certificate, PrivateKey: other}
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		port := serveOnce(t, func(c net.Conn) { _ = tls.Server(c, demanding(stolen, version)).HandshakeContext(t.Context()) })
		if got := observe(t.Context(), zabbix, port, leaf); got.Error == "" || got.ServedLeafFingerprint != "" {
			t.Errorf("version %x: %+v", version, got)
		}
	}
}

type cutConn struct {
	net.Conn
	left    int // bytes that still go out
	written []byte
}

func (c *cutConn) Write(b []byte) (int, error) {
	n := min(len(b), c.left)
	c.left -= n
	c.written = append(c.written, b[:n]...)
	if n > 0 {
		if _, err := c.Conn.Write(b[:n]); err != nil {
			return 0, err
		}
	}
	if n < len(b) {
		// Close the sending side only, so that no unread data turns the end of
		// the stream into a reset that discards what was sent.
		_ = c.Conn.(*net.TCPConn).CloseWrite()
		_, _ = io.Copy(io.Discard, c.Conn)
		return n, io.ErrClosedPipe
	}
	return n, nil
}

// signedAt returns how many bytes of a TLS 1.2 server flight end with the
// signed ServerKeyExchange.
func signedAt(t *testing.T, flight []byte) int {
	t.Helper()
	for at := 0; at+5 <= len(flight); {
		size := int(flight[at+3])<<8 | int(flight[at+4])
		body := flight[at+5 : at+5+size]
		for len(body) >= 4 {
			next := 4 + int(body[1])<<16 + int(body[2])<<8 + int(body[3])
			if body[0] == 12 {
				return at + 5 + size - (len(body) - next)
			}
			body = body[next:]
		}
		at += 5 + size
	}
	t.Fatal("no ServerKeyExchange")
	return 0
}

// The server can end the connection after any byte. Up to the proof of the key
// that is a failed check.
func TestHandshakeCutBeforeTheProof(t *testing.T) {
	t.Parallel()
	cert, leaf := testIdentity(t)
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		run := func(left int) (Result, []byte) {
			var sent []byte
			finished := make(chan struct{})
			port := serveOnce(t, func(c net.Conn) {
				defer close(finished)
				cut := &cutConn{Conn: c, left: left}
				_ = tls.Server(cut, demanding(cert, version)).HandshakeContext(t.Context())
				sent = cut.written
			})
			got := observe(t.Context(), zabbix, port, leaf)
			<-finished
			return got, sent
		}
		whole, flight := run(1 << 20)
		if !observed(whole, leaf) {
			t.Fatalf("version %x: %+v", version, whole)
		}
		proof := len(flight) // TLS 1.3 encrypts the messages, so find the end by trying
		if version == tls.VersionTLS12 {
			proof = signedAt(t, flight)
		}
		var cuts []int
		for at := 0; at < proof; at += 29 {
			cuts = append(cuts, at)
		}
		seen := -1
		for _, at := range slices.Concat(cuts, []int{proof - 1}) {
			got, _ := run(at)
			if version == tls.VersionTLS12 && got.Error == "" {
				t.Errorf("TLS 1.2: observed after %d of %d bytes", at, proof)
			}
			if version == tls.VersionTLS13 && got.Error == "" && seen < 0 {
				seen = at
			}
		}
		// The TLS 1.3 server sends its Finished message last, and after it only
		// the alert about the missing certificate.
		if version == tls.VersionTLS13 && seen >= 0 && seen < len(flight)-64 {
			t.Errorf("TLS 1.3: observed after %d of %d bytes", seen, len(flight))
		}
	}
}

// A TLS 1.2 server can leave out ServerKeyExchange and still ask for a
// certificate. The client then answers, although nothing was signed.
func TestMissingServerKeyExchangeIsNoProof(t *testing.T) {
	t.Parallel()
	_, leaf := testIdentity(t)
	message := func(kind byte, body []byte) []byte {
		return append([]byte{kind, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	}
	length3 := func(b []byte) []byte {
		return append([]byte{byte(len(b) >> 16), byte(len(b) >> 8), byte(len(b))}, b...)
	}
	hello := slices.Concat([]byte{3, 3}, make([]byte, 32), []byte{0, 0xc0, 0x2f, 0}) // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
	asked := slices.Concat(message(2, hello), message(11, length3(length3(leaf.Raw))), message(13, []byte{1, 1, 0, 2, 4, 1, 0, 0}))
	record := func(kind byte, b []byte) []byte {
		return append([]byte{kind, 3, 3, byte(len(b) >> 8), byte(len(b))}, b...)
	}
	for name, flight := range map[string][]byte{
		"closed after the request": record(22, asked),
		"alert after the request":  slices.Concat(record(22, asked), record(21, []byte{2, 40})),
		"complete, but not signed": record(22, slices.Concat(asked, message(14, nil))),
	} {
		port := serveOnce(t, func(c net.Conn) {
			_, _ = io.ReadAtLeast(c, make([]byte, 4096), 100)
			_, _ = c.Write(flight)
		})
		if got := observe(t.Context(), zabbix, port, leaf); got.Error == "" || got.ServedLeafFingerprint != "" {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// Silence is not an answer, also after the proof.
func TestSilentServerIsNotObserved(t *testing.T) {
	t.Parallel()
	cert, leaf := testIdentity(t)
	ctx, cancel := clock.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	port := serveOnce(t, func(c net.Conn) {
		_ = tls.Server(&oneRead{Conn: c, wait: ctx.Done()}, demanding(cert, tls.VersionTLS12)).HandshakeContext(t.Context())
	})
	if got := observe(ctx, zabbix, port, leaf); got.Error == "" || got.ServedLeafFingerprint != "" {
		t.Fatalf("%+v", got)
	}
}

// oneRead stops reading once the server has sent its flight.
type oneRead struct {
	net.Conn
	wait <-chan struct{}
	sent bool
}

func (c *oneRead) Write(b []byte) (int, error) { c.sent = true; return c.Conn.Write(b) }

func (c *oneRead) Read(b []byte) (int, error) {
	if c.sent {
		<-c.wait
		return 0, io.EOF
	}
	return c.Conn.Read(b)
}

// RouterOS offers nothing but this for SSTP by default. Go leaves it out unless
// it is asked for.
func TestServerWithoutForwardSecrecyIsObserved(t *testing.T) {
	t.Parallel()
	cert, leaf := testIdentity(t)
	port := serveOnce(t, func(conn net.Conn) {
		_ = tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}, MaxVersion: tls.VersionTLS12,
			CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_256_GCM_SHA384}}).HandshakeContext(t.Context())
	})
	if got := observe(t.Context(), "", port, leaf); !observed(got, leaf) {
		t.Fatalf("%+v", got)
	}
}
