package e2e_test

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

const discoveryAPI = "/api/v1/discovery"

type discoveryListener struct {
	port int
	hits atomic.Int32
}

func listenForDiscovery(t *testing.T, cert tls.Certificate, negotiate func(net.Conn) error, onHello func(*tls.ClientHelloInfo)) *discoveryListener {
	return listenDiscoveryTLS(t, &tls.Config{Certificates: []tls.Certificate{cert}, GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		if onHello != nil {
			onHello(h)
		}
		return nil, nil
	}}, negotiate)
}

var errTestEndpointSilent = errors.New("silent test endpoint")

func listenDiscoveryTLS(t *testing.T, config *tls.Config, negotiate func(net.Conn) error) *discoveryListener {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	got := &discoveryListener{port: listener.Addr().(*net.TCPAddr).Port}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			got.hits.Add(1)
			func() {
				defer conn.Close()
				ctx, cancel := clock.WithTimeout(context.Background(), 12*time.Second)
				defer cancel()
				stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
				defer stop()
				if negotiate != nil {
					if err := negotiate(conn); err != nil {
						if !errors.Is(err, errTestEndpointSilent) {
							t.Errorf("negotiation: %v", err)
						}
						return
					}
				}
				server := tls.Server(conn, config)
				if err := server.HandshakeContext(ctx); err != nil {
					t.Errorf("TLS handshake: %v", err)
					return
				}
				buf := make([]byte, 1)
				if n, _ := server.Read(buf); n != 0 {
					t.Error("discovery sent application data after TLS negotiation")
				}
			}()
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		<-done
	})
	return got
}

func TestDiscoveryScanLegacyTLS(t *testing.T) {
	for _, tc := range []struct {
		version uint16
		suite   uint16
	}{
		{tls.VersionTLS10, tls.TLS_RSA_WITH_AES_128_CBC_SHA},
		{tls.VersionTLS12, tls.TLS_RSA_WITH_AES_128_GCM_SHA256},
	} {
		t.Run(tls.VersionName(tc.version), func(t *testing.T) {
			w := newWorldWith(t, worldOptions{loopback: true})
			c := setScanAllowlist(w, "127.0.0.1/32")
			key, err := rsa.GenerateKey(rand.Reader, 2048)
			backupOK(t, err)
			tpl := &x509.Certificate{SerialNumber: big.NewInt(17), NotBefore: w.clk.Now().Add(-time.Hour), NotAfter: w.clk.Now().Add(time.Hour)}
			leaf := signDiscoveryCertificate(t, tpl, tpl, key, key)
			l := listenDiscoveryTLS(t, &tls.Config{MinVersion: tc.version, MaxVersion: tc.version,
				Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.Raw}, PrivateKey: key}},
				CipherSuites: []uint16{tc.suite}}, nil)
			id := c.must(201, "POST", discoveryAPI+"/scan-jobs", scanInput(l.port, "127.0.0.1"))["id"].(string)
			c.must(202, "POST", discoveryAPI+"/scan-jobs/"+id+"/run", nil)
			w.drive()
			items := objects(c.must(200, "GET", discoveryAPI+"/sightings", nil)["items"])
			if len(items) != 1 || items[0]["tlsVersion"] != tls.VersionName(tc.version) ||
				items[0]["tlsCipherSuite"] != tls.CipherSuiteName(tc.suite) || items[0]["tlsWeak"] != true {
				t.Fatalf("legacy TLS evidence: %v", items)
			}
		})
	}
}

func discoveryCertificate(t *testing.T, now time.Time) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Discovery test CA"},
		NotBefore: now.Add(-60 * 24 * time.Hour), NotAfter: now.Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, rootKey.Public(), rootKey)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "scan.example.test"},
		DNSNames: []string{"scan.example.test"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: now.Add(-60 * 24 * time.Hour), NotAfter: now.Add(7 * 24 * time.Hour)}
	leafDER, err := x509.CreateCertificate(rand.Reader, tpl, root, key.Public(), rootKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{leafDER, rootDER}, Leaf: leaf, PrivateKey: key}
}

type discoveryResolver struct{ answers []netip.Addr }

func (r discoveryResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return r.answers, nil
}

func setScanAllowlist(w *world, cidrs ...string) *client {
	w.close()
	w.cfg.ScanAllowCIDRs = cidrs
	w.open()
	return w.admin()
}

func scanInput(port int, target string) map[string]any {
	return map[string]any{"name": "Loopback TLS", "targets": []string{target}, "ports": []map[string]any{{"port": port, "protocol": "tls"}},
		"intervalSeconds": 0, "concurrency": 1, "ratePerSecond": 10, "paused": false}
}

type discoveryTimeoutResolver struct{}

func (discoveryTimeoutResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return nil, &net.DNSError{Err: "test resolver timeout", IsTimeout: true}
}

func TestDiscoveryScanNameResolutionTimeout(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	c := setScanAllowlist(w, "127.0.0.1/32")
	w.app.Service.Discovery.Guard.Resolver = discoveryTimeoutResolver{}
	id := c.must(201, "POST", discoveryAPI+"/scan-jobs", scanInput(443, "unresolved.test"))["id"].(string)
	job := c.must(202, "POST", discoveryAPI+"/scan-jobs/"+id+"/run", nil)["id"].(string)
	w.drive()
	out := c.must(200, "GET", discoveryAPI+"/scan-runs/"+job, nil)
	items := objects(out["items"])
	if out["job"].(map[string]any)["state"] != "succeeded" || len(items) != 1 || items[0]["outcome"] != "unavailable" ||
		items[0]["cause"].(map[string]any)["code"] != "discovery_scan_name_unresolved" {
		t.Fatalf("resolver timeout was not recorded separately from an endpoint timeout: %v", out)
	}
}

func exerciseDiscoveryEndpoints(w *world) {
	c := setScanAllowlist(w, "127.0.0.1/32")
	cert := discoveryCertificate(w.t, w.clk.Now())
	listener := listenForDiscovery(w.t, cert, nil, nil)
	in := scanInput(listener.port, "127.0.0.1/32")
	c.must(200, "GET", discoveryAPI+"/sources", nil)
	c.must(200, "GET", discoveryAPI+"/scan-jobs", nil)
	scan := c.must(201, "POST", discoveryAPI+"/scan-jobs", in)["id"].(string)
	c.must(200, "PUT", discoveryAPI+"/scan-jobs/"+scan, in)
	job := c.must(202, "POST", discoveryAPI+"/scan-jobs/"+scan+"/run", nil)["id"].(string)
	w.drive()
	run := c.must(200, "GET", discoveryAPI+"/scan-runs/"+job, nil)
	if len(objects(run["items"])) != 1 {
		w.t.Fatalf("scan run: %v", run)
	}
	items := objects(c.must(200, "GET", discoveryAPI+"/sightings?finding="+cause.DiscoveryExpiring, nil)["items"])
	if len(items) != 1 || items[0]["fingerprint"] != pki.Fingerprint(cert.Leaf) || items[0]["lastSeen"] != w.clk.Now().UTC().Truncate(time.Millisecond).Format(time.RFC3339Nano) {
		w.t.Fatalf("sightings: %v", items)
	}
	id := items[0]["id"].(string)
	sighting := c.must(200, "GET", discoveryAPI+"/sightings/"+id, nil)
	chain, err := pki.ParseCertificatesPEM([]byte(sighting["chainPem"].(string)))
	if err != nil || len(chain) != 2 || sighting["chainResult"] != "untrusted" {
		w.t.Fatalf("presented chain: %v %v", sighting["chainResult"], err)
	}
	foundTrust := false
	for _, finding := range objects(sighting["findings"]) {
		if finding["code"] == cause.DiscoveryChainUntrusted {
			evidence := finding["evidence"].(map[string]any)
			for _, name := range evidence["trustRoots"].([]any) {
				foundTrust = foundTrust || name == "installation_ca"
			}
		}
	}
	if !foundTrust {
		w.t.Fatal("the untrusted chain finding did not identify its trust roots")
	}
	c.must(200, "GET", discoveryAPI+"/managed", nil)
	c.must(200, "GET", discoveryAPI+"/policy", nil)
	c.must(204, "PUT", discoveryAPI+"/policy", map[string]any{"expiringDays": 10})
	c.must(204, "DELETE", discoveryAPI+"/scan-jobs/"+scan, nil)
}

func TestDiscoveryScanRefusals(t *testing.T) {
	for _, tc := range []struct {
		name     string
		testLoop bool
		cidrs    []string
		target   string
		answers  []netip.Addr
	}{
		{"empty scan policy despite device list", true, nil, "127.0.0.1/32", nil},
		{"disjoint scan policy", true, []string{"127.0.0.2/32"}, "127.0.0.1/32", nil},
		{"production loopback refusal", false, []string{"127.0.0.1/32"}, "127.0.0.1/32", nil},
		{"one forbidden DNS answer", true, []string{"127.0.0.1/32"}, "scan.example.test", []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("192.0.2.1")}},
		{"metadata", true, []string{"0.0.0.0/0"}, "169.254.169.254/32", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorldWith(t, worldOptions{loopback: tc.testLoop})
			c := setScanAllowlist(w, tc.cidrs...)
			if tc.answers != nil {
				w.app.Service.Guard.Resolver = discoveryResolver{tc.answers}
			}
			l := listenForDiscovery(t, discoveryCertificate(t, w.clk.Now()), nil, nil)
			id := c.must(201, "POST", discoveryAPI+"/scan-jobs", scanInput(l.port, tc.target))["id"].(string)
			job := c.must(202, "POST", discoveryAPI+"/scan-jobs/"+id+"/run", nil)["id"].(string)
			w.drive()
			items := objects(c.must(200, "GET", discoveryAPI+"/scan-runs/"+job, nil)["items"])
			if len(items) != 1 || items[0]["outcome"] != "refused" || items[0]["cause"].(map[string]any)["code"] != cause.DiscoveryScanRefused || l.hits.Load() != 0 {
				t.Fatalf("allowlist check: %v, listener accepted %d", items, l.hits.Load())
			}
		})
	}
}

func TestDiscoveryScanRecoversCommittedResult(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	c := setScanAllowlist(w, "127.0.0.1/32")
	l := listenForDiscovery(t, discoveryCertificate(t, w.clk.Now()), nil, nil)
	id := c.must(201, "POST", discoveryAPI+"/scan-jobs", scanInput(l.port, "127.0.0.1"))["id"].(string)
	job := c.must(202, "POST", discoveryAPI+"/scan-jobs/"+id+"/run", nil)["id"].(string)
	w.app.Engine.Crash = func(kind, step string, point engine.CrashPoint) bool {
		return kind == "discovery_scan" && step == "scan" && point == engine.BeforeOutcome
	}
	if _, err := w.app.Engine.Tick(w.ctx); !errors.Is(err, engine.ErrCrashed) {
		t.Fatalf("stop between the stored result and the engine outcome: %v", err)
	}
	w.close()
	w.open()
	w.drive()
	got, err := w.app.Engine.Job(w.ctx, job)
	if err != nil || got.State != engine.JobSucceeded || l.hits.Load() != 1 {
		t.Fatalf("resume: state=%q error=%v contacts=%d", got.State, err, l.hits.Load())
	}
	lines, err := w.app.Engine.Journal(w.ctx, job)
	if err != nil || len(lines) != 4 || lines[1].Outcome != engine.OutcomeUnknown || lines[3].Event != "reconciled" {
		t.Fatalf("recovery journal: %v %v", lines, err)
	}
}

func lineNegotiation(greeting string, exchanges ...[2]string) func(net.Conn) error {
	return func(conn net.Conn) error {
		r := bufio.NewReader(conn)
		if _, err := io.WriteString(conn, greeting); err != nil {
			return err
		}
		for _, x := range exchanges {
			line, err := r.ReadString('\n')
			if err != nil || line != x[0] {
				return fmt.Errorf("wanted %q, got %q with %v", x[0], line, err)
			}
			if _, err := io.WriteString(conn, x[1]); err != nil {
				return err
			}
		}
		return nil
	}
}

func TestDiscoveryScanNegotiatesTLS(t *testing.T) {
	for _, tc := range []struct {
		protocol  string
		negotiate func(net.Conn) error
	}{
		{"tls", nil},
		{"ldaps", nil},
		{"smtp_starttls", lineNegotiation("220-mail.example.test\r\n220 ready\r\n", [2]string{"EHLO vernimp.invalid\r\n", "250-local\r\n250 STARTTLS\r\n"}, [2]string{"STARTTLS\r\n", "220 Go ahead\r\n"})},
		{"imap_starttls", lineNegotiation("* OK ready\r\n", [2]string{"a001 STARTTLS\r\n", "* CAPABILITY IMAP4rev1 STARTTLS\r\na001 OK start TLS\r\n"})},
		{"pop3_starttls", lineNegotiation("+OK ready\r\n", [2]string{"STLS\r\n", "+OK Begin TLS\r\n"})},
		{"ftp_starttls", lineNegotiation("220-Welcome\r\nmessage\r\n220 Ready\r\n", [2]string{"AUTH TLS\r\n", "234 TLS is ready\r\n"})},
		{"ldap_starttls", discoveryLDAPReply},
		{"rdp", discoveryRDPReply},
	} {
		t.Run(tc.protocol, func(t *testing.T) {
			w := newWorldWith(t, worldOptions{loopback: true})
			c := setScanAllowlist(w, "127.0.0.1/32")
			w.app.Service.Guard.Resolver = discoveryResolver{[]netip.Addr{netip.MustParseAddr("127.0.0.1")}}
			l := listenForDiscovery(t, discoveryCertificate(t, w.clk.Now()), tc.negotiate, func(h *tls.ClientHelloInfo) {
				if h.ServerName != "scan.example.test" {
					t.Errorf("SNI: got %q", h.ServerName)
				}
			})
			input := scanInput(l.port, "scan.example.test")
			input["ports"] = []map[string]any{{"port": l.port, "protocol": tc.protocol}}
			id := c.must(201, "POST", discoveryAPI+"/scan-jobs", input)["id"].(string)
			job := c.must(202, "POST", discoveryAPI+"/scan-jobs/"+id+"/run", nil)["id"].(string)
			w.drive()
			items := objects(c.must(200, "GET", discoveryAPI+"/scan-runs/"+job, nil)["items"])
			if len(items) != 1 || items[0]["outcome"] != "observed" || items[0]["sightingId"] == "" {
				t.Fatalf("%s result on :%s: %v", tc.protocol, strconv.Itoa(l.port), items)
			}
		})
	}
}

func discoveryLDAPReply(conn net.Conn) error {
	want := "\x30\x1d\x02\x01\x01\x77\x18\x80\x16" + "1.3.6.1.4.1.1466.20037"
	got := make([]byte, len(want))
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != want {
		return fmt.Errorf("LDAP StartTLS request: %x %v", got, err)
	}
	_, err := io.WriteString(conn, "\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x00\x04\x00\x04\x00")
	return err
}

func discoveryRDPReply(conn net.Conn) error {
	want := "\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x0b\x00\x00\x00"
	got := make([]byte, len(want))
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != want {
		return fmt.Errorf("RDP negotiation request: %x %v", got, err)
	}
	_, err := io.WriteString(conn, "\x03\x00\x00\x13\x0e\xd0\x00\x00\x00\x00\x00\x02\x00\x08\x00\x01\x00\x00\x00")
	return err
}
