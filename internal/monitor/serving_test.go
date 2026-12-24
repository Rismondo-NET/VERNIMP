package monitor

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/discovery"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

// A real server, asked by a real scan and by watched services: the inventory
// knows what each place served last.
func TestPlacesServeTheirLastAnswer(t *testing.T) {
	t.Parallel()
	s, _ := testService(t)
	ctx, now := t.Context(), s.Clock.Now()
	s.Engine.RegisterObserver(discovery.ScanKind, s.Discovery)
	dns := &answers{addr: "127.0.0.1"}
	s.Discovery.Guard.Resolver = dns
	root, rootKey := caCert(t, now, 1, nil, nil)
	key := newTestKey(t)
	const host, own = "app.example.test", "own.example.test"
	var served, named atomic.Pointer[tls.Certificate]
	leaf := func(serial int64) (*tls.Certificate, string) {
		c := leafCert(t, now, now.Add(80*24*time.Hour), []string{host, own}, serial, key.Public(), root, rootKey)
		return &tls.Certificate{Certificate: [][]byte{c.Raw}, PrivateKey: key}, pki.Fingerprint(c)
	}
	certX, x := leaf(2)
	certY, y := leaf(3)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.TLS = &tls.Config{GetCertificate: func(ch *tls.ClientHelloInfo) (*tls.Certificate, error) {
		c := served.Load()
		if ch.ServerName == own {
			c = named.Load()
		}
		if c == nil {
			return nil, errors.New("no certificate")
		}
		return c, nil
	}}
	server.StartTLS()
	defer server.Close()
	port := server.Listener.Addr().(*net.TCPAddr).Port
	address := net.JoinHostPort(host, strconv.Itoa(port))
	watch := func(sni string) func() {
		e, err := s.Save(ctx, "test", "", EndpointInput{Address: address, SNI: sni}, "")
		if err != nil {
			t.Fatal(err)
		}
		return func() { t.Helper(); probeNow(t, s, e.ID) }
	}
	runs := 0
	scan := func(name string) func() {
		job, err := s.Discovery.SaveScanJob(ctx, "test", "", discovery.ScanInput{Name: name, Targets: []string{host}, Ports: []discovery.ScanPort{{Port: port, Protocol: "tls"}}, Concurrency: 1, RatePerSecond: 1})
		if err != nil {
			t.Fatal(err)
		}
		return func() {
			t.Helper()
			runs++
			j, err := s.Discovery.RunScan(ctx, "test", job.ID, fmt.Sprint("run", runs))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.Engine.Tick(ctx); err != nil {
				t.Fatal(err)
			}
			if done, err := s.Engine.Job(ctx, j.ID); err != nil || done.State != engine.JobSucceeded {
				t.Fatalf("the scan is %s: %v %s", done.State, err, done.LastError)
			}
		}
	}
	scanA, scanB, watched, watchedOwn := scan("a"), scan("b"), watch(""), watch(own)
	// A check that broke inside VERNIMP asked nobody.
	breaks := func() {
		t.Helper()
		var id string
		if err := s.DB.SQL().QueryRowContext(ctx, `SELECT id FROM monitored_endpoints WHERE sni=''`).Scan(&id); err != nil {
			t.Fatal(err)
		}
		j, err := s.Queue(ctx, "test", id)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Finished(ctx, j, "", errors.New("broken")); err != nil {
			t.Fatal(err)
		}
		if _, err := s.DB.SQL().ExecContext(ctx, `UPDATE jobs SET state='failed' WHERE id=?`, j.ID); err != nil {
			t.Fatal(err)
		}
	}
	refused := func(ask func()) func() {
		return func() { dns.addr = "10.30.0.9"; ask(); dns.addr = "127.0.0.1" }
	}
	both := func(c *tls.Certificate) { served.Store(c); named.Store(c) }
	place := "tls://" + address
	for _, step := range []struct {
		name        string
		serve       *tls.Certificate
		ask         func()
		want, named string
	}{
		{"scan a sees x", certX, scanA, x, ""},
		{"scan b sees y", certY, scanB, y, ""},
		{"scan a sees x again", certX, scanA, x, ""},
		{"VERNIMP refuses scan b", certY, refused(scanB), x, ""},
		{"the watched service sees y", certY, watched, y, ""},
		{"the check of the watched service breaks", certX, breaks, y, ""},
		{"VERNIMP refuses the watched service", certX, refused(watched), y, ""},
		{"the one with its own name sees x", certX, watchedOwn, y, x},
		{"VERNIMP refuses that one", certY, refused(watchedOwn), y, x},
		{"scan b sees x", certX, scanB, x, x},
		{"no TLS for the scan", nil, scanA, "", x},
		{"the watched service sees x", certX, watched, x, x},
		{"no TLS for the watched service", nil, watched, "", x},
		{"scan a sees x once more", certX, scanA, x, x},
		{"no TLS for the one with its own name", nil, watchedOwn, x, ""},
	} {
		both(step.serve)
		step.ask()
		for at, want := range map[string]string{place: step.want, place + " (" + own + ")": step.named} {
			var got string
			if err := s.DB.SQL().QueryRowContext(ctx, `SELECT COALESCE(group_concat(fingerprint),'') FROM discovery_sightings WHERE serving=1 AND place=?`, at).Scan(&got); err != nil || got != want {
				t.Fatalf("%s: %s serves %q, want %q (%v)", step.name, at, got, want, err)
			}
		}
	}
}
