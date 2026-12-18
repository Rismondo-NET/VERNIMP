package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/hostagent"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
)

func TestWorkerListenerUsesInternalCAWhenConsoleUsesAnotherCertificate(t *testing.T) {
	t.Parallel()
	t.Run("worker identity available", func(t *testing.T) { t.Parallel(); workerListenerWithConfiguredConsole(t, false) })
	t.Run("worker identity unavailable", func(t *testing.T) { t.Parallel(); workerListenerWithConfiguredConsole(t, true) })
}

func workerListenerWithConfiguredConsole(t *testing.T, failInternal bool) {
	t.Helper()
	s := newInitializedSite(t)
	if failInternal {
		s.cfg.AllowedHosts = append(s.cfg.AllowedHosts, "not a host name")
	}
	other := newSeededSite(t)
	// The cached site's clock can predate this test by more than the CA's
	// backdating window. Issue both identities on the same test timeline.
	other.clk = clock.NewFake(s.clk.Now())
	other.mustInit()
	otherApp := other.open()
	issued, err := otherApp.CA.IssueServer([]string{"127.0.0.1"}, s.clk.Now(), 24*time.Hour)
	_ = otherApp.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer issued.Key.Zero()
	// A cert from another private CA models a configured managed cert; it
	// must never be presented to a worker even if both names are valid.
	s.cfg.TLSCert, s.cfg.TLSKey = s.dir+"/tls.crt", s.dir+"/tls.key"
	if err = os.WriteFile(s.cfg.TLSCert, issued.CertPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(s.cfg.TLSKey, issued.Key.Reveal(), 0600); err != nil {
		t.Fatal(err)
	}
	worker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.cfg.WorkerListen = worker.Addr().String()
	worker.Close()
	console, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer console.Close()
	a, err := New(t.Context(), s.cfg, Options{Clock: s.clk, Adapters: adapters.NewRegistry(hostagent.New()), WorkerAdapter: hostagent.Type,
		DNS: dnsprovider.NewRegistry(), Log: logging2(s)})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	ctx, cancel := context.WithCancel(t.Context())
	finished := make(chan error, 1)
	go func() { finished <- a.Run(ctx, console) }()
	defer func() {
		cancel()
		if err := <-finished; err != nil {
			t.Error(err)
		}
	}()
	roots := x509.NewCertPool()
	roots.AddCert(a.CA.Certificate())
	var asks atomic.Int64
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Time: s.clk.Now, GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		asks.Add(1)
		return &tls.Certificate{}, nil
	}}}
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	var resp *http.Response
	deadline := clock.Real().Now().Add(5 * time.Second)
	for !failInternal && clock.Real().Now().Before(deadline) {
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+s.cfg.WorkerListen+"/worker/v1/poll", strings.NewReader(`{"agent_version":"test"}`))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Vernimp-Worker-Version", "1")
		r.Header.Set("Content-Type", "application/json")
		resp, err = c.Do(r)
		if err == nil {
			break
		}
		if err = clock.Real().Sleep(ctx, 20*time.Millisecond); err != nil {
			t.Fatal(err)
		}
	}
	if !failInternal {
		if resp == nil {
			t.Fatal("worker listener did not answer with its pinned certificate")
		}
		resp.Body.Close()
		if asks.Load() != 1 || resp.StatusCode != 401 {
			t.Fatalf("worker certificate request count=%d HTTP=%s", asks.Load(), strconv.Itoa(resp.StatusCode))
		}
	}
	requested := asks.Load()
	// The console uses the configured leaf. Trust that explicitly for this
	// test and observe whether the TLS handshake requested a client identity.
	consoleRoots := x509.NewCertPool()
	if !consoleRoots.AppendCertsFromPEM(issued.CertPEM) {
		t.Fatal("configured PEM")
	}
	consoleTLS := tr.TLSClientConfig.Clone()
	consoleTLS.RootCAs = consoleRoots
	conTr := &http.Transport{TLSClientConfig: consoleTLS}
	defer conTr.CloseIdleConnections()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+console.Addr().String()+"/api/v1/health", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := (&http.Client{Transport: conTr, Timeout: 5 * time.Second}).Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var ans map[string]any
	if err = json.NewDecoder(res.Body).Decode(&ans); err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != 200 || asks.Load() != requested {
		t.Fatal("console TLS requested a client certificate or did not serve its normal API")
	}
	if failInternal {
		var alert bool
		err := a.DB.SQL().QueryRow(`SELECT EXISTS(SELECT 1 FROM alerts WHERE condition=? AND state='open')`, ConditionConsoleCertificate).Scan(&alert)
		if err != nil || !alert {
			t.Fatalf("expected a certificate alert: alert=%t error=%v", alert, err)
		}
		// A failed renewal keeps the stored internal leaf in use (M4-F). Whatever
		// the worker listener holds must chain to this site's internal CA, which
		// the configured console certificate (from another CA) does not.
		if cur := a.ConsoleCertificate(); cur != nil {
			leaf, perr := x509.ParseCertificate(cur.Certificate[0])
			if perr != nil {
				t.Fatal(perr)
			}
			if _, verr := leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: s.clk.Now()}); verr != nil {
				t.Fatalf("worker leaf after a failed renewal is not from the internal CA: %v", verr)
			}
		}
	}
}
