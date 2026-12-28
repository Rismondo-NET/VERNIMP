package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

func TestSplitListenerDrain(t *testing.T) {
	t.Parallel()
	s, opt := splitSite(t, 1)
	a, err := New(t.Context(), s.cfg, opt)
	splitCheck(t, err)
	defer a.Close()
	roots := x509.NewCertPool()
	roots.AddCert(a.CA.Certificate())
	ctx, cancel := clock.WithTimeout(t.Context(), 10*time.Minute)
	defer cancel()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	splitCheck(t, err)
	defer listener.Close()
	entered := make(chan int, 1)
	disconnected := make(chan struct{})
	release := make(chan struct{})
	left := make(chan struct{})
	started := false
	a.API.SplitRequest = func(http.Handler) http.Handler {
		return http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			defer close(left)
			entered <- r.ProtoMajor
			<-r.Context().Done()
			close(disconnected)
			<-release
		})
	}
	served := make(chan struct{})
	var reload bool
	var serveErr error
	go func() {
		defer close(served)
		reload, serveErr = a.RunUntilReload(ctx, listener)
	}()
	defer func() {
		cancel()
		close(release)
		<-served
		if started {
			<-left
		}
	}()
	socket := make(chan net.Conn, 1)
	tr := &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, Time: s.clk.Now},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
			if err == nil {
				socket <- conn
			}
			return conn, err
		},
	}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+listener.Addr().String()+"/", nil)
	splitCheck(t, err)
	done := make(chan error, 1)
	go func() {
		res, err := tr.RoundTrip(req)
		if res != nil {
			res.Body.Close()
		}
		done <- err
	}()
	select {
	case v := <-entered:
		started = true
		if v != 2 {
			t.Fatal("expected an HTTP/2 handler")
		}
	case <-done:
		t.Fatal("request failed before handler entry")
	case <-ctx.Done():
		t.Fatal("missing handler entry")
	}
	splitCheck(t, (<-socket).Close())
	select {
	case <-disconnected:
	case <-ctx.Done():
		t.Fatal("request did not observe disconnect")
	}
	if <-done == nil {
		t.Fatal("disconnected request succeeded")
	}
	// Server shutdown must detect the detached platform request even
	// though the socket has gone and its context was cancelled.
	cancel()
	<-served
	if !errors.Is(serveErr, tenancy.ErrUnavailable) || reload {
		t.Fatal("shutdown with a detached handler authorized a stop")
	}
}

func TestSplitPlainDrain(t *testing.T) {
	t.Parallel()
	a := newInitializedSite(t).open()
	defer a.Close()
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	g := &runtimeRequests{}
	writes := 0
	conn := stateResponseConn{server, func() {
		writes++
		if g.seal() {
			t.Fatal("plain response did not hold the runtime")
		}
	}}
	redirect := a.redirectListener(nil, g, nil).(*httpRedirector)
	redirect.match = func(host string) (string, bool) { return host, true }
	c := sniffConn{Conn: conn, l: redirect}
	for range 2 {
		c.answer([]byte("GET / HTTP/1.1\r\nHost: test.invalid\r\n\r\n"))
	}
	if writes != 1 || g.seal() {
		t.Fatal("busy runtime reopened")
	}
}

func TestSplitTLSDrain(t *testing.T) {
	t.Parallel()
	g := &runtimeRequests{}
	a := newInitializedSite(t).open()
	defer a.Close()
	a.Config.WorkerListen = "127.0.0.1:0"
	_, err := a.refreshConsoleCertificate(t.Context())
	splitCheck(t, err)
	worker, done, err := a.startWorker(g)
	splitCheck(t, err)
	if worker == nil {
		t.Fatal("missing worker server")
	}
	defer func() {
		_ = worker.Close()
		if !errors.Is(<-done, http.ErrServerClosed) {
			t.Error("worker did not shut down")
		}
	}()
	lookups := 0
	srv := &http.Server{TLSConfig: &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			lookups++
			if g.seal() {
				t.Fatal("certificate lookup did not hold the runtime")
			}
			return nil, nil
		},
	}}
	g.protect(srv)
	_, err = srv.TLSConfig.GetCertificate(&tls.ClientHelloInfo{})
	splitCheck(t, err)
	if _, err := srv.TLSConfig.GetCertificate(&tls.ClientHelloInfo{}); !errors.Is(err, tenancy.ErrUnavailable) || lookups != 1 {
		t.Fatal("lookup after shutdown")
	}
	out := httptest.NewRecorder()
	worker.Handler.ServeHTTP(out, httptest.NewRequest(http.MethodPost, "/", nil))
	if out.Code != http.StatusServiceUnavailable {
		t.Fatal("late request entered the worker")
	}
	if _, err := worker.TLSConfig.GetCertificate(&tls.ClientHelloInfo{}); !errors.Is(err, tenancy.ErrUnavailable) {
		t.Fatal("late certificate lookup entered the worker")
	}
}
