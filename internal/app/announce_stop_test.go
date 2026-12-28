package app

import (
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/serverstop"
)

func TestAWaitingRequestLearnsThatItsServerStops(t *testing.T) {
	t.Parallel()
	arrived := make(chan bool, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		arrived <- serverstop.Stopping(r.Context())
		for !serverstop.Stopping(r.Context()) {
			if clock.Real().Sleep(r.Context(), 5*time.Millisecond) != nil {
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	announceStop(srv.Config)
	srv.Start()
	defer srv.Close()
	status := make(chan int, 1)
	go func() {
		r, err := srv.Client().Get(srv.URL)
		if err != nil {
			status <- 0
			return
		}
		r.Body.Close()
		status <- r.StatusCode
	}()
	if <-arrived {
		t.Fatal("the server stops before its shutdown")
	}
	stop, cancel := clock.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := srv.Config.Shutdown(stop); err != nil {
		t.Fatal(err)
	}
	if got := <-status; got != http.StatusNoContent {
		t.Fatalf("the waiting request got %d", got)
	}
}

// A plain HTTP request is parsed by the listener, and Server.Shutdown forgets
// its connection after five seconds. The reload must still wait for it.
func TestReloadWaitsForAPlainEnrollment(t *testing.T) {
	t.Parallel()
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer inner.Close()
	srv := &http.Server{Handler: http.NotFoundHandler(), TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return nil, errors.New("no certificate") }}, ReadHeaderTimeout: 10 * time.Second}
	requests := &runtimeRequests{}
	requests.protect(srv)
	arrived, ended := make(chan struct{}), make(chan bool, 1)
	l := &httpRedirector{Listener: inner, requests: requests, stopping: announceStop(srv), log: slog.New(slog.DiscardHandler),
		match: func(string) (string, bool) { return "console.example.test", true }, denied: func(string, string, string) {},
		enroll: func(r *http.Request) *http.Response {
			close(arrived)
			ctx, cancel := clock.WithTimeout(r.Context(), 12*time.Second)
			defer cancel()
			for !serverstop.Stopping(r.Context()) {
				if clock.Real().Sleep(ctx, 250*time.Millisecond) != nil {
					ended <- false
					return nil
				}
			}
			_ = clock.Real().Sleep(ctx, 250*time.Millisecond) // the answer is written
			ended <- true
			return nil
		}}
	served := make(chan error, 1)
	go func() { served <- srv.ServeTLS(l, "", "") }()
	c, err := net.Dial("tcp", inner.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := io.WriteString(c, "GET /scep/x HTTP/1.1\r\nHost: console.example.test\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	<-arrived
	if err := clock.Real().Sleep(t.Context(), 6500*time.Millisecond); err != nil { // the server gives up on the connection
		t.Fatal(err)
	}
	if err := drainListener(t.Context(), true, srv); err != nil {
		t.Fatal(err)
	}
	<-served
	if requests.count() == 0 {
		t.Fatal("the shutdown waited, so this test proves nothing")
	}
	if !requests.sealWhenIdle(t.Context(), true) {
		t.Fatal("the reload would end the process")
	}
	if !<-ended {
		t.Fatal("the enrollment did not learn that the server stops")
	}
}

func TestSealDoesNotWaitForEver(t *testing.T) {
	t.Parallel()
	requests := &runtimeRequests{}
	if !requests.enter() || requests.sealWhenIdle(t.Context(), false) || requests.enter() {
		t.Fatal("a busy runtime was given up")
	}
}
