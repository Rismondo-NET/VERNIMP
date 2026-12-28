package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/processwork"
)

// A panic in a request handler is one error in the log of the service, on every
// listener. The log holds the place, and nothing of the request. A failed
// handshake stays at debug level.
func TestAPanicInARequestIsLoggedAsAnError(t *testing.T) {
	t.Parallel()
	const private = "private-value"
	// The value of the panic quotes the request, as a careless one would.
	broken := func(http.Handler) http.Handler {
		return http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			panic(r.URL.String() + r.Header.Get("X-Test") + string(body))
		})
	}
	// So would an error that already looks harmless.
	typed := func(http.Handler) http.Handler {
		return http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(&processwork.Panic{What: private, Stack: private}) })
	}
	aborted := func(http.Handler) http.Handler {
		return http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) })
	}
	for _, tc := range []struct {
		name, scheme string
		handler      func(http.Handler) http.Handler
		serve        func(context.Context, *App, net.Listener)
		logged       int
	}{
		{"console", "https", broken, func(ctx context.Context, a *App, l net.Listener) { _ = a.Run(ctx, l) }, 1},
		{"est", "https", broken, serveESTOn, 1},
		{"est", "https", typed, serveESTOn, 1},
		{"est", "https", aborted, serveESTOn, 0},
		{"agents", "https", broken, func(ctx context.Context, a *App, l net.Listener) {
			srv := a.workerServer()
			srv.ErrorLog = slog.NewLogLogger(a.Log.Handler(), slog.LevelDebug)
			stop := context.AfterFunc(ctx, func() { _ = srv.Close() })
			defer stop()
			_ = srv.ServeTLS(l, "", "")
		}, 1},
		{"http_validation", "http", nil, func(ctx context.Context, a *App, l net.Listener) {
			a.validation = nil
			_ = a.serveHTTPValidation(ctx, l)
		}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newInitializedSite(t)
			a := s.open()
			defer func() { noError(t, a.Close()) }()
			_, err := a.refreshConsoleCertificate(t.Context())
			noError(t, err)
			a.API.SplitRequest = tc.handler
			l, err := net.Listen("tcp", "127.0.0.1:0")
			noError(t, err)
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			go func() { defer close(done); tc.serve(ctx, a, l) }()
			defer func() { cancel(); <-done }()

			if tc.scheme == "https" { // a client that does not trust the certificate
				c, err := tls.Dial("tcp", l.Addr().String(), &tls.Config{ServerName: "other.example.test"})
				if err == nil {
					_ = c.Close()
					t.Fatal("the handshake succeeded")
				}
				eventually(t, "the failed handshake in the debug log", func() bool { return strings.Contains(s.logs.String(), "TLS handshake error") })
			}
			roots := x509.NewCertPool()
			roots.AddCert(a.CA.Certificate())
			client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "console.lab.test", Time: s.clk.Now, MinVersion: tls.VersionTLS12}}}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, tc.scheme+"://"+l.Addr().String()+"/"+private+"?q="+private, strings.NewReader(private))
			noError(t, err)
			req.Header.Set("X-Test", private)
			if res, err := client.Do(req); err == nil {
				_ = res.Body.Close()
				t.Fatalf("the request was answered with %d", res.StatusCode)
			} else if !errors.Is(err, io.EOF) { // the handler ended the connection, nothing before it
				t.Fatal(err)
			}
			var entries []string
			for line := range strings.Lines(s.logs.String()) {
				if strings.Contains(line, "ERROR") {
					entries = append(entries, line)
				}
			}
			if len(entries) != tc.logged || tc.logged == 1 && (!strings.Contains(entries[0], "a request ended with an internal error") || !strings.Contains(entries[0], tc.name) || !strings.Contains(entries[0], "panic of type")) {
				t.Errorf("errors in the log = %q", entries)
			}
			if tc.handler != nil && tc.logged == 1 && !strings.Contains(entries[0], "panic_log_test.go:") || strings.Contains(strings.Join(entries, ""), "0x") {
				t.Errorf("the log lacks the place or has arguments: %q", entries)
			}
			if logs := s.logs.String(); strings.Contains(logs, private) || strings.Contains(logs, "panic serving") {
				t.Errorf("the log quotes the request or names the panic twice:\n%s", logs)
			}
		})
	}
}

// The console answers some requests without TLS, before net/http sees one.
func TestAPanicWithoutTLSIsLoggedAsAnError(t *testing.T) {
	t.Parallel()
	const private = "private-value"
	s := newInitializedSite(t)
	a := s.open()
	defer func() { noError(t, a.Close()) }()
	_, err := a.refreshConsoleCertificate(t.Context())
	noError(t, err)
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	noError(t, err)
	l := a.redirectListener(inner, nil, nil).(*httpRedirector)
	l.match = func(string) (string, bool) { return "console.lab.test", true }
	answer := func(r *http.Request) *http.Response {
		if r.URL.Query().Has("abort") {
			panic(http.ErrAbortHandler)
		}
		body, _ := io.ReadAll(r.Body)
		panic(r.URL.String() + r.Header.Get("X-Test") + string(body))
	}
	l.enroll = answer
	l.pki = func(r *http.Request) *http.Response {
		if !strings.HasPrefix(r.URL.Path, "/pki/") {
			return nil
		}
		return answer(r)
	}
	srv := &http.Server{Handler: http.NotFoundHandler(), TLSConfig: &tls.Config{GetCertificate: a.consoleCertificateFor}, ErrorLog: slog.NewLogLogger(a.Log.Handler(), slog.LevelDebug)}
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.ServeTLS(l, "", "") }()
	defer func() { _ = srv.Close(); <-done }()

	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	logged := 0
	for _, tc := range []struct {
		path             string
		redirect, panics bool
	}{
		{"/pki/" + private + "?q=" + private, false, true},
		{"/scep/" + private + "?q=" + private, false, true},
		{"/pki/x?abort", false, false},
		{"/scep/x?abort", false, false},
		{"/" + private, true, false},
	} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+inner.Addr().String()+tc.path, strings.NewReader(private))
		noError(t, err)
		req.Header.Set("X-Test", private)
		res, err := client.Do(req)
		if err == nil {
			_ = res.Body.Close()
		}
		if tc.redirect && (err != nil || res.StatusCode != http.StatusPermanentRedirect || !strings.HasPrefix(res.Header.Get("Location"), "https://console.lab.test:")) {
			t.Errorf("%s: %v %v", tc.path, res, err)
		} else if !tc.redirect && err == nil {
			t.Errorf("%s was answered with %d", tc.path, res.StatusCode)
		}
		if tc.panics {
			logged++
		}
		logs := s.logs.String()
		if strings.Count(logs, "ERROR") != logged || strings.Count(logs, "a request ended with an internal error") != logged || logged > 0 && !strings.Contains(logs, "console_plain_http") ||
			strings.Contains(logs, private) || strings.Contains(logs, "panic serving") {
			t.Errorf("%s: the log is\n%s", tc.path, logs)
		}
	}
}

func serveESTOn(ctx context.Context, a *App, l net.Listener) {
	srv := a.estServer()
	stop := context.AfterFunc(ctx, func() { _ = srv.Close() })
	defer stop()
	_ = srv.ServeTLS(l, "", "")
}
