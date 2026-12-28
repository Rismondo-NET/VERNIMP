package app

import (
	"context"
	"crypto/tls"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/scep"
)

// ConditionESTListener is the alert of a configured EST listener that this
// server cannot open.
const ConditionESTListener = "est_listener_closed"

// estOrigin is the address devices use for EST: the name of the console with
// the port of the EST listener.
func estOrigin(cfg Config, publicURL string) string {
	u, err := url.Parse(publicURL)
	if cfg.ESTListen == "" || err != nil || u.Hostname() == "" {
		return ""
	}
	_, port, err := net.SplitHostPort(cfg.ESTListen)
	if err != nil {
		return ""
	}
	return (&url.URL{Scheme: "https", Host: net.JoinHostPort(u.Hostname(), port)}).String()
}

// serveEST keeps the EST listener open until ctx ends. It is separate from the
// console because it asks for a client certificate, which would make a browser
// show a certificate prompt to every person who opens the console.
func (a *App) serveEST(ctx context.Context, requests *runtimeRequests) {
	a.keepListener(ctx, "est", a.Config.ESTListen,
		func() error {
			return a.Audit.CloseAlert(ctx, a.DB.SQL(), "system", "est", ConditionESTListener)
		},
		func() error {
			return a.Audit.RaiseAlert(ctx, a.DB.SQL(), "system", "est", ConditionESTListener,
				"The EST listener on "+a.Config.ESTListen+" is not open. Devices cannot enroll or renew through EST.")
		},
		func(ctx context.Context, l net.Listener) error {
			srv := a.estServer()
			requests.protect(srv)
			announceStop(srv)
			served := make(chan error, 1)
			go func() { served <- srv.ServeTLS(l, "", "") }()
			select {
			case err := <-served:
				return err
			case <-ctx.Done():
				err := drainListener(context.WithoutCancel(ctx), false, srv)
				<-served
				return err
			}
		})
}

// estServer presents the certificates of the console, because devices use its
// name. The handshake only asks for a client certificate. Whether one is needed
// and accepted is decided by the profile (internal/scep).
func (a *App) estServer() *http.Server {
	events := &estListenerLog{app: a, pending: make(map[netip.AddrPort]bool)}
	handler := a.API.ESTHandler()
	if a.updateGate != nil {
		handler = a.updateGate.handler(handler, false)
	}
	return &http.Server{Handler: a.logPanics("est", handler), TLSConfig: &tls.Config{
		// A request can name the connection it was made for (RFC 7030, section 3.5).
		// The value is only defined up to TLS 1.2. Devices with OpenSSL, for example
		// Aruba access points, send it over TLS 1.3 too, where nobody can check it.
		MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
		Time: a.Service.Clock.Now, GetCertificate: a.consoleCertificateFor,
		ClientAuth: tls.RequestClientCert, SessionTicketsDisabled: true,
		// Some clients, strongSwan among them, read an answer with a fixed number of
		// reads. Small first records would cut the certificate off.
		DynamicRecordSizingDisabled: true,
	}, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 45 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10,
		ErrorLog: log.New(events, "", 0), ConnState: events.state}
}

// net/http reports a transport error just before StateClosed. Keep the
// socket address until then so we can tell whether a ClientHello arrived.
type estListenerLog struct {
	app      *App
	mu       sync.Mutex
	watching atomic.Bool
	pending  map[netip.AddrPort]bool // true for a failed client signature, false for an interrupted connection
}

func (l *estListenerLog) watch(peer string, failedKey bool) bool {
	addr, err := netip.ParseAddrPort(peer)
	if err != nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	// Match the maximum number of connections on challenge.Bounded.
	if len(l.pending) < 256 {
		l.pending[addr] = failedKey
		l.watching.Store(true)
		return true
	}
	return false
}

func (l *estListenerLog) Write(line []byte) (int, error) {
	text := strings.TrimSuffix(string(line), "\n")
	// A client chooses the names of the protocols it asks for. Leave that list out of the log.
	quiet, _, _ := strings.Cut(text, " ([")
	l.app.Log.Debug(quiet)
	if rest, ok := strings.CutPrefix(text, "http: TLS handshake error from "); ok {
		peer, reason, ok := strings.Cut(rest, ": ")
		if !ok {
			return len(line), nil
		}
		if reason == "EOF" || strings.HasPrefix(reason, "read tcp ") || strings.HasPrefix(reason, "write tcp ") {
			l.watch(peer, false)
		} else if !strings.HasPrefix(reason, scep.InvalidClientSignature) || !l.watch(peer, true) {
			l.app.API.Unmatched.Handshake(l.app.Service.Clock.Now(), peer, reason)
		}
	}
	return len(line), nil
}

func (l *estListenerLog) state(conn net.Conn, state http.ConnState) {
	if state != http.StateClosed || !l.watching.Load() {
		return
	}
	addr, err := netip.ParseAddrPort(conn.RemoteAddr().String())
	if err != nil {
		return
	}
	l.mu.Lock()
	failedKey, watched := l.pending[addr]
	delete(l.pending, addr)
	l.watching.Store(len(l.pending) != 0)
	l.mu.Unlock()
	c, ok := conn.(*tls.Conn)
	if !watched || !ok {
		return
	}
	cs := c.ConnectionState()
	if failedKey {
		// Only inspect a failed connection after TLS has finished. The
		// presented leaf says nothing about who made this attempt.
		var fingerprint string
		if !cs.HandshakeComplete && len(cs.PeerCertificates) > 0 {
			fingerprint = pki.Fingerprint(cs.PeerCertificates[0])
		}
		l.app.API.Unmatched.KeyFailure(l.app.Service.Clock.Now(), addr.String(), fingerprint)
		return
	}
	// A negotiated version proves a ClientHello arrived. It cannot prove
	// which server messages the device received or why it stopped.
	if cs.Version != 0 && !cs.HandshakeComplete {
		l.app.API.Unmatched.Handshake(l.app.Service.Clock.Now(), addr.String(), "EOF")
	}
}
