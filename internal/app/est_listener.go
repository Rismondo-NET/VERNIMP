package app

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"time"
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
		ErrorLog: slog.NewLogLogger(a.Log.Handler(), slog.LevelDebug)}
}
