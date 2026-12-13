package app

import (
	"context"
	"net"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
)

// signInRedirect is where the identity provider sends the browser back to: the
// registered address of the console, from public_url or else from the listen
// address (with the first allowed host when it listens on every address).
func signInRedirect(publicURL string, cfg Config) string {
	if publicURL != "" {
		return publicURL + authn.SignInCallbackPath
	}
	host, port, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		return ""
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		if len(cfg.AllowedHosts) == 0 {
			return ""
		}
		host = cfg.AllowedHosts[0]
	}
	address := net.JoinHostPort(host, port)
	if port == "443" {
		address = address[:len(address)-len(":443")]
	}
	return "https://" + address + authn.SignInCallbackPath
}

// watchSignInCertificate raises the alert of an expiring sign-in certificate,
// at start and twice a day.
func (a *App) watchSignInCertificate(ctx context.Context) {
	for {
		if err := a.API.SignIn.CheckCertificate(ctx); err != nil && ctx.Err() == nil {
			a.Log.Error("checking the sign-in certificate failed", "error", err.Error())
		}
		if err := a.Service.Clock.Sleep(ctx, 12*time.Hour); err != nil {
			return
		}
	}
}
