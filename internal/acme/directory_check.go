package acme

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// DirectoryCheck reports only observations made during this GET. Account state
// is local. No account key, EAB credential or CA-supplied text leaves the probe.
type DirectoryCheck struct {
	Result            string `json:"result"`
	AccountRegistered bool   `json:"accountRegistered"`
}

// CheckDirectory shares issuance's pinned transport, without its clock observer,
// signer or registration path. Never follow links from a test response.
func (s *Issuer) CheckDirectory(ctx context.Context, ca store.CAProfile) DirectoryCheck {
	out := DirectoryCheck{Result: "blocked", AccountRegistered: ca.AccountURL != ""}
	if ca.Source != store.CASourceACME || ca.Status != store.StatusOK || s.Environments.CheckStaging(ca.Environment, ca.DirectoryURL) != nil {
		return out
	}
	ctx, cancel := clock.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ca.DirectoryURL, nil)
	if err != nil || req.URL.Scheme != "https" || req.URL.User != nil || req.URL.Hostname() == "" {
		return out
	}
	hc, err := s.caHTTPClient(ca)
	if err != nil {
		return out
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req.Header.Set("User-Agent", userAgent)
	req.Close = true
	resp, err := hc.Do(req)
	if err != nil {
		var trust *tls.CertificateVerificationError
		switch {
		case errors.Is(err, netguard.ErrRefused):
		case errors.As(err, &trust):
			out.Result = "untrusted"
		default:
			out.Result = "unreachable"
		}
		return out
	}
	defer resp.Body.Close()
	out.Result = "invalid_directory"
	if resp.StatusCode == http.StatusTooManyRequests {
		out.Result = "rate_limited"
		return out
	}
	if resp.StatusCode != http.StatusOK {
		return out
	}
	const limit = 256 << 10
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(body) > limit {
		return out
	}
	var directory struct{ NewNonce, NewAccount, NewOrder string }
	if json.Unmarshal(body, &directory) != nil {
		return out
	}
	for _, endpoint := range []string{directory.NewNonce, directory.NewAccount, directory.NewOrder} {
		u, err := url.Parse(endpoint)
		if err != nil || u.Scheme != "https" || u.User != nil || !strings.EqualFold(u.Hostname(), req.URL.Hostname()) ||
			(ca.PrivateDirectory && !strings.EqualFold(u.Host, req.URL.Host)) {
			return out
		}
	}
	out.Result = "ok"
	return out
}
