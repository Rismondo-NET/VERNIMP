package app

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func pkiOrigin(cfg Config, consoleURL string) string {
	if u, err := url.Parse(consoleURL); err == nil && u.Hostname() != "" {
		host := u.Host
		if u.Port() == "" {
			host = net.JoinHostPort(u.Hostname(), "443")
		}
		return (&url.URL{Scheme: "http", Host: host}).String()
	}
	if len(cfg.AllowedHosts) == 0 {
		return ""
	}
	host := cfg.AllowedHosts[0]
	_, port, _ := net.SplitHostPort(cfg.Listen)
	if port != "" && port != "80" {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return (&url.URL{Scheme: "http", Host: host}).String()
}

var pkiFile = regexp.MustCompile(`^/pki/(ca_[0-9a-f]{24}-g[1-9][0-9]*)\.(crl|crt)$`)

// plainPKI answers only under the PKI path, on both listeners. The console
// redirects all other plaintext requests to HTTPS, including its authentication
// routes. A browser that knows the console opens even an http address of it over
// HTTPS (Strict-Transport-Security), so the same public files answer there too.
func (a *App) plainPKI(r *http.Request) *http.Response {
	if !strings.HasPrefix(r.URL.Path, "/pki/") {
		return nil
	}
	resp := &http.Response{StatusCode: http.StatusNotFound, ProtoMajor: 1, ProtoMinor: 1,
		Close: true, Request: r, Header: make(http.Header), Body: http.NoBody}
	resp.Header.Set("Cache-Control", "no-store")
	resp.Header.Set("X-Content-Type-Options", "nosniff")
	match := pkiFile.FindStringSubmatch(r.URL.Path)
	if match == nil || a.API.CellID != "" {
		return resp
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		resp.StatusCode = http.StatusMethodNotAllowed
		resp.Header.Set("Allow", "GET, HEAD")
		return resp
	}
	ctx, cancel := clock.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	wantCRL := match[2] == "crl"
	now := a.Service.Clock.Now()
	var der []byte
	var crlNext, serveUntil time.Time
	var err error
	if a.cells() != nil {
		if r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
			return resp
		}
		caID, _, _ := strings.Cut(match[1], "-g")
		tenant, lookupErr := store.LookupTenantRoute(ctx, a.Platform.DB.SQL(), "issuing_ca", sha256.Sum256([]byte(caID)))
		if lookupErr != nil || a.API.SessionCell == nil {
			return resp
		}
		cell := a.API.SessionCell(ctx, tenant)
		if cell == nil || cell.CellID != tenant || cell.Auth != a.Auth || cell.SessionCell != nil || cell.Service == nil {
			return resp
		}
		der, crlNext, serveUntil, err = store.CellPublication(ctx, cell.Service.DB, caID, match[1], wantCRL, now)
	} else {
		der, crlNext, serveUntil, err = store.IssuingCAPublication(ctx, a.DB.SQL(), match[1], wantCRL, now)
	}
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			resp.StatusCode = http.StatusServiceUnavailable
		}
		return resp
	}
	mediaType := "application/pkix-cert"
	cacheUntil := now.Add(24 * time.Hour)
	if wantCRL {
		mediaType = "application/pkix-crl"
		cacheUntil = crlNext
	}
	if !serveUntil.IsZero() && serveUntil.Before(cacheUntil) {
		cacheUntil = serveUntil
	}
	resp.StatusCode, resp.ContentLength = http.StatusOK, int64(len(der))
	resp.Header.Set("Content-Type", mediaType)
	resp.Header.Set("Cache-Control", "public, max-age="+strconv.FormatInt(max(0, int64(cacheUntil.Sub(now)/time.Second)), 10))
	if r.Method == http.MethodGet {
		resp.Body = io.NopCloser(bytes.NewReader(der))
	}
	return resp
}
