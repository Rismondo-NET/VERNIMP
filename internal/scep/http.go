// Package scep implements one isolated, single-enrollment lab exercise.
// Nothing here opens a listener or registers a route.
package scep

import (
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

const (
	Path       = "/cgi-bin/pkiclient.exe"
	pkiType    = "application/x-pki-message"
	maxMessage = 64 << 10
)

// Require a direct HTTPS connection on loopback. Do not trust proxy headers.
func local(r *http.Request) bool {
	addr, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr)
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	return r.TLS != nil && ok && addr.IP.IsLoopback() && err == nil && peer.Addr().IsLoopback() &&
		r.Host == addr.String()
}

func (l *lab) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if !local(r) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if r.URL.EscapedPath() != Path {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if !current(l.ca, l.clock.Now()) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}

	// Only the literal operations are accepted. No duplicate parameters,
	// PKI messages in URLs, CA selector or unparsed query suffix.
	switch r.URL.RawQuery {
	case "operation=GetCACaps", "operation=GetCACert", "operation=GetCACert&message=":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.ContentLength != 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.URL.RawQuery == "operation=GetCACaps" {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, "AES\r\nPOSTPKIOperation\r\nSHA-256\r\n")
			return
		}
		w.Header().Set("Content-Type", "application/x-x509-ca-cert")
		_, _ = w.Write(l.ca.Raw)
	case "operation=PKIOperation":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if len(r.Header.Values("Content-Type")) != 1 || !strings.EqualFold(r.Header.Get("Content-Type"), pkiType) ||
			len(r.Header.Values("Content-Encoding")) != 0 {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, maxMessage+1))
		if len(raw) > maxMessage {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		if err != nil || len(raw) == 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		status, reply := l.enroll(raw)
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		w.Header().Set("Content-Type", pkiType)
		_, _ = w.Write(reply)
	default:
		w.WriteHeader(http.StatusBadRequest)
	}
}
