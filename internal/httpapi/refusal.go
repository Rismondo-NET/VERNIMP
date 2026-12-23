package httpapi

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"html/template"
	"net/http"
	"net/url"
	"strings"
)

// refusalSource is the page a browser gets when it reaches the console under a
// name the console does not serve. It is self-contained on purpose: no
// stylesheet, script, font or image is fetched, because nothing else is served
// to that host name. The colours are the ones of web/brand/brand.json and the
// console's theme (the test of this file compares them).
//
//go:embed refusal.html
var refusalSource string

var refusalTemplate = template.Must(template.New("refusal").Parse(refusalSource))

// refusalStyleHash is the CSP hash of the page's one style element.
var refusalStyleHash = styleHash(refusalSource)

func styleHash(page string) string {
	const open, closing = "<style>", "</style>"
	i := strings.Index(page, open)
	j := strings.Index(page, closing)
	if i < 0 || j < i {
		panic("httpapi: the page has no style element")
	}
	// A browser reads CRLF as LF before it hashes the element.
	sum := sha256.Sum256([]byte(strings.ReplaceAll(page[i+len(open):j], "\r\n", "\n")))
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}

// refusalCSP lets the page style itself and nothing else.
var refusalCSP = "default-src 'none'; style-src " + refusalStyleHash + "; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// RefusalPage renders the page of a refused host name. publicURL is the
// console's own HTTPS origin (the configured public_url, already validated) and
// is offered as a link when it is not empty. Nothing of the request goes into
// the page: neither the Host header nor the path.
func RefusalPage(publicURL string) []byte {
	var link string
	if u, err := url.Parse(publicURL); err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil {
		link = u.String()
	}
	var b bytes.Buffer
	if err := refusalTemplate.Execute(&b, struct{ Link string }{link}); err != nil {
		// The template and its one value are fixed; this is not reachable.
		return []byte("This console isn't available at this address.")
	}
	return b.Bytes()
}

// SetRefusalHeaders sets the headers of the refusal page on h.
func SetRefusalHeaders(h http.Header) {
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", refusalCSP)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Add("Vary", "Accept")
}

// wantsPage reports whether a request is a browser's navigation: a GET or HEAD
// that accepts HTML. Everything else is an API client and gets JSON.
func wantsPage(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	for _, accept := range r.Header.Values("Accept") {
		for _, part := range strings.Split(accept, ",") {
			mt, _, _ := strings.Cut(part, ";")
			if strings.EqualFold(strings.TrimSpace(mt), "text/html") {
				return true
			}
		}
	}
	return false
}
