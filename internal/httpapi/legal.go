package httpapi

import (
	"bytes"
	_ "embed"
	"html/template"
	"net/http"
	"time"

	vernimp "github.com/Rismondo-NET/VERNIMP"
)

// legalSource is the page that offers the source code and the licenses of the
// running version to everyone who can reach the console, signed in or not
// (AGPL-3.0, section 13).
//
//go:embed legal.html
var legalSource string

var (
	legalTemplate = template.Must(template.New("legal").Parse(legalSource))
	legalCSP      = "default-src 'none'; style-src " + styleHash(legalSource) + "; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)

var legalTexts = map[string]string{
	"/legal/LICENSE":             vernimp.License,
	"/legal/NOTICE":              vernimp.Notice,
	"/legal/THIRD-PARTY-NOTICES": vernimp.ThirdPartyNotices,
}

// legalPages answers /legal/ and the three texts from the binary itself, so
// they always belong to the version that runs and need no other server.
func legalPages(version string) http.Handler {
	source, exact := vernimp.SourceOf(version)
	var page bytes.Buffer
	if err := legalTemplate.Execute(&page, struct {
		Version, Source string
		Exact           bool
	}{version, source, exact}); err != nil {
		panic("httpapi: legal.html: " + err.Error())
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if text, ok := legalTexts[r.URL.Path]; ok {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			http.ServeContent(w, r, "", time.Time{}, bytes.NewReader([]byte(text)))
			return
		}
		if r.URL.Path != "/legal/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", legalCSP)
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(page.Bytes()))
	})
}
