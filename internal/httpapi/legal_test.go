package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	vernimp "github.com/Rismondo-NET/VERNIMP"
)

func TestLegalPagesOfferTheSourceOfTheRunningVersion(t *testing.T) {
	t.Parallel()
	commit := strings.Repeat("ab", 20)
	for version, want := range map[string]string{
		"0.1.43":                          `href="` + vernimp.SourceURL + `/tree/v0.1.43"`,
		"0.1.43-dev." + commit:            `href="` + vernimp.SourceURL + `/tree/` + commit + `"`,
		"0.1.43-dev." + commit + "+dirty": "Ask whoever runs this console",
		"dev":                             "Ask whoever runs this console",
	} {
		w := httptest.NewRecorder()
		legalPages(version).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/legal/", nil))
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), want) || !strings.Contains(w.Body.String(), "no warranty") {
			t.Errorf("version %s: %d without %q", version, w.Code, want)
		}
		if exact := !strings.Contains(w.Body.String(), "Ask whoever"); exact != strings.Contains(want, "/tree/") {
			t.Errorf("version %s: exact is %v", version, exact)
		}
		if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "style-src 'sha256-") || strings.Contains(csp, "unsafe-inline") {
			t.Errorf("CSP: %s", csp)
		}
	}
}

// A checkout with Windows line endings must not lock the page out of its style.
func TestStyleHashIgnoresWindowsLineEndings(t *testing.T) {
	t.Parallel()
	page := "<style>\na { color: red; }\n</style>"
	if styleHash(page) != styleHash(strings.ReplaceAll(page, "\n", "\r\n")) {
		t.Error("the hash depends on the line endings")
	}
}

// The pages need no session, on the ordinary console handler.
func TestLegalTextsAreServedWithoutSigningIn(t *testing.T) {
	t.Parallel()
	_, console := (&Server{Version: "0.1.43", Static: fstest.MapFS{}}).muxes(nil)
	for path, want := range map[string]string{
		"/legal/": "GNU Affero General Public License", "/legal/LICENSE": vernimp.License,
		"/legal/NOTICE": vernimp.Notice, "/legal/THIRD-PARTY-NOTICES": vernimp.ThirdPartyNotices,
	} {
		w := httptest.NewRecorder()
		console.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), want) {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
	w := httptest.NewRecorder()
	console.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/legal/other", nil))
	if w.Code != http.StatusNotFound {
		t.Errorf("an unknown legal path answers %d", w.Code)
	}
}
