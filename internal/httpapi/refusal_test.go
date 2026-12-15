package httpapi_test

import (
	"encoding/json"
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
)

// The page's colours and mark are the identity of web/brand/brand.json and the
// console's theme; it carries them inline because nothing else is served to a
// host name that is refused. This keeps the two from drifting apart.
func TestRefusalPageUsesTheBrandOfTheConsole(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../../web/brand/brand.json")
	if err != nil {
		t.Fatal(err)
	}
	var brand struct {
		Colours struct{ Accent, Graphite, White string }
	}
	if err := json.Unmarshal(raw, &brand); err != nil {
		t.Fatal(err)
	}
	page := string(httpapi.RefusalPage(""))
	for name, want := range map[string]string{"--accent": brand.Colours.Accent, "--mark": brand.Colours.White} {
		if !strings.Contains(page, name+": "+want+";") {
			t.Errorf("%s is not %s in the page", name, want)
		}
	}
	// In the light scheme the mark is graphite, like mark-light.svg.
	if !strings.Contains(page, "--mark: "+brand.Colours.Graphite+";") {
		t.Errorf("the light mark colour is not %s", brand.Colours.Graphite)
	}
	svg, err := os.ReadFile("../../web/brand/mark-dark.svg")
	if err != nil {
		t.Fatal(err)
	}
	paths := regexp.MustCompile(` d="([^"]+)"`).FindAllStringSubmatch(string(svg), -1)
	if len(paths) != 2 {
		t.Fatalf("mark-dark.svg: %d paths", len(paths))
	}
	for _, p := range paths {
		if !strings.Contains(page, ` d="`+p[1]+`"`) {
			t.Errorf("the page does not draw the mark path %.20s...", p[1])
		}
	}
}

func TestRefusalPageIsSelfContained(t *testing.T) {
	t.Parallel()
	page := string(httpapi.RefusalPage("https://console.lab.example:8443"))
	for _, forbidden := range []string{"<script", "<link", "<img", "<iframe", "@import", "url(", "src=", "http://", "/static/", "/brand/"} {
		if strings.Contains(strings.ToLower(page), forbidden) {
			t.Errorf("the page fetches or runs something: %q", forbidden)
		}
	}
	// Its one style element is the one the CSP allows by hash.
	h := http.Header{}
	httpapi.SetRefusalHeaders(h)
	csp := h.Get("Content-Security-Policy")
	if !strings.HasPrefix(csp, "default-src 'none'") || strings.Contains(csp, "'unsafe-inline'") || !strings.Contains(csp, "style-src 'sha256-") {
		t.Errorf("CSP: %s", csp)
	}
	if strings.Count(page, "<style>") != 1 {
		t.Error("the page has more than one style element")
	}
}

func TestRefusalPageLinksOnlyToAnHTTPSPublicURL(t *testing.T) {
	t.Parallel()
	with := string(httpapi.RefusalPage("https://console.lab.example:8443"))
	if !strings.Contains(with, `href="https://console.lab.example:8443"`) || !strings.Contains(with, "Open the console at https://console.lab.example:8443") {
		t.Errorf("no link to the public URL:\n%s", with)
	}
	for _, bad := range []string{"", "http://console.lab.example", "javascript:alert(1)", "https://user:pass@console.lab.example", "//console.lab.example"} {
		if page := string(httpapi.RefusalPage(bad)); strings.Contains(page, "Open the console") || strings.Contains(page, "href=") {
			t.Errorf("a link was made for %q", bad)
		}
	}
	for _, page := range []string{with, string(httpapi.RefusalPage(""))} {
		if !strings.Contains(page, "<title>This console isn't available at this address</title>") {
			t.Error("the title is not the one asked for")
		}
	}
}
