package httpapi

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRequestTrackingHeaders(t *testing.T) {
	a, b := strings.Repeat("a", 32), strings.Repeat("b", 32)
	for _, tc := range []struct {
		action  string
		headers []string
		ok      bool
	}{
		{"certificate-requests", nil, true}, {"certificate-requests", []string{a}, true},
		{"certificate-requests", []string{a + "," + b}, false}, {"certificate-requests", []string{a, a}, false},
		{"poll", []string{a + "," + b}, true}, {"poll", []string{a + "," + a}, false}, {"poll", []string{a, b}, false},
		{"poll", []string{strings.ToUpper(a)}, false}, {"poll", []string{""}, false}, {"renew", []string{a}, false},
	} {
		body := `{"destination":"auto"}`
		if tc.action == "poll" {
			body = `{"agent_version":"test"}`
		}
		r := httptest.NewRequest("POST", "/", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		for _, h := range tc.headers {
			r.Header.Add("Vernimp-Request-Tags", h)
		}
		in, err := decodeWorker(&call{r: r, w: httptest.NewRecorder()}, tc.action)
		if (err == nil) != tc.ok || tc.ok && in.RequestTags != strings.Join(tc.headers, ",") {
			t.Errorf("%s %q: %v", tc.action, tc.headers, err)
		}
	}
}
