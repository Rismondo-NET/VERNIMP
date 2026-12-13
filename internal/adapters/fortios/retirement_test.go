package fortios

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
)

// Keep the real loopback import, reference counts and usage responses. Only
// the indicated CMDB selection read returns incomplete or ambiguous evidence.
type incompleteSelectionRead struct {
	http.RoundTripper
	format, results string
}

func (r incompleteSelectionRead) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodGet || req.URL.Query().Get("format") != r.format {
		return r.RoundTripper.RoundTrip(req)
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(
		`{"status":"success","results":` + r.results + `}`))}, nil
}

func TestRetireDistinguishesExplicitEmptyFromMissingSelectors(t *testing.T) {
	for _, tc := range []struct{ name, format, results string }{
		{"unassigned SAML SP", "name|cert", `[{"name":"branch","cert":"Fortinet_Factory"},{"name":"spare","cert":""}]`},
		{"empty inspection certificate list", "name|server-cert", `[{"name":"unused","server-cert":[]}]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := fortiosdouble.Start(t)
			a, req := New(), request(t)
			tg := target(t, d, d.Token, d.FactoryPin())
			name := delivered(t, a, tg, req)
			tg.HTTP.Transport = incompleteSelectionRead{tg.HTTP.Transport, tc.format, tc.results}
			gates := 0
			err := a.RetireImport(t.Context(), tg, name, req.Fingerprint, func() error { gates++; return nil })
			if err != nil || gates != 1 || d.Calls(fortiosdouble.CallDelete) != 1 {
				t.Fatalf("explicit empty selection: gates=%d deletes=%d err=%v", gates, d.Calls(fortiosdouble.CallDelete), err)
			}
		})
	}
}

func TestRetireRequiresCompleteSelectionReads(t *testing.T) {
	for _, tc := range []struct{ name, format, results string }{
		{"missing administrative listener", "admin-server-cert", `[]`},
		{"null administrative listener", "admin-server-cert", `{"admin-server-cert":null}`},
		{"ambiguous portal", "auth-cert", `[{"auth-cert":"one"},{"auth-cert":"two"}]`},
		{"null SAML selector", "name|cert", `[{"name":"branch","cert":null}]`},
		{"whitespace SAML selector", "name|cert", `[{"name":"branch","cert":" "}]`},
		{"duplicate empty SAML key", "name|cert", `[{"name":"branch","cert":""},{"name":"branch","cert":"one"}]`},
		{"empty administrative listener", "admin-server-cert", `{"admin-server-cert":""}`},
		{"missing SAML field", "name|cert", `[{"name":"branch"}]`},
		{"duplicate SAML key", "name|cert", `[{"name":"branch","cert":"one"},{"name":"branch","cert":"two"}]`},
		{"unknown profile coverage", "name|server-cert", `null`},
		{"null profile references", "name|server-cert", `[{"name":"web","server-cert":null}]`},
		{"unidentified profile entry", "name|server-cert", `[{"server-cert":[{"name":"other"}]}]`},
		{"invalid profile selector", "name|server-cert", `[{"name":"web","server-cert":[{}]}]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := fortiosdouble.Start(t)
			a, req := New(), request(t)
			tg := target(t, d, d.Token, d.FactoryPin())
			name := delivered(t, a, tg, req)
			tg.HTTP.Transport = incompleteSelectionRead{tg.HTTP.Transport, tc.format, tc.results}
			err := a.RetireImport(t.Context(), tg, name, req.Fingerprint, func() error { return nil })
			if err == nil || d.Calls(fortiosdouble.CallDelete) != 0 {
				t.Fatalf("incomplete coverage allowed removal: deletes=%d err=%v", d.Calls(fortiosdouble.CallDelete), err)
			}
		})
	}
}
