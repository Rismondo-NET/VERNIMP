package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestCertManagerPreviewAccess(t *testing.T) {
	s := &Server{Service: &lifecycle.Service{}}
	for _, tc := range []struct {
		name, role, session, body string
		want                      error
	}{
		{"session required", "admin", "", "{}", errForbidden},
		{"viewer", "viewer", "synthetic", "{}", authz.ErrRole},
		{"operator", "operator", "synthetic", "{}", authz.ErrRole},
		{"no secret values", "admin", "synthetic", `{"hmacKey":"do-not-echo"}`, errBadRequest},
		{"no directory override", "admin", "synthetic", `{"server":"do-not-echo"}`, errBadRequest},
		{"no bypass", "admin", "synthetic", `{"skipTLSVerify":true}`, errBadRequest},
		{"no inline TSIG", "admin", "synthetic", `{"rfc2136":{"tsigSecret":"do-not-echo"}}`, errBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/v1/acme-profiles/example/cert-manager", strings.NewReader(tc.body))
			req.SetPathValue("id", "example")
			_, body, err := s.previewCertManager(&call{r: req, token: tc.session, user: store.User{ID: "test", Role: tc.role}})
			if body != nil || !errors.Is(err, tc.want) || strings.Contains(err.Error(), "do-not-echo") {
				t.Fatal("request did not fail safely")
			}
		})
	}
}

func TestCertManagerExamplesOpenAPI(t *testing.T) {
	doc, err := openapi3.NewLoader().LoadFromFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	op := doc.Paths.Value("/api/v1/acme-profiles/{id}/cert-manager").Post
	input := op.RequestBody.Value.Content.Get("application/json").Schema.Value
	output := op.Responses.Value("200").Value.Content.Get("application/json").Schema.Value
	example := func(name string) map[string]any {
		t.Helper()
		data, err := os.ReadFile("../../docs/operations/cert-manager/" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		var v map[string]any
		if err := json.Unmarshal(data, &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	httpIn, dnsIn := example("http01"), example("dns01")
	for _, in := range []map[string]any{httpIn, dnsIn} {
		if err := input.VisitJSON(in); err != nil {
			t.Fatal(err)
		}
	}
	httpIn["rfc2136"] = dnsIn["rfc2136"]
	if input.VisitJSON(httpIn) == nil {
		t.Fatal("schema accepted both solvers")
	}
	delete(dnsIn, "systemTrust")
	if input.VisitJSON(dnsIn) == nil {
		t.Fatal("schema accepted missing trust choice")
	}
	if err := output.VisitJSON(map[string]any{"issuer": example("issuer"), "certificate": example("certificate")}); err != nil {
		t.Fatal(err)
	}
}
