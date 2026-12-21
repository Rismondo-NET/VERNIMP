package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Exercise the child endpoint independently of tool discovery and the platform
// role ceiling. An admin is allowed both actions; neither real handler runs.
func TestSplitMCPChildEndpoint(t *testing.T) {
	s := &Server{CellID: "alpha"}
	ctx := context.WithValue(t.Context(), mcpCallerKey{}, store.User{ID: "fixture-admin", Role: "admin"})
	for _, tc := range []struct {
		key  string
		want int
	}{
		{"GET /api/v1/certificates", http.StatusNoContent},
		{"GET /api/v1/tenants", http.StatusNotFound},
		{"POST /api/v1/certificates/{id}/force-renew", http.StatusNotFound},
	} {
		t.Run(tc.key, func(t *testing.T) {
			for _, rt := range s.routes() {
				if rt.method+" "+rt.path != tc.key {
					continue
				}
				called := false
				rt.handle = func(*call) (int, any, error) {
					called = true
					return http.StatusNoContent, nil, nil
				}
				r := httptest.NewRequestWithContext(ctx, rt.method, rt.path, nil)
				w := &mcpResponse{ResponseRecorder: httptest.NewRecorder()}
				s.endpoint(rt).ServeHTTP(w, r)
				if w.Code != tc.want || called != (tc.want == http.StatusNoContent) {
					t.Fatalf("child MCP endpoint: status %d, want %d; handler called: %t", w.Code, tc.want, called)
				}
				return
			}
			t.Fatal("missing API route")
		})
	}
}
