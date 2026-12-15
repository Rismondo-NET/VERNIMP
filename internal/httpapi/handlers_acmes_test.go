package httpapi

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestManualCSRRequiresConsoleSession(t *testing.T) {
	t.Parallel()
	s := &Server{Service: &lifecycle.Service{}}
	for _, tc := range []struct {
		name, path string
		handle     func(*call) (int, any, error)
	}{
		{"prepare", "/api/v1/csr-requests", s.prepareCSR},
		{"sign", "/api/v1/csr-requests/draft/sign", s.signCSR},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader("{}"))
			req = req.WithContext(approval.WithMCPToken(t.Context(), "test-token", "admin"))
			req.SetPathValue("id", "draft")
			_, _, err := tc.handle(&call{r: req, user: store.User{ID: "test-admin", Role: "admin"}})
			if !errors.Is(err, errForbidden) {
				t.Fatalf("sessionless CSR %s: %v", tc.name, err)
			}
		})
	}
}
