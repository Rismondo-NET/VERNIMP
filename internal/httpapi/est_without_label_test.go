package httpapi

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Where tenants share the EST listener, the address without a label says
// nothing about the tenant. It then reaches no tenant, and no profile can be
// turned on for it; turning one off stays possible.
func TestESTWithoutLabelOnlyWhereUnambiguous(t *testing.T) {
	edge := &Server{SessionCell: func(context.Context, string) *Server {
		t.Fatal("the address without a label looked up a tenant")
		return nil
	}}
	r := httptest.NewRequest("POST", "https://est.example.test/.well-known/est/simpleenroll", nil)
	if edge.SCEPFor(r) != nil {
		t.Fatal("the edge chose a tenant without a label")
	}
	if (&Server{}).withoutLabelOffered() != true {
		t.Fatal("a server without tenants should offer it")
	}
	admin := store.User{ID: "admin", Role: "admin"}
	for _, s := range []*Server{edge, {CellID: "ten_1"}} {
		if s.withoutLabelOffered() {
			t.Fatal("offered where tenants share the address")
		}
		req := httptest.NewRequest("PUT", "/api/v1/scep-profiles/est_1/without-label", strings.NewReader(`{"on":true,"current":""}`))
		req.SetPathValue("id", "est_1")
		if _, _, err := s.setSCEPWithoutLabel(&call{r: req, user: admin, token: "t"}); !errors.Is(err, lifecycle.ErrConflict) {
			t.Fatalf("turned on where tenants share the address: %v", err)
		}
	}
	req := httptest.NewRequest("PUT", "/api/v1/scep-profiles/est_1/without-label", strings.NewReader(`{"on":true}`))
	req.SetPathValue("id", "est_1")
	if _, _, err := (&Server{}).setSCEPWithoutLabel(&call{r: req, user: admin, token: "t"}); !errors.Is(err, errBadRequest) {
		t.Fatalf("without current: %v", err)
	}
}
