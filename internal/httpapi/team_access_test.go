package httpapi

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

func TestTeamJobAndAlertVisibilityFailsClosedWhenOwnerLookupFails_M23(t *testing.T) {
	t.Parallel()
	dbPath := filepath.Join(t.TempDir(), "teams.db")
	dbfixture.Seed(t, dbPath)
	db, err := store.Open(t.Context(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	server := &Server{Service: &lifecycle.Service{DB: db}}
	user := store.User{Role: string(authz.Scoped), TeamGrants: []store.TeamGrant{{TeamID: "engineering", Access: authz.TeamRead}}}
	ctx := authz.WithReadScope(t.Context(), authz.Scope{Global: authz.Scoped, Teams: user.TeamGrants})
	request := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/jobs", nil)
	if visible, err := server.visibleTeamResource(&call{r: request, user: user}, "certificate", "crt_missing"); visible || err == nil {
		t.Fatalf("an unavailable owner lookup yielded visible=%v, error=%v", visible, err)
	}
}
