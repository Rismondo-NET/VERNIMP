package httpapi

import (
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestActionConfirmationRefusesEmptySessionBeforeCheckingProof(t *testing.T) {
	t.Parallel()
	s := &Server{}
	c := &call{r: httptest.NewRequest(http.MethodPost, "/api/v1/approvals", nil),
		user: store.User{IDPTenant: "fixture", IDPSubject: "fixture"}}
	// An inappropriate password from a Microsoft user would produce a different
	// error if the request reached the provider-specific credential checks.
	password := secretField{value: vault.SecretString("test-only")}
	defer password.value.Zero()
	if _, err := s.actionConfirmation(c, password, "", authn.PurposeApproval, "deliver", nil); !errors.Is(err, errForbidden) {
		t.Fatalf("expected the missing session to be refused first, got %v", err)
	}
}

func TestExportConfirmationRechecksSessionInWriteTransaction(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "state.sqlite")
	dbfixture.Seed(t, dbPath)
	db, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	clk := clock.NewFake(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
	auth := authn.New(db, clk, audit.New(db, clk))
	const password = "test-only export password"
	user, err := auth.CreateUser(ctx, "test", "admin", vault.SecretString(password), authz.Admin)
	if err != nil {
		t.Fatal(err)
	}
	session, err := auth.Login(ctx, user.Username, vault.SecretString(password), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Auth: auth, Clock: clk}
	c := &call{w: httptest.NewRecorder(), r: httptest.NewRequest(http.MethodPost, "/bundle", nil).WithContext(ctx),
		user: user, token: session.Token}
	proof, err := s.actionConfirmation(c, secretField{value: vault.SecretString(password)}, "",
		authn.PurposeAdministration, approval.ActionExportKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Tx(ctx, func(tx *sql.Tx) error {
		if err := approval.CheckConfirmation(proof, tx); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id=?`, user.ID); err != nil {
			return err
		}
		return approval.CheckConfirmation(proof, tx)
	}); !errors.Is(err, errForbidden) {
		t.Fatalf("a session ended inside the write transaction must refuse export, got %v", err)
	}
}
