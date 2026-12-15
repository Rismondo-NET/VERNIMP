package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

func TestTeamAuthorizationRechecksInsideMutationTransaction_M20(t *testing.T) {
	t.Parallel()
	dbPath := filepath.Join(t.TempDir(), "teams.db")
	dbfixture.Seed(t, dbPath)
	db, err := store.Open(t.Context(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx, err := withTeamAuthorization(t.Context(), db.SQL(), func(_ context.Context, q store.Querier) (string, error) {
		if _, inTx := q.(*sql.Tx); inTx {
			return "", authz.ErrRole // Model ownership changing between preview and admission.
		}
		return "engineering", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	err = db.Tx(ctx, func(tx *sql.Tx) error { return recheckTeamAuthorization(ctx, tx) })
	if !errors.Is(err, authz.ErrRole) {
		t.Fatalf("the mutation transaction missed the changed ownership: %v", err)
	}
}
