package audit

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func newWriter(t *testing.T) (*Writer, *store.DB) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "v.db")
	dbfixture.Seed(t, dbPath)
	db, err := store.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return New(db, clock.NewFake(clock.Real().Now())), db
}

func TestChainAppendsAndVerifies(t *testing.T) {
	t.Parallel()
	w, _ := newWriter(t)
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		if err := w.Append(ctx, Event{Actor: "u1", Action: "test.action", ObjectType: "thing", ObjectID: "x", Detail: map[string]any{"i": i}}); err != nil {
			t.Fatal(err)
		}
	}
	v, err := w.Verify(ctx)
	if err != nil || !v.OK || v.Rows != 5 || v.Head == GenesisHash {
		t.Fatalf("verify: %+v %v", v, err)
	}
	rows, _ := w.Rows(ctx, 0, 10)
	if len(rows) != 5 || rows[1].PrevHash != rows[0].Hash {
		t.Fatal("rows are not chained")
	}
}

func TestAuditRejectsSecrets(t *testing.T) {
	t.Parallel()
	w, db := newWriter(t)
	const canary = "CANARY-audit-5521"
	err := w.Append(context.Background(), Event{Actor: "u", Action: "a", Detail: map[string]any{"token": vault.SecretString(canary)}})
	if !errors.Is(err, ErrSecretInAudit) {
		t.Fatalf("expected ErrSecretInAudit, got %v", err)
	}
	err = w.Append(context.Background(), Event{Actor: "u", Action: "a", Detail: map[string]any{"nested": map[string]any{"k": []any{vault.SecretString(canary)}}}})
	if !errors.Is(err, ErrSecretInAudit) {
		t.Fatalf("nested: expected ErrSecretInAudit, got %v", err)
	}
	var n int
	_ = db.SQL().QueryRow(`SELECT COUNT(*) FROM audit_log`).Scan(&n)
	if n != 0 {
		t.Fatalf("rejected events must not be written, found %d rows", n)
	}
}

func TestAuditIsAppendOnlyAndTamperEvident(t *testing.T) {
	t.Parallel()
	w, db := newWriter(t)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		_ = w.Append(ctx, Event{Actor: "u", Action: "a"})
	}
	if _, err := db.SQL().Exec(`UPDATE audit_log SET actor='mallory' WHERE seq=2`); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("update must be refused, got %v", err)
	}
	if _, err := db.SQL().Exec(`DELETE FROM audit_log WHERE seq=2`); err == nil {
		t.Fatal("delete must be refused")
	}
	// Someone with direct database access removes the guard and edits a row.
	if _, err := db.SQL().Exec(`DROP TRIGGER audit_log_no_update`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SQL().Exec(`UPDATE audit_log SET actor='mallory' WHERE seq=2`); err != nil {
		t.Fatal(err)
	}
	v, err := w.Verify(ctx)
	if err != nil || v.OK || v.BrokenAt != 2 {
		t.Fatalf("tampering must be detected at seq 2, got %+v %v", v, err)
	}
}

func fiveRows(t *testing.T) (*Writer, *store.DB) {
	t.Helper()
	w, db := newWriter(t)
	for i := 0; i < 5; i++ {
		if err := w.Append(context.Background(), Event{Actor: "u", Action: "a", Detail: map[string]any{"i": i}}); err != nil {
			t.Fatal(err)
		}
	}
	return w, db
}

func dropGuards(t *testing.T, db *store.DB) {
	t.Helper()
	for _, trigger := range []string{"audit_log_no_update", "audit_log_no_delete"} {
		if _, err := db.SQL().Exec(`DROP TRIGGER ` + trigger); err != nil {
			t.Fatal(err)
		}
	}
}

func TestHeadVerifiesTheWholeChainAndNamesItsEnd(t *testing.T) {
	t.Parallel()
	w, _ := fiveRows(t)
	h, err := w.Head(context.Background())
	if err != nil || h.Seq != 5 || h.Rows != 5 || len(h.Hash) != 64 || h.Hash == GenesisHash {
		t.Fatalf("head: %+v %v", h, err)
	}
	if err := w.CheckAnchor(context.Background(), h.Seq, h.Hash); err != nil {
		t.Errorf("an unchanged chain against its own head: %v", err)
	}
	// The chain grows; the old head is still part of it.
	_ = w.Append(context.Background(), Event{Actor: "u", Action: "later"})
	if err := w.CheckAnchor(context.Background(), h.Seq, h.Hash); err != nil {
		t.Errorf("a longer chain against an earlier head: %v", err)
	}
}

func TestModifiedRowIsDetected(t *testing.T) {
	t.Parallel()
	w, db := fiveRows(t)
	dropGuards(t, db)
	if _, err := db.SQL().Exec(`UPDATE audit_log SET detail='{"i":99}' WHERE seq=3`); err != nil {
		t.Fatal(err)
	}
	_, err := w.Head(context.Background())
	if !errors.Is(err, ErrChainBroken) || !strings.Contains(err.Error(), "3") {
		t.Fatalf("head after a modified row: %v", err)
	}
	if v, _ := w.Verify(context.Background()); v.OK || v.BrokenAt != 3 {
		t.Errorf("verify: %+v", v)
	}
}

func TestRemovedMiddleRowIsDetected(t *testing.T) {
	t.Parallel()
	w, db := fiveRows(t)
	dropGuards(t, db)
	if _, err := db.SQL().Exec(`DELETE FROM audit_log WHERE seq=3`); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Head(context.Background()); !errors.Is(err, ErrChainBroken) {
		t.Fatalf("head after a removed row: %v", err)
	}
	if v, _ := w.Verify(context.Background()); v.OK || v.BrokenAt != 4 {
		t.Errorf("verify: %+v", v)
	}
}

// Removing the newest rows leaves a chain that verifies; only a head kept
// elsewhere shows it.
func TestRemovedNewestRowsAreDetectedAgainstAnEarlierHead(t *testing.T) {
	t.Parallel()
	w, db := fiveRows(t)
	ctx := context.Background()
	h, err := w.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	dropGuards(t, db)
	if _, err := db.SQL().Exec(`DELETE FROM audit_log WHERE seq>3`); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Head(ctx); err != nil {
		t.Fatalf("the shortened chain verifies on its own: %v", err)
	}
	if err := w.CheckAnchor(ctx, h.Seq, h.Hash); !errors.Is(err, ErrChainBroken) {
		t.Errorf("the anchor did not notice the missing rows: %v", err)
	}
	// Rewriting the rows after the anchor with other content is noticed too.
	_ = w.Append(ctx, Event{Actor: "u", Action: "x"})
	_ = w.Append(ctx, Event{Actor: "u", Action: "y"})
	if err := w.CheckAnchor(ctx, h.Seq, h.Hash); !errors.Is(err, ErrChainBroken) {
		t.Errorf("a rewritten tail passed: %v", err)
	}
}
