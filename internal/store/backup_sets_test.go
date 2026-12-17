package store

import (
	"database/sql"
	"errors"
	"testing"
)

func TestBackupSetIntentAndRetentionHistory(t *testing.T) {
	db := platformFixture(t)
	ctx, q := t.Context(), db.SQL()
	begin := func(id string) error {
		return db.Tx(ctx, func(tx *sql.Tx) error {
			if err := CreateBackupSet(ctx, tx, id, []string{"a", "b"}, T(1)); err != nil {
				return err
			}
			return BackupIntent(ctx, tx, id, "plan", "installation", "expected", T(1))
		})
	}
	for _, id := range []string{"first", "second", "third"} {
		platformOK(t, begin(id))
		at := T(3)
		if id == "first" {
			at = T(7)
		}
		platformOK(t, FinishBackupMember(ctx, q, BackupSetMember{SetID: id, Target: "a", State: "success", Finished: at, Archive: "example-" + id, SHA256: [32]byte{1}}))
		if id != "third" {
			platformOK(t, FinishBackupMember(ctx, q, BackupSetMember{SetID: id, Target: "b", State: "failed", Finished: T(4)}))
			platformOK(t, FinishBackupSet(ctx, q, id, T(9)))
		}
	}
	pending, err := PendingBackupSets(ctx, q)
	platformOK(t, err)
	if len(pending) != 1 || pending[0].ID != "third" {
		t.Fatal("pending selection")
	}
	history, err := SuccessfulBackups(ctx, q, "a")
	platformOK(t, err)
	if len(history) != 2 || history[0].SetID != "first" || history[1].SetID != "second" {
		t.Fatal("expected terminal successes in descending finish order")
	}
	history, err = SuccessfulBackups(ctx, q, "b")
	platformOK(t, err)
	if len(history) != 0 {
		t.Fatal("failed or pending member eligible for pruning")
	}
	for _, value := range []string{"prior", "current"} {
		platformOK(t, BackupIntent(ctx, q, "third", "publish", "b", value, T(8)))
	}
	for _, test := range []struct{ step, key, want string }{{"plan", "installation", "expected"}, {"publish", "b", "current"}} {
		got, err := LastBackupIntent(ctx, q, "third", test.step, test.key)
		platformOK(t, err)
		if got != test.want {
			t.Fatal("wrong intent")
		}
	}
	if _, err := LastBackupIntent(ctx, q, "third", "publish", "a"); !errors.Is(err, ErrNotFound) {
		t.Fatal("crossed targets")
	}
}
