package store

import (
	"context"
	"database/sql"
	"strings"
	"testing"
)

// These fields model the caller's append, not an authenticated chain. Build
// negative cases before insertion so no existing audit row needs to change.
type splitActiveEvent struct {
	seq, at                                      int64
	actor, action, kind, id, outcome, prev, hash string
	detail                                       map[string]any
}

func (f inactiveFixture) activationEvent() splitActiveEvent {
	return splitActiveEvent{
		seq: 3, at: 7, actor: "system:migration", action: "platform.activated", kind: "split_attempt",
		id: f.attempt, outcome: "ok", prev: "fixture", hash: "fixture-active",
		detail: map[string]any{"version": 1, "plan_sha256": strings.Repeat("a", 64),
			"flip_seq": 11, "flip_hash": strings.Repeat("b", 64)},
	}
}

func (e splitActiveEvent) appendTo(t *testing.T, tx *sql.Tx) {
	t.Helper()
	_, err := tx.ExecContext(t.Context(), `INSERT INTO main.audit_log
		(seq,ts_ms,actor,action,object_type,object_id,outcome,prev_hash,hash,detail) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		e.seq, e.at, e.actor, e.action, e.kind, e.id, e.outcome, e.prev, e.hash, JSONString(e.detail))
	platformOK(t, err)
}

func newSplitActiveFixture(t *testing.T) inactiveFixture {
	t.Helper()
	f := newInactiveFixture(t)
	tx := inventoryTx(t, f.staged.SQL())
	platformOK(t, finishPlatformFixture(t.Context(), tx, f))
	f.activationEvent().appendTo(t, tx)
	platformOK(t, tx.Commit())
	return f
}

func (f inactiveFixture) checkActive(t *testing.T, tx *sql.Tx, want error) {
	t.Helper()
	before := transientChanges(t, tx)
	if got := CheckSplitActive(t.Context(), tx, f.installation, f.attempt, f.approval, projectTenant, splitAdminNamed); got != want {
		t.Fatalf("active read: got %v, want %v", got, want)
	}
	if transientChanges(t, tx) != before {
		t.Fatal("active check changed the transaction")
	}
}

func TestCheckSplitActiveBoundary(t *testing.T) {
	f := newInactiveFixture(t)
	f.checkActive(t, f.source, ErrConflict) // B
	f.checkPublishSource(t, f.platform, nil)
	f.checkActive(t, f.platform, ErrConflict) // Q
	tx := inventoryTx(t, f.staged.SQL())
	platformOK(t, finishPlatformFixture(t.Context(), tx, f))
	f.activationEvent().appendTo(t, tx)
	checkFinishedPlatform(t, tx, f, 3)
	f.checkActive(t, tx, ErrConflict) // even the matching writer
	f.checkActive(t, splitUsersReader(t, f.staged), ErrConflict)
	platformOK(t, tx.Commit())
	f.checkPublishSource(t, f.platform, nil) // pinned before activation
	f.checkActive(t, f.platform, ErrConflict)
	platformOK(t, f.platform.Rollback())
	platformOK(t, f.staged.Close())

	reader := splitUsersReader(t, f.staged)
	before := trialAudit(t, reader)
	f.checkPublishSource(t, reader, ErrConflict)
	f.checkActive(t, reader, nil)
	f.checkActive(t, reader, nil)
	if !inactiveCheck(t.Context(), reader, `PRAGMA query_only`) || trialAudit(t, reader) != before {
		t.Fatal("reader mode or audit changed")
	}
}

func TestCheckSplitActiveBindings(t *testing.T) {
	f := newSplitActiveFixture(t)
	ctx, tx := t.Context(), splitUsersReader(t, f.staged)
	f.checkActive(t, tx, nil)
	for _, tc := range []struct {
		name, installation, attempt, approval, tenant, admin string
	}{
		{"installation", NewID("inst"), f.attempt, f.approval, projectTenant, splitAdminNamed},
		{"attempt", f.installation, NewID("split"), f.approval, projectTenant, splitAdminNamed},
		{"malformed-attempt", f.installation, "split_bad", f.approval, projectTenant, splitAdminNamed},
		{"approval", f.installation, f.attempt, "", projectTenant, splitAdminNamed},
		{"tenant", f.installation, f.attempt, f.approval, NewID("tenant"), splitAdminNamed},
		{"admin", f.installation, f.attempt, f.approval, projectTenant, splitAdminOther},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := transientChanges(t, tx)
			if CheckSplitActive(ctx, tx, tc.installation, tc.attempt, tc.approval, tc.tenant, tc.admin) != ErrConflict ||
				transientChanges(t, tx) != before {
				t.Fatal("accepted wrong binding or changed transaction")
			}
		})
	}
	// Unlike the attempt ID in the third event, the approval is absent in A.
	platformOK(t, CheckSplitActive(ctx, tx, f.installation, f.attempt, NewID("apv"), projectTenant, splitAdminNamed))
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	check := func(ctx context.Context, reader *sql.Tx) {
		t.Helper()
		if CheckSplitActive(ctx, reader, f.installation, f.attempt, f.approval, projectTenant, splitAdminNamed) != ErrConflict {
			t.Fatal("accepted unavailable context or transaction")
		}
	}
	check(nil, tx)
	check(canceled, tx)
	check(ctx, nil)
	platformOK(t, tx.Rollback())
	check(ctx, tx)
}

func TestCheckSplitActiveFreshness(t *testing.T) {
	f := newSplitActiveFixture(t)
	pinned := splitUsersReader(t, f.staged)
	f.checkActive(t, pinned, nil)
	migrationFixtures(t, f.staged, `INSERT INTO main.audit_log(ts_ms,actor,action,outcome,prev_hash,hash)
		VALUES(8,'fixture','later','ok','fixture-active','later')`)
	f.checkActive(t, pinned, nil)
	f.checkActive(t, splitUsersReader(t, f.staged), ErrConflict)
}
