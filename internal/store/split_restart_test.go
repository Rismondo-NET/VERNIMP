package store

import (
	"context"
	"database/sql"
	"testing"
)

// No usable order, phase tag or approval evidence. Only local metadata.
type restartFixture struct {
	*DB
	role                   DatabaseRole
	instance, installation string
}

func restartOriginal(t *testing.T, tenant bool) restartFixture {
	t.Helper()
	f := restartFixture{DB: open(t), role: DatabaseRole{Role: "combined"}, installation: NewID("inst")}
	f.instance = f.installation
	if tenant {
		f.instance = NewID("inst")
		linked := DatabaseRole{Role: "tenant", TenantID: NewID("tenant"), PlatformInstanceID: f.installation}
		platformOK(t, SetDatabaseRole(t.Context(), f.SQL(), f.role, linked))
		f.role = linked
	}
	_, err := f.SQL().ExecContext(t.Context(), `INSERT INTO main.instance VALUES(1,?,1)`, f.instance)
	platformOK(t, err)
	return f
}

func (f restartFixture) add(t *testing.T, phase string, revision int) {
	t.Helper()
	attempt := NewID("split")
	approval := splitAttemptApproval(t, f.DB, attempt)
	_, err := f.SQL().ExecContext(t.Context(), `UPDATE main.approvals SET action='activate_tenant_separation' WHERE id=?`, approval)
	platformOK(t, err)
	_, err = f.SQL().ExecContext(t.Context(), insertSplitAttemptFixture, attempt, f.installation, approval, []byte{1}, phase, 2, 2, revision)
	platformOK(t, err)
}

func (f restartFixture) check(t *testing.T, tx *sql.Tx, want SplitRestartClass) {
	t.Helper()
	before := transientChanges(t, tx)
	got, err := ClassifySplitRestart(t.Context(), tx, f.role, f.instance)
	var wantErr error
	if want == SplitRestartUnknown {
		wantErr = ErrConflict
	}
	if got != want || err != wantErr || transientChanges(t, tx) != before {
		t.Fatalf("restart class %d, want %d with matching error and no changes", got, want)
	}
}

func TestClassifySplitRestartHistory(t *testing.T) {
	f := restartOriginal(t, false)
	empty := splitUsersReader(t, f.DB)
	f.check(t, empty, SplitRestartEmpty)
	for revision := 1; revision <= 4; revision++ {
		f.add(t, "aborted", revision)
		f.check(t, splitUsersReader(t, f.DB), SplitRestartTerminal)
	}
	history := splitUsersReader(t, f.DB)
	f.check(t, history, SplitRestartTerminal)
	f.add(t, "admitted", 0)
	f.check(t, empty, SplitRestartEmpty)
	f.check(t, history, SplitRestartTerminal)
	fresh := splitUsersReader(t, f.DB)
	f.check(t, fresh, SplitRestartOpen)
	f.check(t, fresh, SplitRestartOpen)
}

func TestClassifySplitRestartUnrelatedApproval(t *testing.T) {
	f := restartOriginal(t, false)
	splitAttemptApproval(t, f.DB, NewID("usr"))
	migrationFixtures(t, f.DB, `INSERT INTO approvals(id,kind,state,action,created_by,created_ms,expires_ms)
		VALUES('apv_'||lower(hex(randomblob(12))),'single_use','active','activate_tenant_separation','fixture',1,3)`)
	f.check(t, splitUsersReader(t, f.DB), SplitRestartEmpty)
	f.add(t, "staging_started", 3)
	migrationFixtures(t, f.DB, `UPDATE split_attempts SET order_body=zeroblob(16384),changed_ms=7`)
	f.check(t, splitUsersReader(t, f.DB), SplitRestartOpen)
}

func TestClassifySplitRestartPhases(t *testing.T) {
	for rev, phase := range []string{"admitted", "publishing_intent", "backup_started", "staging_started", "completed"} {
		t.Run(phase, func(t *testing.T) {
			for _, tenant := range []bool{false, true} {
				f := restartOriginal(t, tenant)
				f.add(t, "aborted", 1)
				f.add(t, phase, rev)
				want := SplitRestartOpen
				switch {
				case tenant && rev < 3, !tenant && rev == 4:
					want = SplitRestartUnknown
				case rev == 4:
					want = SplitRestartTerminal
				}
				f.check(t, splitUsersReader(t, f.DB), want)
			}
		})
	}
}

func TestClassifySplitRestartTerminalCAS(t *testing.T) {
	for _, to := range []string{"aborted", "completed"} {
		t.Run(to, func(t *testing.T) {
			terminal := newTerminalFixture(t, to)
			f := restartFixture{terminal.DB, terminal.step.Role, terminal.step.InstanceID, terminal.installation}
			migrationFixtures(t, f.DB, `UPDATE approvals SET action='activate_tenant_separation'`)
			f.add(t, "aborted", 2)
			pinned := splitUsersReader(t, f.DB)
			f.check(t, pinned, SplitRestartOpen)
			writer := inventoryTx(t, f.SQL())
			platformOK(t, terminal.finish(t.Context(), writer))
			f.check(t, writer, SplitRestartUnknown)
			f.check(t, splitUsersReader(t, f.DB), SplitRestartOpen)
			platformOK(t, writer.Commit())
			f.check(t, pinned, SplitRestartOpen)
			f.check(t, splitUsersReader(t, f.DB), SplitRestartTerminal)
		})
	}
}

func TestClassifySplitRestartInputs(t *testing.T) {
	var zero SplitRestartClass
	if zero != SplitRestartUnknown {
		t.Fatal("zero must mean unknown")
	}
	f := restartOriginal(t, true)
	f.add(t, "staging_started", 3)
	tx := splitUsersReader(t, f.DB)
	f.check(t, tx, SplitRestartOpen)
	for _, change := range []func(*restartFixture){
		func(c *restartFixture) { c.instance = NewID("inst") },
		func(c *restartFixture) { c.role.TenantID = NewID("tenant") },
		func(c *restartFixture) { c.role.PlatformInstanceID = NewID("inst") },
		func(c *restartFixture) { c.role.Preparing = true },
		func(c *restartFixture) { c.role = DatabaseRole{Role: "combined"} },
	} {
		c := f
		change(&c)
		c.check(t, tx, SplitRestartUnknown)
	}
	refuse := func(ctx context.Context, tx *sql.Tx) {
		t.Helper()
		if got, err := ClassifySplitRestart(ctx, tx, f.role, f.instance); got != SplitRestartUnknown || err != ErrConflict {
			t.Fatal("expected neutral refusal")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	refuse(ctx, tx)
	refuse(nil, tx)
	refuse(t.Context(), nil)
	platformOK(t, tx.Rollback())
	refuse(t.Context(), tx)
}
