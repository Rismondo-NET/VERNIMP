package store

import (
	"database/sql"
	"errors"
	"testing"
)

func (f samlAccountStage) stageLocal(t *testing.T, from, writer *sql.Tx) error {
	t.Helper()
	return StageSplitSAMLLocalUsers(t.Context(), from, writer, f.id, cellTestDirectory, f.settings, f.want)
}

func (f samlAccountStage) checkAll(t *testing.T, from, target *sql.Tx) error {
	t.Helper()
	return CheckStagedSplitSAMLUsers(t.Context(), from, target, f.id, cellTestDirectory, f.settings, f.want)
}

func newSAMLLocalStage(t *testing.T) samlAccountStage {
	t.Helper()
	f := newSAMLAccountStage(t)
	f.commitExternal(t)
	return f
}

func (f samlAccountStage) commitExternal(t *testing.T) {
	t.Helper()
	from, writer := splitUsersReader(t, f.source), inventoryTx(t, f.writerDB(t).SQL())
	platformOK(t, f.stage(t, from, writer))
	if f.stageLocal(t, from, writer) != ErrConflict || transientChanges(t, writer) != int64(len(f.want)) {
		t.Fatal("accepted uncommitted external accounts")
	}
	platformOK(t, writer.Commit())
	platformOK(t, from.Rollback())
}

func (f samlAccountStage) checkedSource(t *testing.T) *sql.Tx {
	t.Helper()
	from, prior := splitUsersReader(t, f.source), splitUsersReader(t, f.target)
	platformOK(t, f.check(t, from, prior))
	platformOK(t, prior.Rollback())
	return from
}

func TestStageSplitSAMLLocalUsers(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newSAMLLocalStage(t)
	from, pinned := f.checkedSource(t), splitUsersReader(t, f.target)
	splitUsersCount(t, pinned, len(f.want))
	writer := inventoryTx(t, f.writerDB(t).SQL())
	if CheckSplitUsers(ctx, from) != ErrConflict || StageSplitUsers(ctx, from, writer) != ErrConflict || transientChanges(t, writer) != 0 {
		t.Fatal("ordinary local-only gate changed")
	}
	platformOK(t, f.stageLocal(t, from, writer))
	if f.checkAll(t, from, writer) != ErrConflict || transientChanges(t, writer) != 6 || transientChanges(t, from) != 0 {
		t.Fatal("writer accepted as fresh reader or unexpected change count")
	}
	platformOK(t, f.check(t, from, splitUsersReader(t, f.target)))
	platformOK(t, writer.Commit())
	from, fresh := splitUsersReader(t, f.source), splitUsersReader(t, f.target)
	if f.checkAll(t, from, pinned) != ErrConflict || f.check(t, from, fresh) != ErrConflict ||
		CheckStagedSplitSAMLSettings(ctx, from, fresh, f.id, cellTestDirectory, f.settings) != ErrConflict {
		t.Fatal("accepted an earlier or later stage at the wrong boundary")
	}
	platformOK(t, f.checkAll(t, from, fresh))
	splitUsersCount(t, fresh, 6+len(f.want))
	for _, id := range []string{"a", "b", "c", "d", "e", "f"} {
		before, err := GetUser(ctx, from, id)
		platformOK(t, err)
		after, err := GetUser(ctx, fresh, id)
		if err != nil || before.ID != after.ID || before.Username != after.Username || before.Role != after.Role ||
			before.Disabled != after.Disabled || before.Retired != after.Retired || before.Created != after.Created ||
			before.PasswordHash != after.PasswordHash || before.DisplayName != after.DisplayName || after.External() ||
			after.IDPTenant != "" || after.IDPLogin != "" {
			t.Fatal("local row changed")
		}
	}
	for _, a := range f.want {
		before, err := GetUser(ctx, pinned, a.UserID)
		platformOK(t, err)
		after, err := GetUser(ctx, fresh, a.UserID)
		if err != nil || after.IDPTenant != a.IDPTenant || after.IDPSubject != a.IDPSubject || after.Username != before.Username ||
			after.Created != before.Created || after.Disabled != before.Disabled || after.Role != RequestOnlyRole ||
			after.PasswordHash != "" || after.Retired || after.IDPLogin != "" || after.DisplayName != "" {
			t.Fatal("external account changed")
		}
	}
	if !inactiveCheck(ctx, fresh, `SELECT NOT EXISTS(SELECT 1 FROM users WHERE directory_verified_ms IS NOT NULL)
		AND NOT EXISTS(SELECT 1 FROM tenants) AND NOT EXISTS(SELECT 1 FROM tenant_members)
		AND NOT EXISTS(SELECT 1 FROM tenant_role_mappings) AND NOT EXISTS(SELECT 1 FROM platform_verified_groups)
		AND NOT EXISTS(SELECT 1 FROM sessions) AND NOT EXISTS(SELECT 1 FROM sign_in_flows)
		AND NOT EXISTS(SELECT 1 FROM verified_team_groups) AND NOT EXISTS(SELECT 1 FROM team_member_sources)
		AND NOT EXISTS(SELECT 1 FROM mcp_tokens) AND NOT EXISTS(SELECT 1 FROM audit_log)
		AND EXISTS(SELECT 1 FROM database_role WHERE role='platform' AND preparing=1)`) ||
		transientChanges(t, from) != 0 || transientChanges(t, fresh) != 0 {
		t.Fatal("unexpected authority, history or writes")
	}
	replay := inventoryTx(t, f.writerDB(t).SQL())
	if f.stageLocal(t, from, replay) != ErrConflict || transientChanges(t, replay) != 0 {
		t.Fatal("replayed local inserts")
	}
}

func TestStageSplitSAMLLocalUsersRollback(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	for _, fault := range []string{"downstream", "insert", "readback"} {
		t.Run(fault, func(t *testing.T) {
			f := newSAMLAccountStage(t)
			stop := errors.New("synthetic downstream failure")
			wantErr, writes := error(stop), int64(6)
			switch fault {
			case "readback":
				// Only the local display label is numeric. All six inserts
				// succeed but SQLite changes its representation in this fixture.
				migrationFixtures(t, f.source, `UPDATE users SET display_name='001' WHERE id='f'`)
				changeEmptySAMLUsersType(t, f.target, "display_name TEXT", "display_name INTEGER")
				wantErr = ErrConflict
			case "insert":
				// The first local row fits. The second violates a fixture-only
				// uniqueness constraint; no external row participates.
				migrationFixtures(t, f.target, `CREATE UNIQUE INDEX fixture ON users(idp_tenant) WHERE idp_subject=''`)
				wantErr, writes = ErrConflict, 1
			}
			f.commitExternal(t)
			from := f.checkedSource(t)
			err := f.writerDB(t).Tx(ctx, func(writer *sql.Tx) error {
				err := f.stageLocal(t, from, writer)
				if transientChanges(t, writer) != writes {
					t.Fatal("unexpected rollback boundary")
				}
				if err != nil {
					return err
				}
				return stop
			})
			if err != wantErr {
				t.Fatal("unexpected staging failure")
			}
			fresh := splitUsersReader(t, f.target)
			splitUsersCount(t, fresh, len(f.want))
			platformOK(t, f.check(t, splitUsersReader(t, f.source), fresh))
			if f.checkAll(t, from, fresh) != ErrConflict {
				t.Fatal("rolled back projection accepted as complete")
			}
		})
	}
}
