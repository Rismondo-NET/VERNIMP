package store

import (
	"database/sql"
	"testing"
)

const samlLockedAdmin = "usr_000000000000000000000010"

// Test-only bridge for the real authn writer in package store_test. No
// production dependency from store to authn. Only synthetic account records.
func StagedSAMLAccessFixture(t *testing.T, roles *EntraRoles, empty bool) (*DB, *DB, string, SignInSettings, []SplitSAMLAccount, string) {
	t.Helper()
	initial := initialSAMLAccounts
	if empty {
		initial = initialEmptySAMLAccounts
	}
	f := stagedSAMLAccess(t, initial(t), roles)
	return f.source, f.target, f.id, f.settings, f.want, splitAdminOther
}

func stagedSAMLAccess(t *testing.T, f samlAccountStage, roles *EntraRoles) samlAccountStage {
	t.Helper()
	ctx := t.Context()
	f.settings.Roles = roles
	platformOK(t, PutSignInSettings(ctx, f.source.SQL(), f.settings))
	migrationFixtures(t, f.source, `INSERT INTO users(id,username,password_hash,role,disabled,created_ms)
		SELECT '`+splitAdminOther+`','chosen',password_hash,'admin',0,17 FROM users WHERE id='a';
		INSERT INTO users(id,username,password_hash,role,disabled,created_ms)
		SELECT '`+samlLockedAdmin+`','suspended',password_hash,'admin',1,18 FROM users WHERE id='b'`)
	f.stageSettings(t)
	if len(f.want) > 0 {
		f.commitExternal(t)
	}
	from, writer := f.checkedSource(t), inventoryTx(t, f.writerDB(t).SQL())
	platformOK(t, f.stageLocal(t, from, writer))
	platformOK(t, writer.Commit())
	platformOK(t, from.Rollback())
	from, to := splitUsersReader(t, f.source), splitUsersReader(t, f.target)
	platformOK(t, f.checkAll(t, from, to))
	if f.checkAccess(t, from, to) != ErrConflict {
		t.Fatal("accepted users without a prepared registry")
	}
	platformOK(t, from.Rollback())
	platformOK(t, to.Rollback())
	return f
}

func (f samlAccountStage) checkAccess(t *testing.T, from, to *sql.Tx) error {
	t.Helper()
	return CheckSplitSAMLAccess(t.Context(), from, to, f.id, cellTestDirectory, f.settings, f.want, projectTenant, splitAdminOther)
}

// Independent stored tuples for isolated drift tests. The two audit markers
// and inert key model the coordinator's surrounding steps, not a signed receipt.
func preparedSAMLAccess(t *testing.T) samlAccountStage {
	t.Helper()
	ctx := t.Context()
	f := stagedSAMLAccess(t, initialSAMLAccounts(t), &EntraRoles{AppRoles: true, GroupMapping: true, Groups: []GroupRole{
		{Group: directoryOther, DisplayName: "Anträge", Role: RequestOnlyRole},
		{Group: directoryGroup, DisplayName: "Leitung", Role: "admin"},
	}})
	q := f.target.SQL()
	version, err := SchemaVersion(ctx, q)
	platformOK(t, err)
	platformOK(t, CreateTenant(ctx, q, Tenant{ID: projectTenant, Name: "Fixture", Default: true, SchemaVersion: version, Created: T(20)}))
	for user, role := range map[string]string{"a": "admin", "b": "operator", "d": "scoped", "e": "requester", "f": "viewer", splitAdminOther: "admin", samlLockedAdmin: "admin"} {
		platformOK(t, CreateTenantMember(ctx, q, TenantMember{UserID: user, Target: projectTenant, Role: role, Created: T(20)}))
	}
	platformOK(t, CreateTenantMember(ctx, q, TenantMember{UserID: splitAdminOther, Target: PlatformTarget, Role: "admin", Created: T(20)}))
	for _, m := range [][4]string{
		{"group", directoryGroup, "Leitung", "admin"}, {"group", directoryOther, "Anträge", "requester"},
		{"app_role", "VERNIMP.Viewer", "VERNIMP.Viewer", "viewer"}, {"app_role", "VERNIMP.Admin", "VERNIMP.Admin", "admin"},
		{"app_role", "VERNIMP.Operator", "VERNIMP.Operator", "operator"},
	} {
		platformOK(t, CreateTenantRoleMapping(ctx, q, TenantRoleMapping{Target: projectTenant, Created: T(20),
			DirectoryClaim: DirectoryClaim{Source: cellTestDirectory, Kind: m[0], Value: m[1]}, DisplayName: m[2], Role: m[3]}))
	}
	migrationFixtures(t, f.target, `INSERT INTO tenant_keys(tenant_id,version,wrapping_version,wrapped_dek,ciphertext,state,created_ms)
		VALUES('`+projectTenant+`',1,1,randomblob(60),randomblob(60),'active',21);
		INSERT INTO audit_log(ts_ms,actor,action,object_type,object_id,outcome,prev_hash,hash) VALUES
		(19,'system','platform.preparing','instance','`+f.id+`','ok','','fixture'),
		(20,'`+splitAdminOther+`','access.prepared','tenant','`+projectTenant+`','ok','','fixture')`)
	from, to := splitUsersReader(t, f.source), splitUsersReader(t, f.target)
	platformOK(t, f.checkAccess(t, from, to))
	if transientChanges(t, from) != 0 || transientChanges(t, to) != 0 || f.checkAll(t, from, to) != ErrConflict ||
		CheckSplitAccess(ctx, from, to, projectTenant, splitAdminOther) != ErrConflict || CheckSplitInventory(ctx, to) == nil ||
		CheckSplitAdministrator(ctx, from, f.id, splitAdminOther) != ErrConflict || CheckSplitUsers(ctx, from) != ErrConflict {
		t.Fatal("reader changed state or opened a different gate")
	}
	platformOK(t, from.Rollback())
	platformOK(t, to.Rollback())
	return f
}

func TestCheckSplitSAMLAccessFresh(t *testing.T) {
	t.Parallel()
	f := preparedSAMLAccess(t)
	from, to := splitUsersReader(t, f.source), splitUsersReader(t, f.target)
	platformOK(t, f.checkAccess(t, from, to))
	migrationFixtures(t, f.target, `DELETE FROM tenant_members WHERE user_id='b'`)
	migrationFixtures(t, f.source, `UPDATE users SET password_hash=(SELECT password_hash FROM users WHERE id='e') WHERE id='f'`)
	platformOK(t, f.checkAccess(t, from, to)) // pinned, not proof of freshness
	if f.checkAccess(t, splitUsersReader(t, f.source), to) != ErrConflict || f.checkAccess(t, from, splitUsersReader(t, f.target)) != ErrConflict {
		t.Fatal("fresh snapshot missed source or target drift")
	}
}
