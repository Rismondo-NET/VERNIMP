package store

import (
	"database/sql"
	"errors"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/idfixture"
)

const cellTestDirectory = "entra"

func cellDirectoryBinding(role string) SplitCellDirectoryBinding {
	return SplitCellDirectoryBinding{
		PlatformInstanceID: NewID("inst"), TenantID: NewID("tenant"), CellInstanceID: NewID("inst"),
		UserID: NewID("usr"), IDPTenant: directoryTenant, IDPSubject: directoryOther,
		Source: cellTestDirectory, UserRole: role,
	}
}

// Two users share the same group and its two team mappings. Only the first
// user also has a stale verification for a group that is no longer mapped.
func cellDirectoryFixture(t *testing.T, b SplitCellDirectoryBinding, disabled bool) (*DB, string) {
	t.Helper()
	ctx, db, other := t.Context(), open(t), NewID("usr")
	link := DatabaseRole{Role: "tenant", TenantID: b.TenantID, PlatformInstanceID: b.PlatformInstanceID}
	group, stale, login := directoryGroup, idfixture.UUID(4), ""
	if b.Source == LDAPIdentityTenant {
		group, stale, login = "cn=fixture", "cn=previous", "fixture"
	}
	platformOK(t, db.Tx(ctx, func(tx *sql.Tx) error {
		platformOK(t, SetDatabaseRole(ctx, tx, DatabaseRole{Role: "combined"}, link))
		platformOK(t, CreateInstance(ctx, tx, b.CellInstanceID, T(1)))
		platformOK(t, CreateUser(ctx, tx, User{ID: b.UserID, Username: "fixture:first", Role: b.UserRole,
			Disabled: disabled, Created: T(2), IDPTenant: b.IDPTenant, IDPSubject: b.IDPSubject, IDPLogin: login}))
		platformOK(t, CreateUser(ctx, tx, User{ID: other, Username: "fixture:second", Role: TeamOnlyRole,
			Created: T(2), IDPTenant: b.IDPTenant, IDPSubject: idfixture.UUID(5)}))
		_, err := tx.ExecContext(ctx, `UPDATE users SET directory_verified_ms=3`)
		platformOK(t, err)
		for _, access := range []string{"manage", "read"} {
			platformOK(t, CreateTeam(ctx, tx, Team{ID: access, Name: access}))
			platformOK(t, ReplaceTeamMemberSources(ctx, tx, access, []TeamMemberSource{{Source: b.Source, Principal: group, Access: access}}))
		}
		platformOK(t, ReplaceVerifiedTeamGroups(ctx, tx, b.UserID, b.Source, []string{group, stale}))
		return ReplaceVerifiedTeamGroups(ctx, tx, other, b.Source, []string{group})
	}))
	return db, other
}

func checkCellDirectory(t *testing.T, tx *sql.Tx, b SplitCellDirectoryBinding, other string, disabled bool, count int64) {
	t.Helper()
	ctx := t.Context()
	role, team, request := storedUserRole(b.UserRole)
	if !inactiveCheck(ctx, tx, `SELECT (SELECT count(*) FROM verified_team_groups)=?1+1
		AND (SELECT count(*) FROM verified_team_groups WHERE user_id=?2 AND source=?3)=?1
		AND (SELECT count(*) FROM users WHERE directory_verified_ms=3)=2
		AND EXISTS(SELECT 1 FROM users WHERE id=?2 AND role=?4 AND team_only=?5 AND request_only=?6
			AND disabled=?7 AND idp_tenant=?8 AND idp_subject=?9 AND password_hash='' AND retired=0)
		AND (SELECT count(*) FROM team_member_sources WHERE source=?3)=2 AND (SELECT count(*) FROM teams)=2`,
		count, b.UserID, b.Source, role, team, request, disabled, b.IDPTenant, b.IDPSubject) {
		t.Fatal("cache, identity, verification or team configuration changed unexpectedly")
	}
	for _, id := range []string{b.UserID, other} {
		grants, err := TeamGrants(ctx, tx, User{ID: id})
		platformOK(t, err)
		if id == b.UserID && count == 0 {
			if len(grants) != 0 {
				t.Fatal("target still has cached team access")
			}
		} else if len(grants) != 2 || grants[0] != (TeamGrant{TeamID: "manage", Access: "manage"}) ||
			grants[1] != (TeamGrant{TeamID: "read", Access: "read"}) {
			t.Fatal("shared team memberships not preserved")
		}
	}
}

func revokeCellDirectory(t *testing.T, tx *sql.Tx, b SplitCellDirectoryBinding, want int64) {
	t.Helper()
	before := transientChanges(t, tx)
	n, err := RevokeSplitCellDirectory(t.Context(), tx, b, cellTestDirectory)
	if err != nil || n != want || transientChanges(t, tx)-before != want {
		t.Fatalf("unexpected revocation: conflict=%t rows=%d want=%d", err == ErrConflict, n, want)
	}
}

func TestRevokeSplitCellDirectoryIsolation(t *testing.T) {
	ctx := t.Context()
	b := cellDirectoryBinding(TeamOnlyRole)
	db, other := cellDirectoryFixture(t, b, false)
	second := b
	second.TenantID, second.CellInstanceID = NewID("tenant"), NewID("inst")
	untouched, peer := cellDirectoryFixture(t, second, false)
	pinned := splitUsersReader(t, db)
	checkCellDirectory(t, pinned, b, other, false, 2)
	platformOK(t, db.Tx(ctx, func(tx *sql.Tx) error {
		revokeCellDirectory(t, tx, b, 2)
		checkCellDirectory(t, tx, b, other, false, 0)
		revokeCellDirectory(t, tx, b, 0)
		return nil
	}))
	checkCellDirectory(t, pinned, b, other, false, 2)
	checkCellDirectory(t, splitUsersReader(t, db), b, other, false, 0)
	checkCellDirectory(t, splitUsersReader(t, untouched), second, peer, false, 2)
	revokeCellDirectory(t, inventoryTx(t, db.SQL()), b, 0)
}

func TestRevokeSplitCellDirectoryProjections(t *testing.T) {
	for _, role := range []string{"admin", "operator", "viewer", TeamOnlyRole, RequestOnlyRole} {
		t.Run(role, func(t *testing.T) {
			b := cellDirectoryBinding(role)
			disabled := role == "admin"
			db, other := cellDirectoryFixture(t, b, disabled)
			tx := inventoryTx(t, db.SQL())
			revokeCellDirectory(t, tx, b, 2)
			checkCellDirectory(t, tx, b, other, disabled, 0)
		})
	}
	for _, subject := range []string{directoryOther, "0123456789abcdef0123456789abcdef"} {
		b := cellDirectoryBinding("viewer")
		b.IDPTenant, b.IDPSubject, b.Source = LDAPIdentityTenant, subject, LDAPIdentityTenant
		db, other := cellDirectoryFixture(t, b, false)
		tx := inventoryTx(t, db.SQL())
		checkCellDirectory(t, tx, b, other, false, 2)
		revokeCellDirectory(t, tx, b, 2)
		checkCellDirectory(t, tx, b, other, false, 0)
	}
}

func TestRevokeSplitCellDirectoryRollback(t *testing.T) {
	b := cellDirectoryBinding("operator")
	db, other := cellDirectoryFixture(t, b, false)
	stop := errors.New("fixture downstream refusal")
	err := db.Tx(t.Context(), func(tx *sql.Tx) error {
		revokeCellDirectory(t, tx, b, 2)
		checkCellDirectory(t, tx, b, other, false, 0)
		return stop
	})
	if err != stop {
		t.Fatal("caller did not abort transaction")
	}
	checkCellDirectory(t, splitUsersReader(t, db), b, other, false, 2)
}
