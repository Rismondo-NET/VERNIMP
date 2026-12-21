package store

import (
	"context"
	"database/sql"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

func checkSAMLCell(t *testing.T, tx *sql.Tx, b SplitCellDirectoryBinding, expected SplitCellDirectoryState, want error) {
	t.Helper()
	before := transientChanges(t, tx)
	err := CheckSplitSAMLCellReconcile(t.Context(), tx, b, cellTestDirectory, expected)
	if err != want || transientChanges(t, tx) != before {
		t.Fatalf("unexpected cell reconciliation or mutation: conflict=%t wantConflict=%t", err == ErrConflict, want == ErrConflict)
	}
}

// The two owners share team policy. The peer keeps both cached team rights
// and an open grant created by the migrated user, not owned by that user.
func cleanSAMLCell(t *testing.T, b SplitCellDirectoryBinding) (*DB, string) {
	t.Helper()
	ctx := t.Context()
	db, peer := cellMCPFixture(t, b, false)
	platformOK(t, db.Tx(ctx, func(tx *sql.Tx) error {
		revokeCellDirectory(t, tx, b, 2)
		revokeCellMCP(t, tx, b, clock.NewFake(T(10)), 2)
		return ClearDirectoryVerification(ctx, tx, b.UserID)
	}))
	return db, peer
}

func TestCheckSplitSAMLCellReconcileHistory(t *testing.T) {
	ctx, b := t.Context(), cellDirectoryBinding("admin")
	db, peer := cleanSAMLCell(t, b)
	// Neither history nor an approval decision belongs to the cell rights
	// check. The App must still check active approvals before proceeding.
	_, err := db.SQL().ExecContext(ctx, `INSERT INTO approvals(id,kind,state,created_ms,expires_ms,created_by)
		VALUES('past','standing','revoked',1,9,?1),('pending','single_use','active',1,100,?1)`, b.UserID)
	platformOK(t, err)
	_, err = db.SQL().ExecContext(ctx, `INSERT INTO certificate_requests(id,team_id,kind,state,environment,production,input,created_ms,updated_ms,requester_id,reviewer_id)
		VALUES('history','read','new_certificate','submitted','staging',0,'{}',1,1,?,?)`, b.UserID, peer)
	platformOK(t, err)
	fresh := splitUsersReader(t, db)
	checkSAMLCell(t, fresh, b, SplitCellDirectoryPresent, nil)
	checkWithdrawal(t, fresh, b, ErrConflict)
	checkCellMCP(t, fresh, b, peer, true)
	for id, want := range map[string]int{b.UserID: 0, peer: 2} {
		grants, err := TeamGrants(ctx, fresh, User{ID: id})
		if err != nil || len(grants) != want {
			t.Fatal("unexpected effective team access")
		}
	}
	if !inactiveCheck(ctx, fresh, `SELECT (SELECT count(*) FROM approvals WHERE created_by=?1)=2
		AND EXISTS(SELECT 1 FROM certificate_requests WHERE requester_id=?1)
		AND EXISTS(SELECT 1 FROM users WHERE id=?2 AND directory_verified_ms=3)
		AND NOT EXISTS(SELECT 1 FROM audit_log) AND total_changes()=0`, b.UserID, peer) {
		t.Fatal("unexpected history, peer facts or change count")
	}
}

func TestCheckSplitSAMLCellReconcileRoles(t *testing.T) {
	for _, role := range []string{"admin", "operator", "viewer", TeamOnlyRole, RequestOnlyRole} {
		t.Run(role, func(t *testing.T) {
			b := cellDirectoryBinding(role)
			db, _ := cellDirectoryFixture(t, b, false)
			platformOK(t, ClearDirectoryVerification(t.Context(), db.SQL(), b.UserID))
			platformOK(t, db.Tx(t.Context(), func(tx *sql.Tx) error {
				revokeCellDirectory(t, tx, b, 2)
				return nil
			}))
			fresh := splitUsersReader(t, db)
			checkSAMLCell(t, fresh, b, SplitCellDirectoryPresent, nil)
			checkSAMLCell(t, fresh, b, SplitCellDirectoryAbsent, ErrConflict)
			b.UserRole = ""
			checkSAMLCell(t, fresh, b, SplitCellDirectoryAbsent, ErrConflict)
			checkSAMLCell(t, fresh, b, SplitCellDirectoryPresent, ErrConflict)
		})
	}
}

func TestCheckSplitSAMLCellReconcileAbsent(t *testing.T) {
	ctx, owner := t.Context(), cellDirectoryBinding("operator")
	db, _ := cellDirectoryFixture(t, owner, false)
	b := missingCellIdentity(owner)
	fresh := splitUsersReader(t, db)
	checkSAMLCell(t, fresh, b, SplitCellDirectoryAbsent, nil)
	checkSAMLCell(t, fresh, b, SplitCellDirectoryUnknown, ErrConflict)
	b.UserRole = "viewer"
	checkSAMLCell(t, fresh, b, SplitCellDirectoryPresent, ErrConflict)
	checkSAMLCell(t, fresh, b, SplitCellDirectoryAbsent, ErrConflict)
	b.UserRole = ""
	ldap := b
	ldap.Source, ldap.IDPTenant = LDAPIdentityTenant, LDAPIdentityTenant
	checkCellAbsent(t, fresh, ldap, nil)
	checkSAMLCell(t, fresh, ldap, SplitCellDirectoryAbsent, ErrConflict)
	// The older absence contract even rejects a historical reference.
	_, err := db.SQL().ExecContext(ctx, `INSERT INTO approvals(id,kind,state,created_by,created_ms,expires_ms,objects)
		VALUES('old','standing','revoked',?,1,9,json_object('confirmedBy',?))`, owner.UserID, b.UserID)
	platformOK(t, err)
	checkSAMLCell(t, splitUsersReader(t, db), b, SplitCellDirectoryAbsent, ErrConflict)
}

func TestCheckSplitSAMLCellReconcileInputs(t *testing.T) {
	ctx, b := t.Context(), cellDirectoryBinding(TeamOnlyRole)
	db, peer := cleanSAMLCell(t, b)
	tx := splitUsersReader(t, db)
	checkSAMLCell(t, tx, b, SplitCellDirectoryPresent, nil)
	for name, change := range map[string]func(*SplitCellDirectoryBinding){
		"platform":  func(c *SplitCellDirectoryBinding) { c.PlatformInstanceID = NewID("inst") },
		"cell":      func(c *SplitCellDirectoryBinding) { c.CellInstanceID = NewID("inst") },
		"tenant":    func(c *SplitCellDirectoryBinding) { c.TenantID = NewID("tenant") },
		"issuer":    func(c *SplitCellDirectoryBinding) { c.IDPTenant = directoryGroup },
		"subject":   func(c *SplitCellDirectoryBinding) { c.IDPSubject = directoryGroup },
		"user":      func(c *SplitCellDirectoryBinding) { c.UserID = NewID("usr") },
		"crossed":   func(c *SplitCellDirectoryBinding) { c.UserID = peer },
		"source":    func(c *SplitCellDirectoryBinding) { c.Source = "other" },
		"raw-role":  func(c *SplitCellDirectoryBinding) { c.UserRole = "viewer" },
		"flag":      func(c *SplitCellDirectoryBinding) { c.UserRole = RequestOnlyRole },
		"malformed": func(c *SplitCellDirectoryBinding) { c.UserRole = "invalid" },
	} {
		t.Run(name, func(t *testing.T) {
			wrong := b
			change(&wrong)
			checkSAMLCell(t, tx, wrong, SplitCellDirectoryPresent, ErrConflict)
		})
	}
	checkSAMLCell(t, tx, b, SplitCellDirectoryUnknown, ErrConflict)
	checkSAMLCell(t, tx, b, SplitCellDirectoryState(99), ErrConflict)
	refuse := func(ctx context.Context, q *sql.Tx, source string) {
		t.Helper()
		if CheckSplitSAMLCellReconcile(ctx, q, b, source, SplitCellDirectoryPresent) != ErrConflict {
			t.Fatal("expected neutral reconciliation refusal")
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	refuse(nil, tx, cellTestDirectory)
	refuse(cancelled, tx, cellTestDirectory)
	refuse(ctx, nil, cellTestDirectory)
	refuse(ctx, tx, "other")
	platformOK(t, tx.Rollback())
	refuse(ctx, tx, cellTestDirectory)
}
