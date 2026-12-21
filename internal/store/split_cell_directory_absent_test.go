package store

import (
	"context"
	"database/sql"
	"errors"
	"testing"
)

func checkCellAbsent(t *testing.T, tx *sql.Tx, b SplitCellDirectoryBinding, want error) {
	t.Helper()
	before := transientChanges(t, tx)
	err := CheckSplitCellDirectoryAbsent(t.Context(), tx, b, cellTestDirectory)
	if err != want || transientChanges(t, tx) != before {
		t.Fatalf("unexpected absence or mutation: conflict=%t wantConflict=%t", err == ErrConflict, want == ErrConflict)
	}
}

func TestCheckSplitCellDirectoryAbsentSnapshots(t *testing.T) {
	ctx, owner := t.Context(), cellDirectoryBinding("admin")
	db, peer := cellMCPFixture(t, owner, false)
	b := missingCellIdentity(owner) // the subject is also a legitimate group principal
	prior := splitUsersReader(t, db)
	checkCellAbsent(t, prior, b, nil)
	checkCellDirectory(t, prior, owner, peer, false, 2)
	checkCellMCP(t, prior, owner, peer, false)
	insert := func(tx *sql.Tx) error {
		return CreateUser(ctx, tx, User{ID: b.UserID, Username: "fixture:new", Role: "viewer", Disabled: true,
			IDPTenant: b.IDPTenant, IDPSubject: b.IDPSubject, Created: T(3)})
	}
	stop := errors.New("fixture rollback")
	if err := db.Tx(ctx, func(tx *sql.Tx) error {
		checkCellLookup(t, tx, b, SplitCellDirectoryProjection{State: SplitCellDirectoryAbsent})
		checkCellAbsent(t, tx, b, ErrConflict)
		platformOK(t, insert(tx))
		checkCellLookup(t, tx, b, SplitCellDirectoryProjection{State: SplitCellDirectoryPresent, UserRole: "viewer", Disabled: true})
		return stop
	}); err != stop {
		t.Fatal("expected rollback of provisional projection")
	}
	checkCellAbsent(t, splitUsersReader(t, db), b, nil)
	platformOK(t, db.Tx(ctx, insert))
	checkCellAbsent(t, prior, b, nil) // pinned before the commit
	fresh := splitUsersReader(t, db)
	checkCellAbsent(t, fresh, b, ErrConflict)
	// A valid disabled projection without grants is still not absent.
	b.UserRole = "viewer"
	checkWithdrawal(t, fresh, b, nil)
	checkCellDirectory(t, fresh, owner, peer, false, 2)
	checkCellMCP(t, fresh, owner, peer, false)
}

func TestCheckSplitCellDirectoryAbsentBinding(t *testing.T) {
	ctx, owner := t.Context(), cellDirectoryBinding("operator")
	db, peer := cellDirectoryFixture(t, owner, false)
	b := missingCellIdentity(owner)
	tx := splitUsersReader(t, db)
	checkCellAbsent(t, tx, b, nil)
	for name, change := range map[string]func(*SplitCellDirectoryBinding){
		"platform":      func(c *SplitCellDirectoryBinding) { c.PlatformInstanceID = NewID("inst") },
		"tenant":        func(c *SplitCellDirectoryBinding) { c.TenantID = NewID("tenant") },
		"cell":          func(c *SplitCellDirectoryBinding) { c.CellInstanceID = NewID("inst") },
		"role-hint":     func(c *SplitCellDirectoryBinding) { c.UserRole = "viewer" },
		"source":        func(c *SplitCellDirectoryBinding) { c.Source = LDAPIdentityTenant },
		"id-only":       func(c *SplitCellDirectoryBinding) { c.UserID = owner.UserID },
		"pair-only":     func(c *SplitCellDirectoryBinding) { c.IDPSubject = owner.IDPSubject },
		"present":       func(c *SplitCellDirectoryBinding) { c.UserID, c.IDPSubject = owner.UserID, owner.IDPSubject },
		"crossed":       func(c *SplitCellDirectoryBinding) { c.UserID, c.IDPSubject = peer, owner.IDPSubject },
		"invalid-id":    func(c *SplitCellDirectoryBinding) { c.UserID = "invalid" },
		"empty-subject": func(c *SplitCellDirectoryBinding) { c.IDPSubject = "" },
	} {
		t.Run(name, func(t *testing.T) {
			wrong := b
			change(&wrong)
			checkCellAbsent(t, tx, wrong, ErrConflict)
			if CheckConvertedCellDirectory(ctx, tx, wrong, cellTestDirectory) != ErrConflict {
				t.Fatal("converted sign-in accepted wrong binding")
			}
		})
	}
	ldap := b
	ldap.IDPTenant, ldap.Source = LDAPIdentityTenant, LDAPIdentityTenant
	checkCellAbsent(t, tx, ldap, nil)
	ldap.IDPSubject = "0123456789abcdef0123456789abcdef"
	checkCellAbsent(t, tx, ldap, nil)
	ldap.IDPSubject = "00000000000000000000000000000000"
	checkCellAbsent(t, tx, ldap, ErrConflict)
	refuse := func(ctx context.Context, q *sql.Tx, source string) {
		t.Helper()
		if CheckSplitCellDirectoryAbsent(ctx, q, b, source) != ErrConflict {
			t.Fatal("expected neutral absence refusal")
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	refuse(cancelled, tx, cellTestDirectory)
	refuse(nil, tx, cellTestDirectory)
	refuse(ctx, nil, cellTestDirectory)
	refuse(ctx, tx, "other")
	checkCellAbsent(t, tx, b, nil)
	platformOK(t, tx.Rollback())
	refuse(ctx, tx, cellTestDirectory)
}
