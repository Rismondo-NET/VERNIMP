package store

import (
	"context"
	"database/sql"
	"testing"
)

func checkCellLookup(t *testing.T, tx *sql.Tx, b SplitCellDirectoryBinding, want SplitCellDirectoryProjection) SplitCellDirectoryProjection {
	t.Helper()
	before := transientChanges(t, tx)
	got, err := LookupSplitCellDirectory(t.Context(), tx, b, cellTestDirectory)
	var wantErr error
	if want.State == SplitCellDirectoryUnknown {
		wantErr = ErrConflict
	}
	if got != want || err != wantErr || transientChanges(t, tx) != before {
		t.Fatalf("unexpected lookup state or mutation: state=%d want=%d conflict=%t", got.State, want.State, err == ErrConflict)
	}
	return got
}

func TestLookupSplitCellDirectoryRoles(t *testing.T) {
	for _, role := range []string{"admin", "operator", "viewer", TeamOnlyRole, RequestOnlyRole} {
		t.Run(role, func(t *testing.T) {
			b := cellDirectoryBinding(role)
			disabled := role == "operator"
			db, other := cellDirectoryFixture(t, b, disabled)
			tx := inventoryTx(t, db.SQL())
			checkCellLookup(t, tx, b, SplitCellDirectoryProjection{}) // no role hint, even if correct
			b.UserRole = ""
			want := SplitCellDirectoryProjection{State: SplitCellDirectoryPresent, UserRole: role, Disabled: disabled}
			observed := checkCellLookup(t, tx, b, want)
			bound := b
			bound.UserRole = observed.UserRole
			checkCellDirectory(t, tx, bound, other, disabled, 2)
			revokeCellDirectory(t, tx, bound, 2)
			checkCellLookup(t, tx, b, want) // empty cache is not an absent projection
			checkCellDirectory(t, tx, bound, other, disabled, 0)
			platformOK(t, tx.Rollback())
			checkCellDirectory(t, splitUsersReader(t, db), bound, other, disabled, 2)
		})
	}
}

func TestLookupSplitCellDirectoryCells(t *testing.T) {
	ctx := t.Context()
	first := cellDirectoryBinding("admin")
	second := first
	second.CellInstanceID, second.TenantID, second.UserRole = NewID("inst"), NewID("tenant"), RequestOnlyRole
	for _, b := range []SplitCellDirectoryBinding{first, second} {
		db, _ := cellDirectoryFixture(t, b, false)
		tx := inventoryTx(t, db.SQL())
		want := SplitCellDirectoryProjection{State: SplitCellDirectoryPresent, UserRole: b.UserRole}
		b.UserRole = ""
		checkCellLookup(t, tx, b, want)
	}
	// A newly provisioned cell with no projection for the same platform ID.
	third := first
	third.CellInstanceID, third.TenantID, third.UserRole = NewID("inst"), NewID("tenant"), ""
	tx := inventoryTx(t, open(t).SQL())
	platformOK(t, SetDatabaseRole(ctx, tx, DatabaseRole{Role: "combined"}, DatabaseRole{
		Role: "tenant", TenantID: third.TenantID, PlatformInstanceID: third.PlatformInstanceID}))
	platformOK(t, CreateInstance(ctx, tx, third.CellInstanceID, T(1)))
	absent := SplitCellDirectoryProjection{State: SplitCellDirectoryAbsent}
	checkCellLookup(t, tx, third, absent)
	first.UserRole = ""
	checkCellLookup(t, tx, first, SplitCellDirectoryProjection{})
	third.UserRole = "admin"
	refuseCellDirectory(t, tx, third, cellTestDirectory)
	third.UserRole = ""
	// Within this very transaction lookup must see a staged projection, then
	// a changed role. Revoke never accepts the previous observation as proof.
	platformOK(t, CreateUser(ctx, tx, User{ID: third.UserID, Username: "fixture", IDPTenant: third.IDPTenant,
		IDPSubject: third.IDPSubject, Role: "viewer", Created: T(2)}))
	old := checkCellLookup(t, tx, third, SplitCellDirectoryProjection{State: SplitCellDirectoryPresent, UserRole: "viewer"})
	_, err := tx.ExecContext(ctx, `UPDATE users SET team_only=1`)
	platformOK(t, err)
	stale := third
	stale.UserRole = old.UserRole
	refuseCellDirectory(t, tx, stale, cellTestDirectory)
	checkCellLookup(t, tx, third, SplitCellDirectoryProjection{State: SplitCellDirectoryPresent, UserRole: TeamOnlyRole})
}

func TestLookupSplitCellDirectoryLDAP(t *testing.T) {
	for _, subject := range []string{directoryOther, "0123456789abcdef0123456789abcdef"} {
		b := cellDirectoryBinding("viewer")
		b.IDPTenant, b.IDPSubject, b.Source = LDAPIdentityTenant, subject, LDAPIdentityTenant
		db, _ := cellDirectoryFixture(t, b, false)
		tx := inventoryTx(t, db.SQL())
		b.UserRole = ""
		checkCellLookup(t, tx, b, SplitCellDirectoryProjection{State: SplitCellDirectoryPresent, UserRole: "viewer"})
		b.UserID = NewID("usr")
		checkCellLookup(t, tx, b, SplitCellDirectoryProjection{})
		b.IDPSubject = directoryGroup
		checkCellLookup(t, tx, b, SplitCellDirectoryProjection{State: SplitCellDirectoryAbsent})
		b.Source = cellTestDirectory
		checkCellLookup(t, tx, b, SplitCellDirectoryProjection{})
	}
}

func TestLookupSplitCellDirectoryInputs(t *testing.T) {
	b := cellDirectoryBinding("viewer")
	db, other := cellDirectoryFixture(t, b, false)
	b.UserRole = ""
	tx := inventoryTx(t, db.SQL())
	var unknown SplitCellDirectoryProjection
	for name, change := range map[string]func(*SplitCellDirectoryBinding){
		"ID-only":        func(c *SplitCellDirectoryBinding) { c.IDPSubject = directoryGroup },
		"pair-only":      func(c *SplitCellDirectoryBinding) { c.UserID = NewID("usr") },
		"crossed":        func(c *SplitCellDirectoryBinding) { c.UserID = other },
		"platform-role":  func(c *SplitCellDirectoryBinding) { c.UserRole = "admin" },
		"other-source":   func(c *SplitCellDirectoryBinding) { c.Source = LDAPIdentityTenant },
		"short-ID":       func(c *SplitCellDirectoryBinding) { c.UserID = "fixture" },
		"empty-subject":  func(c *SplitCellDirectoryBinding) { c.IDPSubject = "" },
		"wrong-tenant":   func(c *SplitCellDirectoryBinding) { c.TenantID = NewID("tenant") },
		"wrong-instance": func(c *SplitCellDirectoryBinding) { c.CellInstanceID = NewID("inst") },
		"wrong-platform": func(c *SplitCellDirectoryBinding) { c.PlatformInstanceID = NewID("inst") },
	} {
		t.Run(name, func(t *testing.T) {
			c := b
			change(&c)
			checkCellLookup(t, tx, c, unknown)
		})
	}
	b.UserID, b.IDPSubject = NewID("usr"), directoryGroup
	checkCellLookup(t, tx, b, SplitCellDirectoryProjection{State: SplitCellDirectoryAbsent})
	checkCellLookup(t, splitUsersReader(t, db), b, unknown)
	before := transientChanges(t, tx)
	refuse := func(ctx context.Context, q *sql.Tx, source string) {
		t.Helper()
		if got, err := LookupSplitCellDirectory(ctx, q, b, source); got != unknown || err != ErrConflict {
			t.Fatal("expected unknown without partial role")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	refuse(nil, tx, cellTestDirectory)
	refuse(ctx, tx, cellTestDirectory)
	refuse(t.Context(), nil, cellTestDirectory)
	refuse(t.Context(), tx, "other")
	if transientChanges(t, tx) != before {
		t.Fatal("lookup mutated transaction")
	}
	platformOK(t, tx.Rollback())
	refuse(t.Context(), tx, cellTestDirectory)
}
