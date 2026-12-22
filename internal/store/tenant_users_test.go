package store

import (
	"database/sql"
	"errors"
	"testing"
)

// The copy of a converted administrator is accepted at sign-in only as
// PutTenantUser writes it: same identity, no credential, not withdrawn.
func TestTenantUserCopy(t *testing.T) {
	ctx, owner := t.Context(), cellDirectoryBinding("admin")
	db, _ := cellDirectoryFixture(t, owner, false)
	b := missingCellIdentity(owner)
	u := User{ID: b.UserID, Username: "fixture:converted", Role: "viewer", PasswordHash: "not a real hash", DisplayName: "Example",
		IDPTenant: b.IDPTenant, IDPSubject: b.IDPSubject, Created: T(3)}
	check := func(want error) {
		t.Helper()
		if err := CheckConvertedCellDirectory(ctx, splitUsersReader(t, db), b, cellTestDirectory); err != want {
			t.Fatalf("got %v want %v", err, want)
		}
	}
	put := func(u User, role string) error {
		return db.Tx(ctx, func(tx *sql.Tx) error { return PutTenantUser(ctx, tx, u, role) })
	}
	state := func(u User, role string, want TenantUserState) {
		t.Helper()
		if got, err := CheckTenantUser(ctx, db.SQL(), u, role); err != nil || got != want {
			t.Fatalf("got %d %v want %d", got, err, want)
		}
	}
	check(nil)
	state(u, "admin", TenantUserMissing)
	platformOK(t, put(u, "admin"))
	state(u, "admin", TenantUserCurrent)
	stored, err := GetUser(ctx, db.SQL(), u.ID)
	platformOK(t, err)
	if stored.PasswordHash != "" || stored.Role != "admin" {
		t.Fatal("the copy holds a credential or another role than the tenant's")
	}
	check(nil)
	checkCellAbsent(t, splitUsersReader(t, db), b, ErrConflict) // a guest still may not have an account

	state(u, "requester", TenantUserStale)
	platformOK(t, put(u, "requester"))
	state(u, "requester", TenantUserCurrent)
	platformOK(t, put(u, "admin"))

	other := u
	other.IDPSubject = owner.IDPSubject
	if err := put(other, "admin"); !errors.Is(err, ErrConflict) {
		t.Fatalf("another identity under the same ID: %v", err)
	}
	for _, change := range []string{`password_hash='x'`, `disabled=1`, `idp_login='x'`, `directory_verified_ms=1`} {
		t.Run(change, func(t *testing.T) {
			_, err := db.SQL().ExecContext(ctx, `UPDATE users SET `+change+` WHERE id=?`, u.ID)
			platformOK(t, err)
			if CheckConvertedCellDirectory(ctx, splitUsersReader(t, db), b, cellTestDirectory) != ErrConflict {
				t.Fatal("accepted a copy that PutTenantUser does not write")
			}
			_, err = db.SQL().ExecContext(ctx, `UPDATE users SET password_hash='',disabled=0,retired=0,idp_login='',directory_verified_ms=NULL WHERE id=?`, u.ID)
			platformOK(t, err)
		})
	}
	check(nil)
}
