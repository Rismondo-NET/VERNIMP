package store

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"testing"
)

func samlAccountSource(t *testing.T) (*DB, string, []SplitSAMLAccount) {
	t.Helper()
	db, id := activeSAMLSource(t)
	return db, id, seedSAMLAccounts(t, db)
}

// Insert in reverse ID order, including each stored role. The final row in
// reader order is disabled, so its refusal must discard a valid prefix.
func seedSAMLAccounts(t *testing.T, db *DB) []SplitSAMLAccount {
	t.Helper()
	roles := []string{"admin", TeamOnlyRole, RequestOnlyRole, "viewer", "operator"}
	want := make([]SplitSAMLAccount, len(roles))
	for i := len(roles) - 1; i >= 0; i-- {
		uid := fmt.Sprintf("usr_%024x", 10+i)
		subject := string(rune('f'-i)) + directoryOther[1:]
		u := User{ID: uid, Username: cellTestDirectory + ":" + directoryTenant + ":" + subject,
			IDPTenant: directoryTenant, IDPSubject: subject, Role: roles[i], DisplayName: "Fixture", Created: T(2), Disabled: i == 4}
		platformOK(t, CreateUser(t.Context(), db.SQL(), u))
		want[i] = SplitSAMLAccount{uid, directoryTenant, subject, SplitSAMLAccountEnabled}
	}
	want[4].State = SplitSAMLAccountDisabled
	return want
}

func seedSAMLAccountFacts(t *testing.T, db *DB, want []SplitSAMLAccount) {
	t.Helper()
	platformOK(t, RecordDirectoryVerification(t.Context(), db.SQL(), want[0].UserID, T(5)))
	migrationFixtures(t, db, `INSERT INTO teams(id,name) VALUES('t','Fixture');
		INSERT INTO team_member_sources VALUES('t','`+cellTestDirectory+`','`+directoryGroup+`','manage');
		INSERT INTO verified_team_groups SELECT id,'`+cellTestDirectory+`','`+directoryGroup+`' FROM users WHERE idp_subject<>''`)
}

func TestReadSplitSAMLAccounts(t *testing.T) {
	ctx := t.Context()
	db, id, want := samlAccountSource(t)
	seedSAMLAccountFacts(t, db, want)
	tx := splitUsersReader(t, db)
	before := transientChanges(t, tx)
	d, err := ReadSplitDirectory(ctx, tx, id, cellTestDirectory)
	if err != nil || d.MatchingEntraUsers != 5 || d.DisabledExternalUsers != 1 || d.VerifiedEntraGroups != 5 ||
		d.DirectoryVerifications != 1 || d.LocalUsers != 6 || d.RetiredUsers != 1 {
		t.Fatal("unexpected aggregate fixture")
	}
	read := func(reader *sql.Tx) []SplitSAMLAccount {
		t.Helper()
		got, err := ReadSplitSAMLAccounts(ctx, reader, id, cellTestDirectory, directoryTenant)
		if err != nil || !slices.Equal(got, want) {
			t.Fatal("unexpected identity, ordering or account state")
		}
		return got
	}
	got := read(tx)
	got[0] = SplitSAMLAccount{}
	read(tx)
	if CheckSplitUsers(ctx, tx) != ErrConflict || transientChanges(t, tx) != before {
		t.Fatal("inventory changed the snapshot or admitted the local-only path")
	}
	platformOK(t, SetUserDisabled(ctx, db.SQL(), want[0].UserID, true))
	read(tx) // the caller's pinned snapshot is not a freshness proof
	want[0].State = SplitSAMLAccountDisabled
	read(splitUsersReader(t, db))
}

func TestReadSplitSAMLAccountsEmpty(t *testing.T) {
	db, id := activeSAMLSource(t)
	tx := splitUsersReader(t, db)
	got, err := ReadSplitSAMLAccounts(t.Context(), tx, id, cellTestDirectory, directoryTenant)
	if got == nil || len(got) != 0 || err != nil {
		t.Fatal("pure configuration without directory users must be distinguishable from conflict")
	}
	refuseSAMLAccounts(t, t.Context(), tx, id, cellTestDirectory, directoryOther)
}

func refuseSAMLAccounts(t *testing.T, ctx context.Context, tx *sql.Tx, id, source, tenant string) {
	t.Helper()
	got, err := ReadSplitSAMLAccounts(ctx, tx, id, source, tenant)
	if err != ErrConflict || got != nil {
		t.Fatal("expected neutral conflict without partial account inventory")
	}
}

func TestReadSplitSAMLAccountsReader(t *testing.T) {
	ctx := t.Context()
	db, id, _ := samlAccountSource(t)
	tx := splitUsersReader(t, db)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	refuseSAMLAccounts(t, nil, tx, id, cellTestDirectory, directoryTenant)
	refuseSAMLAccounts(t, canceled, tx, id, cellTestDirectory, directoryTenant)
	refuseSAMLAccounts(t, ctx, nil, id, cellTestDirectory, directoryTenant)
	refuseSAMLAccounts(t, ctx, tx, NewID("inst"), cellTestDirectory, directoryTenant)
	for _, source := range []string{"local", LDAPIdentityTenant, "other"} {
		refuseSAMLAccounts(t, ctx, tx, id, source, directoryTenant)
	}
	for _, tenant := range []string{"", " " + directoryTenant, directoryOther} {
		refuseSAMLAccounts(t, ctx, tx, id, cellTestDirectory, tenant)
	}
	platformOK(t, tx.Rollback())
	refuseSAMLAccounts(t, ctx, tx, id, cellTestDirectory, directoryTenant)
	for _, pragma := range []string{"query_only=OFF", "read_uncommitted=ON", "defer_foreign_keys=ON", "ignore_check_constraints=ON"} {
		t.Run(pragma, func(t *testing.T) {
			reader := splitUsersReader(t, db)
			_, err := reader.ExecContext(ctx, `PRAGMA `+pragma)
			platformOK(t, err)
			refuseSAMLAccounts(t, ctx, reader, id, cellTestDirectory, directoryTenant)
		})
	}
	writer := inventoryTx(t, db.SQL())
	refuseSAMLAccounts(t, ctx, writer, id, cellTestDirectory, directoryTenant)
	_, err := writer.ExecContext(ctx, `UPDATE users SET disabled=1 WHERE idp_subject<>''; PRAGMA query_only=ON`)
	platformOK(t, err)
	refuseSAMLAccounts(t, ctx, writer, id, cellTestDirectory, directoryTenant)
}
