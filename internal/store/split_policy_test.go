package store

import (
	"context"
	"database/sql"
	"testing"
)

func splitPolicyPair(t *testing.T) (*DB, *DB, string) {
	t.Helper()
	source, target := splitUpdatesPair(t)
	id := NewID("inst")
	for _, db := range []*DB{source, target} {
		_, err := db.SQL().ExecContext(t.Context(), `UPDATE main.instance SET instance_id=?`, id)
		platformOK(t, err)
	}
	return source, target, id
}

func setPolicyFixture(t *testing.T, db *DB, p AccessPolicy) {
	t.Helper()
	_, err := db.SQL().ExecContext(t.Context(), `UPDATE main.access_policy SET revision=?,requests_disabled=?,
		grants_disabled=?,adoption_disabled=?,unassigned_disabled=?,windows_destinations_disabled=?`,
		p.Revision, p.RequestsDisabled, p.GrantsDisabled, p.AdoptionDisabled, p.UnassignedDisabled, p.WindowsDestinationsDisabled)
	platformOK(t, err)
}

func checkPolicyRead(t *testing.T, tx *sql.Tx, id string, want AccessPolicy, wantErr error) {
	t.Helper()
	before := transientChanges(t, tx)
	got, err := ReadSplitAccessPolicy(t.Context(), tx, id)
	if err != wantErr || got != want || transientChanges(t, tx) != before {
		t.Fatal("unexpected policy, error or change during inventory")
	}
}

func checkPolicyPair(t *testing.T, from, to *sql.Tx, id string, want error) {
	t.Helper()
	left, right := transientChanges(t, from), transientChanges(t, to)
	if err := CheckStagedSplitAccessPolicy(t.Context(), from, to, id); err != want ||
		transientChanges(t, from) != left || transientChanges(t, to) != right {
		t.Fatal("unexpected comparison result or change in either snapshot")
	}
}

func TestReadSplitAccessPolicy(t *testing.T) {
	source, target, id := splitPolicyPair(t)
	// 0094 changes the original Windows default on a fresh file, without
	// incrementing revision in the absence of accounts.
	seed := splitUsersReader(t, source)
	checkPolicyRead(t, seed, id, AccessPolicy{Revision: 1}, nil)
	checkPolicyPair(t, seed, splitUsersReader(t, target), id, nil)
	for mask := 0; mask < 32; mask++ {
		want := AccessPolicy{
			Revision: int64(mask + 2), RequestsDisabled: mask&1 != 0, GrantsDisabled: mask&2 != 0,
			AdoptionDisabled: mask&4 != 0, UnassignedDisabled: mask&8 != 0, WindowsDestinationsDisabled: mask&16 != 0,
		}
		setPolicyFixture(t, source, want)
		reader, closeReader := trialReader(t, source.Path())
		checkPolicyRead(t, reader, id, want, nil)
		closeReader()
	}
	checkPolicyRead(t, seed, id, AccessPolicy{Revision: 1}, nil)
	checkPolicyPair(t, splitUsersReader(t, source), splitUsersReader(t, target), id, ErrConflict)
}

func TestCheckStagedSplitAccessPolicyExact(t *testing.T) {
	source, target, id := splitPolicyPair(t)
	strict := AccessPolicy{Revision: 9, RequestsDisabled: true, GrantsDisabled: true, AdoptionDisabled: true,
		UnassignedDisabled: true, WindowsDestinationsDisabled: true}
	setPolicyFixture(t, source, strict)
	from := splitUsersReader(t, source)
	checkPolicyPair(t, from, splitUsersReader(t, target), id, ErrConflict)
	setPolicyFixture(t, target, strict)
	pinned := splitUsersReader(t, target)
	checkPolicyPair(t, from, pinned, id, nil)
	for name, assignment := range map[string]string{
		"revision": "revision=10", "requests": "requests_disabled=0", "grants": "grants_disabled=0",
		"adoption": "adoption_disabled=0", "unassigned": "unassigned_disabled=0", "windows": "windows_destinations_disabled=0",
	} {
		t.Run(name, func(t *testing.T) {
			setPolicyFixture(t, target, strict)
			migrationFixtures(t, target, `UPDATE main.access_policy SET `+assignment)
			checkPolicyPair(t, from, pinned, id, nil)
			checkPolicyPair(t, from, splitUsersReader(t, target), id, ErrConflict)
		})
	}
	// A stricter value also needs a separate decision, not a silent rewrite.
	setPolicyFixture(t, target, strict)
	strict.AdoptionDisabled = false
	setPolicyFixture(t, source, strict)
	checkPolicyPair(t, splitUsersReader(t, source), splitUsersReader(t, target), id, ErrConflict)
}

func TestCheckStagedSplitAccessPolicyScope(t *testing.T) {
	source, target, id := splitPolicyPair(t)
	p := AccessPolicy{Revision: 4, WindowsDestinationsDisabled: true}
	setPolicyFixture(t, source, p)
	setPolicyFixture(t, target, p)
	// The Windows switch is a default, not a ban. A tenant group can
	// still allow suggestions. No worker or group belongs on the platform.
	migrationFixtures(t, source, `INSERT INTO windows_destination_groups VALUES('g','Fixture','host');
		INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr,destination_group_id)
		VALUES('w','fixture.invalid','fixture.invalid','lab','fixture','active',1,x'01','g')`)
	from, to := splitUsersReader(t, source), splitUsersReader(t, target)
	checkPolicyRead(t, from, id, p, nil)
	checkPolicyPair(t, from, to, id, nil)
	policy, err := GetWindowsDestinationPolicy(t.Context(), from, "w")
	platformOK(t, err)
	if policy.Default != "admin" || !policy.AllowsSuggestion() || !inactiveCheck(t.Context(), to,
		`SELECT NOT EXISTS(SELECT 1 FROM main.worker_hosts) AND NOT EXISTS(SELECT 1 FROM main.windows_destination_groups)`) {
		t.Fatal("stored defaults must remain distinct from tenant exceptions")
	}
}

func TestCheckStagedSplitAccessPolicyNoBootstrap(t *testing.T) {
	f := newInactiveFixture(t)
	p := AccessPolicy{Revision: 8, RequestsDisabled: true}
	setPolicyFixture(t, f.db, p)
	setPolicyFixture(t, f.staged, p)
	from, to := splitUsersReader(t, f.db), splitUsersReader(t, f.staged)
	checkPolicyPair(t, from, to, f.installation, nil)
	f.check(t, from, DatabaseRole{Role: "combined"}, ErrConflict)
	f.check(t, to, DatabaseRole{Role: "platform", Preparing: true}, ErrConflict)
}

func TestCheckStagedSplitAccessPolicyInputs(t *testing.T) {
	source, target, id := splitPolicyPair(t)
	from, to := splitUsersReader(t, source), splitUsersReader(t, target)
	checkPolicyPair(t, from, to, id, nil)
	checkPolicyRead(t, to, id, AccessPolicy{}, ErrConflict)
	checkPolicyPair(t, from, from, id, ErrConflict)
	checkPolicyPair(t, to, from, id, ErrConflict)
	checkPolicyPair(t, from, to, NewID("inst"), ErrConflict)
	checkPolicyRead(t, from, "", AccessPolicy{}, ErrConflict)
	writer := inventoryTx(t, source.SQL())
	checkPolicyRead(t, writer, id, AccessPolicy{}, ErrConflict)
	checkPolicyPair(t, writer, to, id, ErrConflict)
	checkPolicyPair(t, from, inventoryTx(t, target.SQL()), id, ErrConflict)
	refuse := func(ctx context.Context, tx *sql.Tx) {
		t.Helper()
		p, err := ReadSplitAccessPolicy(ctx, tx, id)
		if p != (AccessPolicy{}) || err != ErrConflict || CheckStagedSplitAccessPolicy(ctx, tx, to, id) != ErrConflict {
			t.Fatal("expected neutral refusal without partial policy")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	refuse(ctx, from)
	refuse(nil, from)
	refuse(t.Context(), nil)
	if CheckStagedSplitAccessPolicy(t.Context(), from, nil, id) != ErrConflict {
		t.Fatal("accepted absent target")
	}
	platformOK(t, from.Rollback())
	refuse(t.Context(), from)
}
