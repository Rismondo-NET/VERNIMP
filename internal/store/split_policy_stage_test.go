package store

import (
	"database/sql"
	"errors"
	"strconv"
	"testing"
)

func checkStagedPolicyRow(t *testing.T, tx *sql.Tx, want AccessPolicy) {
	t.Helper()
	got, err := GetAccessPolicy(t.Context(), tx)
	if err != nil || got != want {
		t.Fatal("unexpected stored access policy")
	}
}

func TestStageSplitAccessPolicyBits(t *testing.T) {
	t.Parallel()
	for mask := 0; mask < 32; mask++ {
		t.Run(strconv.Itoa(mask), func(t *testing.T) {
			ctx := t.Context()
			source, target, id := splitPolicyPair(t)
			want := AccessPolicy{
				Revision: int64(mask + 2), RequestsDisabled: mask&1 != 0, GrantsDisabled: mask&2 != 0,
				AdoptionDisabled: mask&4 != 0, UnassignedDisabled: mask&8 != 0, WindowsDestinationsDisabled: mask&16 != 0,
			}
			if mask == 1 {
				want.Revision = 1 // A switch alone distinguishes this from the seed.
			}
			setPolicyFixture(t, source, want)
			from, writer := splitUsersReader(t, source), inventoryTx(t, target.SQL())
			platformOK(t, StageSplitUpdates(ctx, from, writer))
			left, right := transientChanges(t, from), transientChanges(t, writer)
			platformOK(t, StageSplitAccessPolicy(ctx, from, writer, id))
			checkStagedPolicyRow(t, writer, want)
			checkPolicyPair(t, from, writer, id, ErrConflict) // Still a reader-only comparison.
			if StageSplitAccessPolicy(ctx, from, writer, id) != ErrConflict ||
				transientChanges(t, from) != left || transientChanges(t, writer) != right+1 {
				t.Fatal("expected exactly one change and refusal of already staged row")
			}
			platformOK(t, writer.Commit())
			fresh := splitUsersReader(t, target)
			checkPolicyPair(t, from, fresh, id, nil)
			platformOK(t, CheckStagedSplitUpdates(ctx, from, fresh))
		})
	}
}

func TestStageSplitAccessPolicySeed(t *testing.T) {
	ctx := t.Context()
	source, target, id := splitPolicyPair(t)
	migrationFixtures(t, source, `UPDATE platform_updates SET daily=0`)
	from, writer := splitUsersReader(t, source), inventoryTx(t, target.SQL())
	before := transientChanges(t, writer)
	if StageSplitAccessPolicy(ctx, from, writer, id) != ErrConflict || transientChanges(t, writer) != before {
		t.Fatal("matching seed bypassed updater prerequisite")
	}
	platformOK(t, StageSplitUpdates(ctx, from, writer))
	before = transientChanges(t, writer)
	platformOK(t, StageSplitAccessPolicy(ctx, from, writer, id))
	platformOK(t, StageSplitAccessPolicy(ctx, from, writer, id))
	if transientChanges(t, writer) != before {
		t.Fatal("rewrote matching seed")
	}
	checkStagedPolicyRow(t, writer, AccessPolicy{Revision: 1})
}

func TestStageSplitAccessPolicyBeforeAudit(t *testing.T) {
	ctx := t.Context()
	source, target := splitAuthorityPairDBs(t, true)
	id := NewID("inst")
	for _, db := range []*DB{source, target} {
		_, err := db.SQL().ExecContext(ctx, `UPDATE main.instance SET instance_id=?`, id)
		platformOK(t, err)
	}
	migrationFixtures(t, source, splitUsersFixture+`;`+splitUpdateInstall+splitUpdateComplete+splitUpdateCheck+`
		INSERT INTO windows_destination_groups VALUES('g','Fixture','host')`)
	want := AccessPolicy{Revision: 1<<63 - 1, RequestsDisabled: true, UnassignedDisabled: true, WindowsDestinationsDisabled: true}
	setPolicyFixture(t, source, want)
	from, writer := splitUsersReader(t, source), inventoryTx(t, target.SQL())
	platformOK(t, StageSplitAuthority(ctx, from, writer))
	platformOK(t, StageSplitUsers(ctx, from, writer))
	platformOK(t, StageSplitUpdates(ctx, from, writer))
	platformOK(t, StageSplitAccessPolicy(ctx, from, writer, id))
	checkStagedPolicyRow(t, writer, want)
	pinned := splitUsersReader(t, target)
	checkStagedPolicyRow(t, pinned, AccessPolicy{Revision: 1})
	platformOK(t, writer.Commit())
	checkPolicyPair(t, from, pinned, id, ErrConflict)
	fresh := splitUsersReader(t, target)
	checkPolicyPair(t, from, fresh, id, nil)
	platformOK(t, CheckStagedSplitUpdates(ctx, from, fresh))
	platformOK(t, CheckStagedSplitAuthority(ctx, from, fresh))
	splitUsersCount(t, fresh, 6)
	if !inactiveCheck(ctx, fresh, `SELECT NOT EXISTS(SELECT 1 FROM main.audit_log)
		AND NOT EXISTS(SELECT 1 FROM main.windows_destination_groups)
		AND NOT EXISTS(SELECT 1 FROM main.tenant_members)`) {
		t.Fatal("staging created unrelated platform state")
	}
}

func TestStageSplitAccessPolicyRollback(t *testing.T) {
	ctx := t.Context()
	source, target, id := splitPolicyPair(t)
	migrationFixtures(t, source, `UPDATE platform_updates SET daily=0`)
	want := AccessPolicy{Revision: 8, GrantsDisabled: true}
	setPolicyFixture(t, source, want)
	from := splitUsersReader(t, source)
	before, ok := splitUpdatesTarget(ctx, splitUsersReader(t, target))
	if !ok {
		t.Fatal("missing initial updater row")
	}
	stop := errors.New("synthetic downstream failure")
	err := target.Tx(ctx, func(writer *sql.Tx) error {
		if err := StageSplitUpdates(ctx, from, writer); err != nil {
			return err
		}
		if err := StageSplitAccessPolicy(ctx, from, writer, id); err != nil {
			return err
		}
		checkStagedPolicyRow(t, writer, want)
		return stop
	})
	if err != stop {
		t.Fatal("expected downstream failure after staging")
	}
	fresh := splitUsersReader(t, target)
	checkStagedPolicyRow(t, fresh, AccessPolicy{Revision: 1})
	if after, ok := splitUpdatesTarget(ctx, fresh); !ok || after != before {
		t.Fatal("updater staging survived rollback")
	}
	checkPolicyRead(t, splitUsersReader(t, source), id, want, nil)
}
