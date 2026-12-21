package authn

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/idfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
)

func TestSplitSAMLWorkWriter(t *testing.T) {
	ctx := t.Context()
	f := prepareSplitSAML(t)
	cell := f.activate(t)
	a := f.oldGuest(t)
	b := f.oldGuestFor(t, idfixture.UUID(15))
	f.lossMapping(t, splitSecond, splitOtherGroup, authz.Viewer)
	other := SAMLCellGeneration{f.platformID, splitFirst, 10}
	missing := SAMLCellGeneration{f.platformID, splitMissing, 7}
	c := f.checked(t, samldouble.Login{Groups: []string{splitOtherGroup}})
	if out, err := c.changes(t, missing, other); err != errSAMLCellRights || len(out) != 4 {
		t.Fatal("expected refusal with four original targets")
	}
	q := f.service.DB.SQL()
	first, err := store.GetTenant(ctx, q, splitFirst)
	accessOK(t, err)
	accessOK(t, f.service.DB.Tx(ctx, func(tx *sql.Tx) error {
		return store.PublishTenantGeneration(ctx, tx, splitFirst, 1, 3, first.SchemaVersion)
	}))
	// Same two keys and reason in every subsequent batch. Each identity
	// goes through a new locally signed assertion and the real verifier.
	for _, user := range []store.User{a, b, a} {
		next := f.checked(t, samldouble.Login{ObjectID: user.IDPSubject, GroupsOverage: true})
		if !errors.Is(next.run(t), ErrIncompleteGroups) {
			t.Fatal("expected refusal for incomplete observation")
		}
	}
	now := f.clk.Now()
	accessOK(t, store.ChangeTenantState(ctx, q, splitSecond, "active", "suspended", now))
	accessOK(t, store.CreateTenant(ctx, q, store.Tenant{ID: store.NewID("tenant"), Name: "New", Created: now, SchemaVersion: first.SchemaVersion}))
	head, err := f.service.Audit.Head(ctx)
	accessOK(t, err)
	db, err := store.OpenReadOnly(ctx, f.service.DB.Path())
	accessOK(t, err)
	defer db.Close()
	tx, err := db.SQL().BeginTx(ctx, nil)
	accessOK(t, err)
	defer tx.Rollback()
	intents, err := ReadSAMLRevocationIntentsTx(ctx, tx, f.platformID, head)
	accessOK(t, err)
	got, err := SAMLRevocationWorkTx(ctx, tx, f.platformID, head)
	accessOK(t, err)
	if len(got) != 10 || len(got) != len(intents) || got[0].Intent.PreviousRole != authz.Operator || got[0].Intent.Reason != SAMLRevokeLost {
		t.Fatal("lost historical assignment or changed the number of obligations")
	}
	active := SAMLRevocationTarget{SAMLCellGeneration{f.platformID, splitFirst, 3}, SAMLTargetActive, true, first.SchemaVersion, first.StateSince}
	suspended := SAMLRevocationTarget{SAMLCellGeneration{f.platformID, splitSecond, 1}, SAMLTargetSuspended, false, first.SchemaVersion, now}
	want := []SAMLRevocationTarget{
		{SAMLCellGeneration: SAMLCellGeneration{f.platformID, splitFirst, 1}, State: SAMLTargetOtherGeneration},
		{SAMLCellGeneration: other, State: SAMLTargetOtherGeneration},
		{SAMLCellGeneration: missing, State: SAMLTargetMissing},
		suspended, active, suspended, active, suspended, active, suspended,
	}
	for i, target := range want {
		if got[i].Intent != intents[i] || got[i].Target != target || got[i].Intent.SAMLCellGeneration != target.SAMLCellGeneration {
			t.Fatalf("work item %d changed audit order, identity or generation evidence", i)
		}
	}
	pairs := make(map[string]bool)
	for i, batch := range []struct {
		user string
		work []SAMLRevocationWork
	}{
		{a.ID, got[:4]}, {a.ID, got[4:6]}, {b.ID, got[6:8]}, {a.ID, got[8:]},
	} {
		pair := batch.work[0].Intent.CorrelationID
		if pairs[pair] {
			t.Fatal("merged independent observations")
		}
		pairs[pair] = true
		for _, item := range batch.work {
			if item.Intent.UserID != batch.user || item.Intent.CorrelationID != pair || (i > 0 && item.Intent.Reason != SAMLRevokeIncomplete) {
				t.Fatal("changed account, correlation or reason")
			}
		}
	}
	again, err := SAMLRevocationWorkTx(ctx, tx, f.platformID, head)
	if err != nil || !slices.Equal(got, again) || samlCount(t, tx, `SELECT count(*) FROM sessions`) != 0 ||
		samlCount(t, cell.DB.SQL(), `SELECT count(*) FROM audit_log`) != 0 {
		t.Fatal("work changed on reread, created a session or wrote a cell event")
	}
}

func TestSplitSAMLWorkRegistry(t *testing.T) {
	ctx := t.Context()
	f := newSAMLReadFixture(t)
	f.append(t, audit.Event{Actor: "system", Action: "fixture.start"})
	out, err := SAMLRevocationWorkTx(ctx, f.tx, f.platform, f.head(t))
	if err != nil || out == nil || len(out) != 0 {
		t.Fatal("registry alone manufactured work")
	}
	f.append(t, f.event(splitMissing, 1))
	head := f.head(t)
	intents, err := ReadSAMLRevocationIntentsTx(ctx, f.tx, f.platform, head)
	accessOK(t, err)
	want := SAMLRevocationTarget{SAMLCellGeneration: SAMLCellGeneration{f.platform, splitMissing, 1}, State: SAMLTargetMissing}
	check := func() {
		t.Helper()
		before := samlCount(t, f.tx, `SELECT total_changes()`)
		work, err := SAMLRevocationWorkTx(ctx, f.tx, f.platform, head)
		accessOK(t, err)
		if len(work) != 1 || work[0].Target != want || work[0].Intent != intents[0] || work[0].Intent.Reason != SAMLRevokeUnresolved ||
			samlCount(t, f.tx, `SELECT total_changes()`) != before {
			t.Fatal("reader wrote, ignored caller transaction or relabelled historical evidence")
		}
	}
	check()
	row, err := store.GetTenant(ctx, f.tx, "main")
	accessOK(t, err)
	want.State, want.StateSince, want.SchemaVersion = SAMLTargetActive, row.Created, row.SchemaVersion
	accessOK(t, store.CreateTenant(ctx, f.tx, store.Tenant{ID: splitMissing, Name: "Late", Created: row.Created, SchemaVersion: row.SchemaVersion}))
	check()
	for _, state := range []SAMLTargetState{SAMLTargetSuspended, SAMLTargetDeleting} {
		want.StateSince = want.StateSince.Add(time.Second)
		accessOK(t, store.ChangeTenantState(ctx, f.tx, splitMissing, string(want.State), string(state), want.StateSince))
		want.State = state
		check()
	}
	want.State, want.StateSince = SAMLTargetDeleted, want.StateSince.Add(31*24*time.Hour)
	accessOK(t, store.TombstoneTenant(ctx, f.tx, splitMissing, want.StateSince))
	accessOK(t, store.CreateTenant(ctx, f.tx, store.Tenant{ID: store.NewID("tenant"), Name: "Late", Created: want.StateSince, SchemaVersion: row.SchemaVersion}))
	check()
}

func TestSplitSAMLWorkConflict(t *testing.T) {
	ctx := t.Context()
	f := newSAMLReadFixture(t)
	f.append(t, f.event(splitFirst, 1))
	head := f.head(t)
	refuse := func(ctx context.Context, tx *sql.Tx, id string, h audit.Head) {
		t.Helper()
		if got, err := SAMLRevocationWorkTx(ctx, tx, id, h); got != nil || !errors.Is(err, store.ErrConflict) {
			t.Fatal("ambiguous work returned success or partial results")
		}
	}
	refuse(ctx, nil, f.platform, head)
	refuse(ctx, f.tx, store.NewID("inst"), head)
	bad := head
	bad.Hash = audit.GenesisHash
	refuse(ctx, f.tx, f.platform, bad)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	refuse(cancelled, f.tx, f.platform, head)
	_, err := f.tx.ExecContext(ctx, `UPDATE tenants SET is_default=0 WHERE id='main'`)
	accessOK(t, err)
	// A valid chain alone does not excuse an unrelated registry conflict.
	_, err = ReadSAMLRevocationIntentsTx(ctx, f.tx, f.platform, head)
	accessOK(t, err)
	refuse(ctx, f.tx, f.platform, head)
	_, err = f.tx.ExecContext(ctx, `UPDATE tenants SET is_default=1 WHERE id='main'`)
	accessOK(t, err)
	_, err = SAMLRevocationWorkTx(ctx, f.tx, f.platform, head)
	accessOK(t, err)
	f.append(t, audit.Event{Actor: "system", Action: "fixture.extra"})
	refuse(ctx, f.tx, f.platform, head)
	valid := f.head(t)
	f.pair = store.NewID("pair")
	invalid := f.event(splitSecond, 1)
	invalid.Outcome = "unknown"
	f.append(t, invalid)
	refuse(ctx, f.tx, f.platform, f.head(t))
	accessOK(t, f.tx.Rollback())
	refuse(ctx, f.tx, f.platform, valid)
}
