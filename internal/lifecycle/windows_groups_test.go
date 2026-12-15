package lifecycle

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestWindowsGroupRequiresCurrentEnrollment(t *testing.T) {
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "groups.db"))
	must(err)
	defer db.Close()
	clk := clock.NewFake(time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC))
	s := &Service{DB: db, Clock: clk, Audit: audit.New(db, clk)}
	must(store.CreateUser(ctx, db.SQL(), store.User{ID: "admin", Username: "admin", Role: "admin", Created: clk.Now()}))
	admin := s.As(Actor{ID: "admin", Role: authz.Admin})
	session := func(store.Querier) error { return nil }
	for _, id := range []string{"valid", "restored", "expired", "revoked", "retired"} {
		expires := clk.Now().Add(2 * time.Hour)
		switch id {
		case "expired":
			expires = clk.Now().Add(time.Minute)
		case "valid":
			expires = clk.Now().Add(time.Hour)
		}
		_, err := db.SQL().ExecContext(ctx, `INSERT INTO worker_hosts
			(id,hostname,address,environment,fingerprint,state,created_ms,agent_version,expires_ms,csr,mode)
			VALUES(?,'same.example.test','192.0.2.1','lab',?,'active',1,'1.2.3',?,X'01','inspect')`,
			id, id, store.Ms(expires))
		must(err)
	}
	state, err := admin.AccessPolicy(ctx, nil)
	must(err)
	if len(state.WindowsHosts) != 5 {
		t.Fatal("expected five initially eligible identities")
	}
	change := AccessChange{Feature: "windowsGroup", Revision: state.Revision,
		Group: &WindowsDestinationGroup{Name: "West", Choice: "host", HostIDs: []string{"expired"}}}
	_, err = admin.AccessPolicy(ctx, &change)
	must(err)
	// No revision change between review and save. An identity expires at
	// exactly the new server time and a restore keeps the raw state active.
	clk.Advance(time.Minute)
	_, err = db.SQL().ExecContext(ctx, `UPDATE worker_hosts SET suspension_reason='host_suspended_after_restore' WHERE id='restored';
		UPDATE worker_hosts SET state='revoked' WHERE id='revoked'`)
	must(err)
	for _, id := range []string{"expired", "restored", "revoked"} {
		change.Group.HostIDs = []string{id}
		if _, err := admin.ChangeAccessPolicy(ctx, change, session); !errors.Is(err, ErrConflict) {
			t.Fatalf("allowed stale admission of %s: %v", id, err)
		}
	}
	state, err = admin.AccessPolicy(ctx, nil)
	must(err)
	if len(state.WindowsHosts) != 2 || state.WindowsHosts[0].ID != "retired" || state.WindowsHosts[1].ID != "valid" || state.Revision != change.Revision {
		t.Fatal("ineligible identity offered or revision changed")
	}
	_, err = db.SQL().ExecContext(ctx, "UPDATE worker_hosts SET suspension_reason='' WHERE id='restored'")
	must(err)
	change.Group.HostIDs = []string{"valid", "restored", "retired"}
	state, err = admin.ChangeAccessPolicy(ctx, change, session)
	must(err)
	_, err = db.SQL().ExecContext(ctx, `UPDATE worker_hosts SET suspension_reason='host_suspended_after_restore' WHERE id='restored';
		UPDATE worker_hosts SET state='revoked' WHERE id='retired'`)
	must(err)
	clk.Advance(time.Hour)
	state, err = admin.AccessPolicy(ctx, nil)
	must(err)
	if len(state.WindowsHosts) != 3 || len(state.WindowsGroups[0].HostIDs) != 3 {
		t.Fatal("inactive members must remain visible for removal")
	}
	for _, host := range state.WindowsHosts {
		if host.Eligible {
			t.Fatalf("inactive member %s still eligible", host.ID)
		}
	}
	change.Revision, change.Group.ID = state.Revision, state.WindowsGroups[0].ID
	change.Group.HostIDs = []string{}
	state, err = admin.ChangeAccessPolicy(ctx, change, session)
	must(err)
	if len(state.WindowsGroups[0].HostIDs) != 0 || len(state.WindowsHosts) != 0 {
		t.Fatal("removed inactive members must not be offered again")
	}
}
