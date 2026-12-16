package lifecycle

import (
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestWindowsHostMoveRechecksEnrollmentAndSession(t *testing.T) {
	ctx := t.Context()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "move.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	clk := clock.NewFake(time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC))
	s := &Service{DB: db, Clock: clk, Audit: audit.New(db, clk)}
	if err := store.CreateUser(ctx, db.SQL(), store.User{ID: "admin", Username: "admin", Role: "admin", Created: clk.Now()}); err != nil {
		t.Fatal(err)
	}
	admin := s.As(Actor{ID: "admin", Role: authz.Admin})
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.SQL().ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("INSERT INTO windows_destination_groups VALUES ('west','West','host'), ('east','East','admin')")
	exec(`INSERT INTO worker_hosts
		(id,hostname,address,environment,fingerprint,state,created_ms,agent_version,expires_ms,csr,mode,destination_group_id)
		VALUES('one','host.example.test','192.0.2.1','lab','one','active',1,'1.2.3',?,X'01','inspect','west')`,
		store.Ms(clk.Now().Add(time.Minute)))
	read := func() AccessPolicyView {
		t.Helper()
		v, err := admin.AccessPolicy(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	change := AccessChange{Feature: "moveWindowsHost", Revision: read().Revision,
		Move: &WindowsHostMove{HostID: "one", FromGroupID: "west", ToGroupID: "east"}}
	if _, err := admin.AccessPolicy(ctx, &change); err != nil {
		t.Fatal(err)
	}
	reject := func(session func(store.Querier) error, want error) {
		t.Helper()
		before := read()
		if _, err := admin.ChangeAccessPolicy(ctx, change, session); !errors.Is(err, want) {
			t.Fatalf("got %v, want %v", err, want)
		}
		if !reflect.DeepEqual(before, read()) {
			t.Fatal("rejected move changed membership or policy")
		}
	}
	valid := func(store.Querier) error { return nil }
	reject(func(store.Querier) error { return authz.ErrRole }, authz.ErrRole)
	exec("UPDATE worker_hosts SET suspension_reason='host_suspended_after_restore'")
	reject(valid, ErrConflict)
	exec("UPDATE worker_hosts SET suspension_reason='', state='revoked'")
	reject(valid, ErrConflict)
	exec("UPDATE worker_hosts SET state='active', agent_version=''")
	reject(valid, ErrConflict)
	exec("UPDATE worker_hosts SET agent_version='1.2.3'")
	// Force the conditional UPDATE to affect no rows after validation.
	exec(`CREATE TRIGGER refuse_move BEFORE UPDATE OF destination_group_id ON worker_hosts BEGIN SELECT RAISE(IGNORE); END`)
	reject(valid, ErrConflict)
	exec("DROP TRIGGER refuse_move")
	clk.Advance(time.Minute)
	reject(valid, ErrConflict)
}
