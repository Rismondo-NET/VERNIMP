package store

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"
)

func TestTenantAddresses(t *testing.T) {
	platform, cell := platformFixture(t), open(t)
	ctx, failed := t.Context(), errors.New("stopped")
	up := true
	a := &TenantAddresses{Platform: platform, Cell: cell, TenantID: "a", Available: func() bool { return up }, Now: func() time.Time { return T(5000) }}
	b := &TenantAddresses{Platform: platform, Cell: cell, TenantID: "b", Available: a.Available, Now: a.Now}
	owner := func(digest [32]byte) string {
		t.Helper()
		id, err := LookupTenantRoute(ctx, platform.SQL(), RouteMCPToken, digest)
		if err != nil && !errors.Is(err, ErrNotFound) {
			t.Fatal(err)
		}
		return id
	}
	user := User{ID: "u", Username: "u", Role: "viewer", Created: T(1)}
	platformOK(t, CreateUser(ctx, cell.SQL(), user))
	token := func(id string, digest [32]byte, expires time.Time) func() error {
		return func() error {
			return cell.Tx(ctx, func(tx *sql.Tx) error {
				return CreateMCPToken(ctx, tx, MCPToken{ID: id, Name: id, UserID: "u", CreatedBy: "u", Created: T(1), Expires: expires}, digest)
			})
		}
	}

	platformOK(t, (*TenantAddresses)(nil).Create(ctx, RouteMCPToken, [32]byte{1}, func() error { return nil }))
	platformOK(t, a.Create(ctx, RouteMCPToken, [32]byte{1}, token("one", [32]byte{1}, time.Time{})))
	if owner([32]byte{1}) != "a" {
		t.Fatal("no address")
	}
	// Another tenant never takes an address over, and creates nothing.
	if err := b.Create(ctx, RouteMCPToken, [32]byte{1}, func() error { t.Fatal("created without an address"); return nil }); !errors.Is(err, ErrAddress) {
		t.Fatal(err)
	}
	// Nor does it withdraw one after its own failure.
	b.Withdraw(ctx, RouteMCPToken, [32]byte{1})
	if owner([32]byte{1}) != "a" {
		t.Fatal("another tenant changed the address")
	}
	if err := a.Create(ctx, RouteMCPToken, [32]byte{2}, func() error { return failed }); !errors.Is(err, failed) || owner([32]byte{2}) != "" {
		t.Fatalf("failed creation: %v", err)
	}
	// The write reports a failure although it was committed.
	if err := a.Create(ctx, RouteMCPToken, [32]byte{3}, func() error {
		return errors.Join(token("three", [32]byte{3}, time.Time{})(), context.Canceled)
	}); err == nil || owner([32]byte{3}) != "a" {
		t.Fatalf("committed creation lost its address: %v", err)
	}
	if err := a.Create(ctx, "agent_host", [32]byte{4}, func() error { return nil }); !errors.Is(err, ErrAddress) {
		t.Fatal("published a kind that belongs to the agents")
	}
	up = false
	if err := a.Create(ctx, RouteMCPToken, [32]byte{5}, func() error { return nil }); !errors.Is(err, ErrAddress) {
		t.Fatal("published for a tenant that is not available")
	}
	up = true

	// Start: publish what is missing, drop what is gone or expired, keep
	// what belongs to the agents.
	platformOK(t, token("four", [32]byte{4}, time.Time{})())
	platformOK(t, token("old", [32]byte{6}, T(4000))())
	for _, r := range []TenantRoute{{RouteMCPToken, "a", [32]byte{6}, T(1)}, {RouteIssuingCA, "a", [32]byte{7}, T(1)}, {"agent_host", "a", [32]byte{8}, T(1)}} {
		platformOK(t, CreateTenantRoute(ctx, platform.SQL(), r))
	}
	for range 2 {
		platformOK(t, a.Repair(ctx))
		rows, err := ListTenantRoutes(ctx, platform.SQL(), "a")
		platformOK(t, err)
		if len(rows) != 4 || rows[0].Kind != "agent_host" || owner([32]byte{1}) != "a" || owner([32]byte{3}) != "a" || owner([32]byte{4}) != "a" {
			t.Fatalf("after repair: %v", rows)
		}
	}
	if b.Repair(ctx) == nil {
		t.Fatal("two tenants hold one token")
	}
}
