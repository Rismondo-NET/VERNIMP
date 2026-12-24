package store

import (
	"crypto/sha256"
	"database/sql"
	"errors"
	"net/netip"
	"testing"
	"time"
)

func TestTenantRoutesAndClaims(t *testing.T) {
	db := platformFixture(t)
	ctx, q := t.Context(), db.SQL()
	if err := CreateTenantRoute(ctx, q, TenantRoute{Kind: "agent_host", TenantID: "a", Created: T(2)}); !errors.Is(err, ErrConflict) {
		t.Fatalf("zero digest: %v", err)
	}
	if err := CreateDeviceClaim(ctx, q, DeviceClaim{TenantID: "a", Created: T(2)}); !errors.Is(err, ErrConflict) {
		t.Fatalf("zero MAC: %v", err)
	}
	kinds := []string{"agent_host", "enrollment_code", "bulk_code", "enrollment_receipt", "device_code", "mcp_token", "metrics_token", "acme_profile", "issuing_ca", "scep_profile"}
	for _, kind := range kinds {
		digest := sha256.Sum256([]byte(kind))
		r := TenantRoute{kind, "a", digest, T(2)}
		platformOK(t, CreateTenantRoute(ctx, q, r))
		r.TenantID = "b"
		if !errors.Is(CreateTenantRoute(ctx, q, r), ErrConflict) {
			t.Fatal("ambiguous route")
		}
		platformRefused(t, DeleteTenantRoute(ctx, q, "b", kind, digest))
		if id, err := LookupTenantRoute(ctx, q, kind, digest); err != nil || id != "a" {
			t.Fatalf("route %s: %v", kind, err)
		}
	}
	d := sha256.Sum256([]byte("enrollment_code"))
	platformRefused(t, CreateTenantRoute(ctx, q, TenantRoute{"bulk_code", "b", d, T(2)}))
	platformRefused(t, CreateTenantRoute(ctx, q, TenantRoute{"unknown", "a", d, T(2)}))
	if _, err := LookupTenantRoute(ctx, q, "mcp_token", d); !errors.Is(err, ErrNotFound) {
		t.Fatal("wrong-kind match")
	}
	if rows, err := ListTenantRoutes(ctx, q, "a"); err != nil || len(rows) != len(kinds) || rows[0].Digest != sha256.Sum256([]byte(rows[0].Kind)) {
		t.Fatal("route list")
	}
	_, err := q.ExecContext(ctx, `INSERT INTO tenant_routes VALUES('device_code',printf('%032d',0),'a',2)`)
	platformRefused(t, err)
	_, err = q.ExecContext(ctx, `INSERT INTO device_claims VALUES(X'00','a',2)`)
	platformRefused(t, err)
	c := DeviceClaim{TenantID: "a", IdentityMAC: [32]byte{5}, Created: T(2)}
	platformOK(t, CreateDeviceClaim(ctx, q, c))
	if rows, err := ListDeviceClaims(ctx, q, "a"); err != nil || len(rows) != 1 || rows[0] != c {
		t.Fatal("claim list")
	}
	platformOK(t, ChangeTenantState(ctx, q, "a", "active", "suspended", T(3)))
	if _, err := LookupTenantRoute(ctx, q, "enrollment_code", d); !errors.Is(err, ErrNotFound) {
		t.Fatal("suspended route")
	}
	platformOK(t, DeleteTenantRoute(ctx, q, "a", "enrollment_code", d))
	c.TenantID = "b"
	platformRefused(t, CreateDeviceClaim(ctx, q, c))
	platformRefused(t, ReleaseDeviceClaim(ctx, q, "b", c.IdentityMAC))
	if id, err := DeviceClaimOwner(ctx, q, c.IdentityMAC); err != nil || id != "a" {
		t.Fatal("claim lost on suspension")
	}
	platformOK(t, ReleaseDeviceClaim(ctx, q, "a", c.IdentityMAC))
	platformOK(t, CreateDeviceClaim(ctx, q, c))
}

func TestTenantTombstoneDependencies(t *testing.T) {
	db := platformFixture(t)
	ctx, q := t.Context(), db.SQL()
	platformOK(t, CreateUser(ctx, q, User{ID: "u", Username: "example", Role: "viewer", Created: T(1)}))
	platformOK(t, CreateTenantMember(ctx, q, TenantMember{"u", "b", "viewer", T(2)}))
	platformOK(t, CreateTenantRoleMapping(ctx, q, TenantRoleMapping{DirectoryClaim{"ldap", "group", "g"}, "b", "Readers", "viewer", T(2)}))
	platformOK(t, CreateTenantKey(ctx, q, "b", 1, testEnvelope(t, 1), T(2)))
	route := TenantRoute{"agent_host", "b", sha256.Sum256([]byte("example")), T(2)}
	platformOK(t, CreateTenantRoute(ctx, q, route))
	platformOK(t, CreateDeviceClaim(ctx, q, DeviceClaim{TenantID: "b", IdentityMAC: [32]byte{7}, Created: T(2)}))
	platformOK(t, db.Tx(ctx, func(tx *sql.Tx) error {
		return CreateTenantNetwork(ctx, tx, TenantNetwork{"b", "", "discovery", netip.MustParsePrefix("203.0.113.0/24"), T(2)})
	}))
	migrationFixtures(t, db, `INSERT INTO console_permits VALUES('b','bnd','crt','console.example.test','u',2);
		INSERT INTO console_keys VALUES('b','fp','key',9,2);
		INSERT INTO listener_names VALUES('b','name.example.test',0,'allowed','[]','u',2)`)
	end := T(5).Add(30 * 24 * time.Hour)
	_, err := q.ExecContext(ctx, `INSERT INTO sessions(id_hash,user_id,csrf_hash,created_ms,expires_ms,last_seen_ms,active_tenant_id)
		VALUES('h','u','c',3,?,3,'b')`, Ms(end)+1)
	platformOK(t, err)
	if id, err := LookupTenantRoute(ctx, q, route.Kind, route.Digest); err != nil || id != "b" {
		t.Fatalf("active route: %q, %v", id, err)
	}
	platformOK(t, ChangeTenantState(ctx, q, "b", "active", "suspended", T(4)))
	platformOK(t, ChangeTenantState(ctx, q, "b", "suspended", "deleting", T(5)))
	if _, err := LookupTenantRoute(ctx, q, route.Kind, route.Digest); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleting route: %v", err)
	}
	tombstone := func() error {
		return db.Tx(ctx, func(tx *sql.Tx) error { return TombstoneTenant(ctx, tx, "b", end) })
	}
	checkRows := func(want int) {
		t.Helper()
		for _, table := range []string{"tenant_keys", "tenant_members", "tenant_role_mappings", "tenant_routes", "tenant_networks", "device_claims", "console_permits", "console_keys", "listener_names"} {
			want := want
			if table == "device_claims" {
				want = 1 // a device stays with the tenant that used it first
			}
			if got := len(readMigrationRows(t, db, "SELECT 1 FROM "+table+" WHERE tenant_id='b'").rows); got != want {
				t.Errorf("%s: %d rows, want %d", table, got, want)
			}
		}
	}
	if err := tombstone(); !errors.Is(err, ErrConflict) {
		t.Fatalf("tombstone with selected session: %v", err)
	}
	checkRows(1)
	migrationFixtures(t, db, `UPDATE sessions SET active_tenant_id=NULL WHERE id_hash='h'`)
	platformOK(t, tombstone())
	checkRows(0)
}

func TestTenantBackupSets(t *testing.T) {
	db := platformFixture(t)
	ctx, q := t.Context(), db.SQL()
	create := func(id string, targets ...string) error {
		return db.Tx(ctx, func(tx *sql.Tx) error { return CreateBackupSet(ctx, tx, id, targets, T(2)) })
	}
	platformRefused(t, create("set"))
	platformRefused(t, create("set", "a", "missing"))
	platformRefused(t, create("set", "a", "a"))
	platformOK(t, create("set", PlatformTarget, "a", "b"))
	platformRefused(t, FinishBackupSet(ctx, q, "set", T(4)))
	failed := BackupSetMember{SetID: "set", Target: "a", State: "failed", Finished: T(3)}
	platformOK(t, FinishBackupMember(ctx, q, failed))
	platformRefused(t, FinishBackupMember(ctx, q, failed))
	ok := BackupSetMember{SetID: "set", Target: "b", State: "success", Archive: "example.vbackup", Finished: T(4)}
	platformRefused(t, FinishBackupMember(ctx, q, ok))
	ok.SHA256 = sha256.Sum256([]byte("archive"))
	platformOK(t, FinishBackupMember(ctx, q, ok))
	if rows, err := ListBackupSetMembers(ctx, q, "set"); err != nil || len(rows) != 3 || rows[0] != failed || rows[1] != ok || rows[2].State != "pending" {
		t.Fatalf("pending roster: %v", err)
	}
	ok.Target, ok.Archive = PlatformTarget, "platform.vbackup"
	platformOK(t, FinishBackupMember(ctx, q, ok))
	platformRefused(t, FinishBackupSet(ctx, q, "set", T(3)))
	platformOK(t, FinishBackupSet(ctx, q, "set", T(4)))
	platformRefused(t, FinishBackupSet(ctx, q, "set", T(5)))
	if s, err := GetBackupSet(ctx, q, "set"); err != nil || s.State != "incomplete" || s.Finished != T(4) {
		t.Fatalf("set: %+v, %v", s, err)
	}
	platformOK(t, create("single", "b"))
	ok.SetID, ok.Target, ok.Archive = "single", "b", "single.vbackup"
	platformOK(t, FinishBackupMember(ctx, q, ok))
	platformOK(t, FinishBackupSet(ctx, q, "single", T(5)))
	if sets, err := ListBackupSets(ctx, q); err != nil || len(sets) != 2 || sets[1].State != "complete" {
		t.Fatalf("sets: %+v, %v", sets, err)
	}
	platformOK(t, SetTenantRetention(ctx, q, "b", 21))
	platformOK(t, ChangeTenantState(ctx, q, "b", "active", "suspended", T(6)))
	platformOK(t, ChangeTenantState(ctx, q, "b", "suspended", "deleting", T(7)))
	platformOK(t, db.Tx(ctx, func(tx *sql.Tx) error { return TombstoneTenant(ctx, tx, "b", T(7).Add(30*24*time.Hour)) }))
	platformRefused(t, create("new", "b"))
	if rows, err := ListBackupSetMembers(ctx, q, "single"); err != nil || len(rows) != 1 || rows[0] != ok {
		t.Fatal("lost archive identity after deletion")
	}
	if tenant, err := GetTenant(ctx, q, "b"); err != nil || tenant.ID != "b" || tenant.State != "deleted" || tenant.BackupRetentionDays != 21 {
		t.Fatal("lost retention policy after deletion")
	}
}
