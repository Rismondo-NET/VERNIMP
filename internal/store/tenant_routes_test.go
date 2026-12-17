package store

import (
	"crypto/sha256"
	"database/sql"
	"errors"
	"testing"
	"time"
)

func TestTenantRoutesAndClaims(t *testing.T) {
	db := platformFixture(t)
	ctx, q := t.Context(), db.SQL()
	kinds := []string{"agent_host", "enrollment_code", "bulk_code", "enrollment_receipt", "device_code", "mcp_token", "metrics_token", "acme_profile", "issuing_ca"}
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
	if tenant, err := GetTenant(ctx, q, "b"); err != nil || tenant.BackupRetentionDays != 21 {
		t.Fatal("lost retention policy after deletion")
	}
}
