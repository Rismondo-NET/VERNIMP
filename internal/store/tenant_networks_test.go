package store

import (
	"database/sql"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Tenant "a" is the default tenant of platformFixture, "b" a second tenant.
// All ranges are invented.
func TestLoadTenantNetworks(t *testing.T) {
	db := platformFixture(t)
	ctx, q := t.Context(), db.SQL()
	platformOK(t, db.Tx(ctx, func(tx *sql.Tx) error {
		return CreateTenantNetwork(ctx, tx, TenantNetwork{TenantID: "b", Environment: "production", Purpose: "device", Prefix: netip.MustParsePrefix("10.20.0.0/16"), Created: T(2)})
	}))
	platformOK(t, db.Tx(ctx, func(tx *sql.Tx) error {
		return CreateTenantNetwork(ctx, tx, TenantNetwork{TenantID: "b", Purpose: "notification", Prefix: netip.MustParsePrefix("10.40.0.0/27"), Created: T(2)})
	}))
	// A range of the default tenant does not make it restricted.
	platformOK(t, db.Tx(ctx, func(tx *sql.Tx) error {
		return CreateTenantNetwork(ctx, tx, TenantNetwork{TenantID: "a", Purpose: "notification", Prefix: netip.MustParsePrefix("10.10.0.0/16"), Created: T(2)})
	}))
	provider, inside := netip.MustParseAddr("10.10.5.5"), netip.MustParseAddr("10.20.1.7")

	def, err := LoadTenantNetworks(ctx, q, "a")
	if err != nil || !def.Unrestricted() {
		t.Fatalf("default tenant: %v %v", def, err)
	}
	b, err := LoadTenantNetworks(ctx, q, "b")
	if err != nil || b.Unrestricted() {
		t.Fatalf("second tenant: %v", err)
	}
	if err := b.Allows(netguard.PurposeDevice, "production", inside); err != nil {
		t.Fatalf("own range refused: %v", err)
	}
	if err := b.Allows(netguard.PurposeDevice, "production", provider); !errors.Is(err, netguard.ErrTenantNetwork) {
		t.Fatalf("provider range reached: %v", err)
	}
	if err := b.Allows(netguard.PurposeNotification, "", netip.MustParseAddr("10.40.0.3")); err != nil {
		t.Fatalf("notification range refused: %v", err)
	}
	if err := b.Allows(netguard.PurposeHeartbeat, "", netip.MustParseAddr("10.40.0.3")); err == nil {
		t.Fatal("heartbeat used a notification range")
	}

	// The combined installation has no registry row for its cell.
	combined, err := LoadTenantNetworks(ctx, q, "combined")
	if err != nil || !combined.Unrestricted() {
		t.Fatalf("combined: %v", err)
	}
	// Once the file is a platform file, an unknown tenant is an error.
	toPlatform(t, db)
	if _, err := LoadTenantNetworks(ctx, q, "combined"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown tenant in a platform file: %v", err)
	}
	if b, err := LoadTenantNetworks(ctx, q, "b"); err != nil || b.Unrestricted() {
		t.Fatalf("second tenant in a platform file: %v", err)
	}
}

func toPlatform(t *testing.T, db *DB) {
	t.Helper()
	ctx, q := t.Context(), db.SQL()
	platformOK(t, SetDatabaseRole(ctx, q, DatabaseRole{Role: "combined"}, DatabaseRole{Role: "platform", Preparing: true}))
	platformOK(t, SetDatabaseRole(ctx, q, DatabaseRole{Role: "platform", Preparing: true}, DatabaseRole{Role: "platform"}))
}

// Invented key material: deterministic bytes, never a real key.
func testKEK(seed byte) []byte {
	kek := make([]byte, vault.KeySize)
	for i := range kek {
		kek[i] = byte(i) + seed
	}
	return kek
}

func claimVault(t *testing.T) *vault.Vault {
	t.Helper()
	v, err := vault.New(1, testKEK(7))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// claimFixture is a platform file with tenants a (default) and b and a claim key.
func claimFixture(t *testing.T) (*DB, *vault.Vault) {
	t.Helper()
	db := platformFixture(t)
	toPlatform(t, db)
	v := claimVault(t)
	platformOK(t, EnsureDeviceClaimKey(t.Context(), db, v, T(2)))
	return db, v
}

func claimOwnerOf(t *testing.T, db *DB, v *vault.Vault, namespace, identity string) (string, error) {
	t.Helper()
	mac, err := deviceClaimDigest(t.Context(), db.SQL(), v, namespace, identity)
	if err != nil {
		t.Fatal(err)
	}
	return DeviceClaimOwner(t.Context(), db.SQL(), mac)
}

func TestDeviceClaimKey(t *testing.T) {
	db, v := claimFixture(t)
	ctx, q := t.Context(), db.SQL()
	// Created once: a second call keeps the same key.
	first, err := FirstSecret(ctx, q, DeviceClaimKeyPurpose)
	platformOK(t, err)
	platformOK(t, EnsureDeviceClaimKey(ctx, db, v, T(3)))
	var keys int
	platformOK(t, q.QueryRowContext(ctx, `SELECT count(*) FROM secrets WHERE purpose=?`, DeviceClaimKeyPurpose).Scan(&keys))
	if again, _ := FirstSecret(ctx, q, DeviceClaimKeyPurpose); keys != 1 || again.ID != first.ID {
		t.Fatalf("claim key replaced: %d rows", keys)
	}
	one, err := deviceClaimDigest(ctx, q, v, "sample-firewall", "SN-0001")
	platformOK(t, err)
	again, _ := deviceClaimDigest(ctx, q, v, "sample-firewall", "SN-0001")
	other, _ := deviceClaimDigest(ctx, q, v, "sample-firewall", "SN-0002")
	otherNamespace, _ := deviceClaimDigest(ctx, q, v, "sample-nas", "SN-0001")
	// The separator keeps namespace and identity apart.
	shifted, _ := deviceClaimDigest(ctx, q, v, "sample-firewallS", "N-0001")
	if one != again || one == other || one == otherNamespace || one == shifted || one == ([32]byte{}) {
		t.Fatal("digest is not a stable keyed identity")
	}
	// The digest is not the vault's KEK-derived digest of the same input.
	if kek, _ := v.MAC(DeviceClaimKeyPurpose, []byte("sample-firewall\x00SN-0001")); string(kek) == string(one[:]) {
		t.Fatal("claim digest depends on the installation key")
	}
	for _, c := range [][2]string{{"", "SN-0001"}, {"sample-firewall", ""}, {"a\x00b", "x"}} {
		if _, err := deviceClaimDigest(ctx, q, v, c[0], c[1]); !errors.Is(err, ErrConflict) {
			t.Errorf("%q: %v", c, err)
		}
	}
}

// A rotation of the installation key re-wraps the claim key's envelope. The
// key bytes, and so every existing claim, stay the same.
func TestClaimSurvivesInstallationKeyRotation(t *testing.T) {
	db, v1 := claimFixture(t)
	ctx, q := t.Context(), db.SQL()
	platformOK(t, ClaimDevice(ctx, db, v1, "a", "sample-firewall", "SN-0001", T(3)))

	// Rotation: version 2 becomes current and the envelope is re-wrapped,
	// as a rotation does for every sealed row.
	v2, err := vault.New(2, testKEK(41))
	platformOK(t, err)
	platformOK(t, v2.AddKey(1, testKEK(7)))
	row, err := FirstSecret(ctx, q, DeviceClaimKeyPurpose)
	platformOK(t, err)
	next, err := v2.Rewrap(row.ObjectID, row.Purpose, row.Sealed)
	platformOK(t, err)
	platformOK(t, platformChange(q.ExecContext(ctx, `UPDATE secrets SET key_version=?,wrapped_dek=?,ciphertext=? WHERE id=?`,
		next.KeyVersion, next.WrappedDEK, next.Ciphertext, row.ID)))
	if after, _ := FirstSecret(ctx, q, DeviceClaimKeyPurpose); after.Sealed.KeyVersion != 2 {
		t.Fatalf("not re-wrapped: version %d", after.Sealed.KeyVersion)
	}
	// The vault's own digest changes with the current key; the claim's does not.
	before, _ := v1.MAC("device claim", []byte("x"))
	rotated, _ := v2.MAC("device claim", []byte("x"))
	if string(before) == string(rotated) {
		t.Fatal("test does not rotate the installation key")
	}
	// The installation retires version 1: only version 2 opens anything.
	v2only, err := vault.New(2, testKEK(41))
	platformOK(t, err)
	var claimed *DeviceClaimedError
	if err := ClaimDevice(ctx, db, v2only, "b", "sample-firewall", "SN-0001", T(4)); !errors.As(err, &claimed) || claimed.Holder != "a" {
		t.Fatalf("second tenant after rotation: %v", err)
	}
	platformOK(t, ClaimDevice(ctx, db, v2only, "a", "sample-firewall", "SN-0001", T(5)))
	if owner, err := claimOwnerOf(t, db, v2only, "sample-firewall", "SN-0001"); err != nil || owner != "a" {
		t.Fatalf("holder after rotation: %s %v", owner, err)
	}
}

func TestClaimRefusedWithoutAUsableKey(t *testing.T) {
	ctx := t.Context()
	t.Run("missing", func(t *testing.T) {
		db := platformFixture(t)
		toPlatform(t, db)
		if err := ClaimDevice(ctx, db, claimVault(t), "b", "sample-firewall", "SN-0001", T(3)); !errors.Is(err, ErrDeviceClaimKey) {
			t.Fatalf("got %v", err)
		}
		assertNoClaims(t, db)
	})
	t.Run("wrong installation key", func(t *testing.T) {
		db, _ := claimFixture(t)
		wrong, err := vault.New(1, testKEK(99))
		platformOK(t, err)
		if err := ClaimDevice(ctx, db, wrong, "b", "sample-firewall", "SN-0001", T(3)); !errors.Is(err, ErrDeviceClaimKey) {
			t.Fatalf("got %v", err)
		}
		assertNoClaims(t, db)
	})
	t.Run("damaged envelope", func(t *testing.T) {
		db, v := claimFixture(t)
		platformOK(t, platformChange(db.SQL().ExecContext(ctx, `UPDATE secrets SET ciphertext=zeroblob(48) WHERE purpose=?`, DeviceClaimKeyPurpose)))
		if err := ClaimDevice(ctx, db, v, "b", "sample-firewall", "SN-0001", T(3)); !errors.Is(err, ErrDeviceClaimKey) {
			t.Fatalf("got %v", err)
		}
		assertNoClaims(t, db)
	})
	t.Run("no vault", func(t *testing.T) {
		db, _ := claimFixture(t)
		if err := ClaimDevice(ctx, db, nil, "b", "sample-firewall", "SN-0001", T(3)); !errors.Is(err, ErrDeviceClaimKey) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("no new key while claims exist", func(t *testing.T) {
		db, v := claimFixture(t)
		platformOK(t, ClaimDevice(ctx, db, v, "a", "sample-firewall", "SN-0001", T(3)))
		platformOK(t, platformChange(db.SQL().ExecContext(ctx, `DELETE FROM secrets WHERE purpose=?`, DeviceClaimKeyPurpose)))
		if err := EnsureDeviceClaimKey(ctx, db, v, T(4)); !errors.Is(err, ErrDeviceClaimKey) {
			t.Fatalf("got %v", err)
		}
		if err := ClaimDevice(ctx, db, v, "b", "sample-firewall", "SN-0001", T(5)); !errors.Is(err, ErrDeviceClaimKey) {
			t.Fatalf("got %v", err)
		}
	})
}

func assertNoClaims(t *testing.T, db *DB) {
	t.Helper()
	var n int
	platformOK(t, db.SQL().QueryRowContext(t.Context(), `SELECT count(*) FROM device_claims`).Scan(&n))
	if n != 0 {
		t.Fatalf("%d claims written without a usable key", n)
	}
}

func TestClaimDevice(t *testing.T) {
	db := platformFixture(t)
	ctx, q := t.Context(), db.SQL()
	v := claimVault(t)

	// Combined: nothing is claimed and nothing is refused, even without a key.
	platformOK(t, ClaimDevice(ctx, db, v, "a", "sample-firewall", "SN-0001", T(2)))
	platformOK(t, ClaimDevice(ctx, db, v, "b", "sample-firewall", "SN-0001", T(2)))
	assertNoClaims(t, db)

	toPlatform(t, db)
	platformOK(t, EnsureDeviceClaimKey(ctx, db, v, T(2)))
	platformOK(t, ClaimDevice(ctx, db, v, "a", "sample-firewall", "SN-0001", T(3)))
	platformOK(t, ClaimDevice(ctx, db, v, "a", "sample-firewall", "SN-0001", T(4))) // idempotent for the holder
	err := ClaimDevice(ctx, db, v, "b", "sample-firewall", "SN-0001", T(5))
	var claimed *DeviceClaimedError
	if !errors.As(err, &claimed) || !errors.Is(err, ErrConflict) || err.Error() != "This device can't be added. Contact your provider." {
		t.Fatalf("second tenant: %v", err)
	}
	if strings.Contains(err.Error(), "SN-0001") {
		t.Fatal("refusal names the device")
	}
	objectType, objectID, condition, message, evidence := claimed.PlatformAlert()
	if objectType != "tenant" || objectID != "b" || condition != ConditionDeviceClaimed ||
		!strings.Contains(message, "b") || !strings.Contains(message, " a ") || strings.Contains(message, "SN-0001") ||
		evidence["holder"] != "a" || evidence["tenant"] != "b" {
		t.Fatalf("alert: %s %s %s %q %v", objectType, objectID, condition, message, evidence)
	}
	// Another namespace is another device.
	platformOK(t, ClaimDevice(ctx, db, v, "b", "sample-nas", "SN-0001", T(5)))
	if owner, err := claimOwnerOf(t, db, v, "sample-firewall", "SN-0001"); err != nil || owner != "a" {
		t.Fatalf("holder changed: %s %v", owner, err)
	}
	// A suspended holder keeps the device.
	platformOK(t, ChangeTenantState(ctx, q, "a", "active", "suspended", T(6)))
	if err := ClaimDevice(ctx, db, v, "b", "sample-firewall", "SN-0001", T(7)); !errors.As(err, &claimed) {
		t.Fatalf("suspended holder lost the device: %v", err)
	}
	// After an owner-qualified release the device can move.
	mac, err := deviceClaimDigest(ctx, q, v, "sample-firewall", "SN-0001")
	platformOK(t, err)
	platformRefused(t, ReleaseDeviceClaim(ctx, q, "b", mac))
	platformOK(t, ReleaseDeviceClaim(ctx, q, "a", mac))
	platformOK(t, ClaimDevice(ctx, db, v, "b", "sample-firewall", "SN-0001", T(8)))
	// An unknown tenant cannot claim.
	platformRefused(t, ClaimDevice(ctx, db, v, "nobody", "sample-firewall", "SN-0003", T(9)))
}

func TestClaimDeviceRefusesATenantFile(t *testing.T) {
	db := open(t)
	ctx := t.Context()
	platformOK(t, SetDatabaseRole(ctx, db.SQL(), DatabaseRole{Role: "combined"}, DatabaseRole{Role: "tenant", TenantID: "b", PlatformInstanceID: "sample-instance"}))
	if err := ClaimDevice(ctx, db, claimVault(t), "b", "sample-firewall", "SN-0001", T(2)); !errors.Is(err, ErrConflict) {
		t.Fatalf("claim in a tenant file: %v", err)
	}
}
