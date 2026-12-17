package store_test

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// The refusal carries what the platform alert needs; raising it with the
// platform audit writer opens one alert per claiming tenant that names both
// tenants, and a repeated attempt updates it in place.
func TestRefusedClaimRaisesOnePlatformAlert(t *testing.T) {
	path := filepath.Join(t.TempDir(), "platform.db")
	dbfixture.Seed(t, path)
	db, err := store.Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx, q := t.Context(), db.SQL()
	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, id := range []string{"sample-default", "sample-customer"} {
		if err := store.CreateTenant(ctx, q, store.Tenant{ID: id, Name: id, Default: id == "sample-default", Created: start, SchemaVersion: 94}); err != nil {
			t.Fatal(err)
		}
	}
	for _, step := range [][2]store.DatabaseRole{
		{{Role: "combined"}, {Role: "platform", Preparing: true}},
		{{Role: "platform", Preparing: true}, {Role: "platform"}},
	} {
		if err := store.SetDatabaseRole(ctx, q, step[0], step[1]); err != nil {
			t.Fatal(err)
		}
	}
	kek := make([]byte, vault.KeySize)
	for i := range kek {
		kek[i] = byte(i) + 3 // invented test key
	}
	v, err := vault.New(1, kek)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.EnsureDeviceClaimKey(ctx, db, v, start); err != nil {
		t.Fatal(err)
	}
	if err := store.ClaimDevice(ctx, db, v, "sample-default", "sample-firewall", "SN-0009", start); err != nil {
		t.Fatal(err)
	}
	w := audit.New(db, clock.NewFake(start))
	for range 2 {
		err := store.ClaimDevice(ctx, db, v, "sample-customer", "sample-firewall", "SN-0009", start)
		var claimed *store.DeviceClaimedError
		if !errors.As(err, &claimed) {
			t.Fatalf("got %v", err)
		}
		objectType, objectID, condition, message, evidence := claimed.PlatformAlert()
		if err := w.RaiseAlertWithEvidence(ctx, q, objectType, objectID, condition, message, evidence); err != nil {
			t.Fatal(err)
		}
	}
	var message string
	var occurrences int
	if err := q.QueryRowContext(ctx, `SELECT message,occurrences FROM alerts WHERE object_type='tenant' AND object_id='sample-customer' AND condition=? AND state='open'`,
		store.ConditionDeviceClaimed).Scan(&message, &occurrences); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(message, "sample-customer") || !strings.Contains(message, "sample-default") || strings.Contains(message, "SN-0009") || occurrences != 2 {
		t.Fatalf("alert %q x%d", message, occurrences)
	}
}
