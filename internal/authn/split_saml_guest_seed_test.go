package authn

import (
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
)

// Only guest tests that start on an active platform and never need a local
// password may use this image. Freeze the real preparation before instance
// creation, flows or journal bindings. No Service, password or IdP is cached.
var guestSeed struct {
	once   sync.Once
	image  []byte
	rootID string
}

func guestCells(t *testing.T) (splitSAMLFixture, TenantAccess, TenantAccess) {
	t.Helper()
	guestSeed.once.Do(func() {
		base := prepareSplitSAMLBase(t)
		base.local.Zero()
		db := base.service.DB
		accessOK(t, db.Close()) // last connection checkpoints the WAL
		image, err := os.ReadFile(db.Path())
		accessOK(t, err)
		guestSeed.image, guestSeed.rootID = image, base.root.ID
	})
	if len(guestSeed.image) == 0 {
		t.Fatal("guest preparation failed in another test")
	}
	// Only read the image. Each case owns its file, pool, clock, signing key,
	// configured public certificate, instance, platform service and both cells.
	ctx, path := t.Context(), filepath.Join(t.TempDir(), "v.db")
	accessOK(t, os.WriteFile(path, guestSeed.image, 0600))
	db, err := store.Open(ctx, path)
	accessOK(t, err)
	t.Cleanup(func() { _ = db.Close() })
	root, err := store.GetUser(ctx, db.SQL(), guestSeed.rootID)
	accessOK(t, err)
	clk := newServiceClock()
	idp := samldouble.New(t, accessDirectory, clk.Now())
	cfg, err := store.GetSignInSettings(ctx, db.SQL())
	accessOK(t, err)
	cfg.SAMLSigningCertificate = idp.CertificatePEM()
	accessOK(t, store.PutSignInSettings(ctx, db.SQL(), cfg))
	f := splitSAMLFixture{clk: clk, idp: idp, root: root, platformID: store.NewID("inst")}
	accessOK(t, store.CreateInstance(ctx, db.SQL(), f.platformID, clk.Now()))
	first, second := f.activatePlatform(t, db, audit.New(db, clk))
	return f, first, second
}

func activeGuestPlatform(t *testing.T) (splitSAMLFixture, TenantAccess) {
	t.Helper()
	f, first, second := guestCells(t)
	return f, f.bindReadyCells(first, second)
}
