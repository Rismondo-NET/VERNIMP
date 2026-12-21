package authn

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
)

// These tables vary the callback after the same verified first-tenant
// migration. Share only a closed image within one table, before activation
// and before any exchange. Each case gets private files, services, a clock,
// a new signing key, an independent pending flow and a real signed response.
// TestSplitSAMLReconcileExchange still runs directly from migration to denial.
func reconcileCases(t *testing.T) func(*testing.T, samldouble.Login) *reconcileCallback {
	t.Helper()
	account := store.SplitSAMLAccount{UserID: store.NewID("usr"), IDPTenant: accessDirectory,
		IDPSubject: accessGuest, State: store.SplitSAMLAccountEnabled}
	seed := migrateSAMLFirstTenant(t, account, true)
	db := seed.service.DB
	id, rootID, now := seed.platformID, seed.root.ID, seed.clk.Now()
	migratedCert := seed.idp.CertificatePEM()
	// Migration's read-only pools live until cleanup. Closing only the writer
	// does not guarantee that the main file contains the committed changes.
	var busy, frames, copied int
	accessOK(t, db.SQL().QueryRowContext(t.Context(), "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &frames, &copied))
	if busy != 0 || frames != 0 || copied != 0 {
		t.Fatal("incomplete migration checkpoint")
	}
	accessOK(t, db.Close())
	image, err := os.ReadFile(db.Path())
	accessOK(t, err)
	t.Cleanup(func() { clear(image) })
	return func(t *testing.T, login samldouble.Login) *reconcileCallback {
		t.Helper()
		ctx := t.Context()
		path := filepath.Join(t.TempDir(), "platform.db")
		accessOK(t, os.WriteFile(path, image, 0600))
		db, err := store.OpenExisting(ctx, path)
		accessOK(t, err)
		t.Cleanup(func() { accessOK(t, db.Close()) })
		root, err := store.GetUser(ctx, db.SQL(), rootID)
		accessOK(t, err)
		clk := clock.NewFake(now)
		idp := samldouble.New(t, accessDirectory, clk.Now())
		cfg, err := store.GetSignInSettings(ctx, db.SQL())
		accessOK(t, err)
		if cfg.SAMLSigningCertificate != migratedCert {
			t.Fatal("unexpected migrated signing certificate")
		}
		cfg.SAMLSigningCertificate = idp.CertificatePEM()
		accessOK(t, ValidateSplitSAMLSettings(cfg, "https://console.example.test"+SignInCallbackPath, clk))
		accessOK(t, store.PutSignInSettings(ctx, db.SQL(), cfg))
		p := &reconcileCallback{splitSAMLFixture: splitSAMLFixture{clk: clk, idp: idp, root: root, platformID: id}}
		p.cell = p.activateFirstTenantFrom(t, db, audit.New(db, clk))
		return p.startExchange(t, account, login)
	}
}

func TestSplitSAMLReconcileCaseIsolation(t *testing.T) {
	t.Parallel()
	fresh := reconcileCases(t)
	login := samldouble.Login{Groups: []string{accessGroup}}
	a, b := fresh(t, login), fresh(t, login)
	if a.service == b.service || a.service.DB.Path() == b.service.DB.Path() || a.cell.DB.Path() == b.cell.DB.Path() ||
		a.idp.CertificatePEM() == b.idp.CertificatePEM() || a.want.PendingFlow.ID == b.want.PendingFlow.ID {
		t.Fatal("callback fixtures share mutable state or a signing identity")
	}
	at := b.clk.Now()
	a.clk.Advance(time.Second)
	accessOK(t, a.fed.DenySAMLReconcile(t.Context(), a.in, a.plan))
	a.check(t, store.FlowFailed, entraid.Internal, 2, 1, 1)
	if b.clk.Now() != at {
		t.Fatal("sibling clock changed")
	}
	b.check(t, store.FlowPending, "", 0, 0, 0)
	accessOK(t, b.fed.DenySAMLReconcile(t.Context(), b.in, b.plan))
	b.check(t, store.FlowFailed, entraid.Internal, 2, 1, 1)
	// A later copy must still start from the original, untouched image.
	c := fresh(t, login)
	if c.clk.Now() != at || c.before != a.before || c.want.PendingFlow.ID == a.want.PendingFlow.ID || c.want.PendingFlow.ID == b.want.PendingFlow.ID {
		t.Fatal("later callback inherited changes from a previous case")
	}
	c.check(t, store.FlowPending, "", 0, 0, 0)
}
