package app

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestInspectActivationPair(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := newInitializedSite(t)
	path := s.cfg.Database
	p := filepath.Join(filepath.Dir(path), "platform.db")
	// Snapshot just the synthetic fixture for a pre-commit role pair. This
	// exercises classification, not the production transfer or backup proof.
	for _, suffix := range []string{"", ".audit-anchor"} {
		splitCheck(t, os.WriteFile(p+suffix, s.read(path+suffix), 0600))
	}
	ring, err := vault.Load(s.cfg.KEKFile, 1)
	splitCheck(t, err)
	defer ring.Zero()
	keys := &keystore.Keystore{Vault: ring}
	db, err := store.OpenExisting(ctx, p)
	splitCheck(t, err)
	id, _, err := store.GetInstance(ctx, db.SQL())
	splitCheck(t, err)
	proof := activationProof{installation: id, tenant: store.NewID("tenant"), cell: store.NewID("inst"), prepared: true}
	version, err := store.LatestSchemaVersion()
	splitCheck(t, err)
	splitCheck(t, store.SetDatabaseRole(ctx, db.SQL(), store.DatabaseRole{Role: "combined"}, store.DatabaseRole{Role: "platform", Preparing: true}))
	splitCheck(t, store.CreateTenant(ctx, db.SQL(), store.Tenant{ID: proof.tenant, Name: "First", Default: true, SchemaVersion: version, Created: s.clk.Now()}))
	splitCheck(t, db.Close())
	withSnapshot := func(file string, check func(*sql.Tx) error) {
		lock, err := instancelock.AcquireOffline(file+".lock", nil)
		splitCheck(t, err)
		defer func() { splitCheck(t, lock.Release()) }()
		db, err := store.OpenReadOnly(ctx, file)
		splitCheck(t, err)
		defer func() { splitCheck(t, db.Close()) }()
		splitCheck(t, db.Tx(ctx, check))
	}
	postCommit := func() {
		// A separately initialized source models the committed cell with
		// an independent instance, audit chain and key, not a real rewrap.
		cell := newSeededSite(t)
		cell.mustInit()
		cellPath := cell.cfg.Database
		platformPath := filepath.Join(filepath.Dir(cellPath), "platform.db")
		for _, suffix := range []string{"", ".audit-anchor"} {
			splitCheck(t, os.WriteFile(platformPath+suffix, s.read(p+suffix), 0600))
		}
		cellRing, err := vault.Load(cell.cfg.KEKFile, 1)
		splitCheck(t, err)
		defer cellRing.Zero()
		cellKeys := &keystore.Keystore{Vault: cellRing}
		c, err := store.OpenExisting(ctx, cellPath)
		splitCheck(t, err)
		proof.cell, _, err = store.GetInstance(ctx, c.SQL())
		splitCheck(t, err)
		splitCheck(t, store.SetDatabaseRole(ctx, c.SQL(), store.DatabaseRole{Role: "combined"}, store.DatabaseRole{Role: "tenant", TenantID: proof.tenant, PlatformInstanceID: id}))
		splitCheck(t, c.Close())
		assertPhase := func(want splitrecovery.Decision) {
			withSnapshot(cellPath, func(o *sql.Tx) error {
				withSnapshot(platformPath, func(platform *sql.Tx) error {
					if got := inspectActivationPair(ctx, cellPath, o, platform, cellKeys, keys, proof); got != want {
						t.Fatalf("post-commit got %v want %v", got, want)
					}
					if inspectActivationPair(ctx, cellPath, o, platform, keys, keys, proof) != splitrecovery.Blocked {
						t.Fatal("accepted installation key for tenant")
					}
					return nil
				})
				return nil
			})
		}
		assertPhase(splitrecovery.FinishActivation)
		active, err := store.OpenExisting(ctx, platformPath)
		splitCheck(t, err)
		splitCheck(t, store.SetDatabaseRole(ctx, active.SQL(), store.DatabaseRole{Role: "platform", Preparing: true}, store.DatabaseRole{Role: "platform"}))
		splitCheck(t, active.Close())
		assertPhase(splitrecovery.Blocked)
		proof.completed = true
		assertPhase(splitrecovery.Split)
	}
	withSnapshot(path, func(o *sql.Tx) error {
		withSnapshot(p, func(platform *sql.Tx) error {
			check := func(ctx context.Context, pr activationProof, want splitrecovery.Decision) {
				t.Helper()
				if got := inspectActivationPair(ctx, path, o, platform, keys, keys, pr); got != want {
					t.Fatalf("got %v, want %v", got, want)
				}
			}
			check(ctx, proof, splitrecovery.AbortPreparation)
			wrong := proof
			wrong.installation = store.NewID("inst")
			check(ctx, wrong, splitrecovery.Blocked)
			wrong = proof
			wrong.tenant = store.NewID("tenant")
			check(ctx, wrong, splitrecovery.Blocked)
			wrong = proof
			wrong.completed = true
			check(ctx, wrong, splitrecovery.Blocked)
			wrong = proof
			wrong.prepared = false
			check(ctx, wrong, splitrecovery.Blocked)
			if inspectActivationPair(ctx, path, platform, o, keys, keys, proof) != splitrecovery.Blocked {
				t.Fatal("accepted reversed files")
			}
			return nil
		})
		return nil
	})
	postCommit()
}
