package keystore

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Rotation is offline. The caller holds the maintenance gate across all phases,
// pins the current cell generation and reloads the ring before admitting writes.
// The journal describes the desired version, never key bytes. A committed
// intent without an outcome means reconcile by reading the two files again.
type rotation struct {
	job, step string
	target    uint32
}

func (r rotation) last(ctx context.Context, tx *sql.Tx) (string, string, error) {
	var event, target string
	err := tx.QueryRowContext(ctx, `SELECT event,idempotency_key FROM journal WHERE job_id=? AND step=? ORDER BY id DESC LIMIT 1`, r.job, r.step).Scan(&event, &target)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil
	}
	return event, target, err
}

func (k *Keystore) record(ctx context.Context, tx *sql.Tx, r rotation, event string) error {
	last, target, err := r.last(ctx, tx)
	if err != nil {
		return err
	}
	want := fmt.Sprint(r.target)
	if last == "intent" && target != want {
		return store.ErrConflict // finish the interrupted rotation first
	}
	if target == want && (last == event || last == "outcome") {
		return nil
	}
	outcome := ""
	if event == "outcome" {
		if last != "intent" || target != want {
			return store.ErrConflict
		}
		outcome = "succeeded"
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO journal(job_id,step,attempt,event,outcome,idempotency_key,at_ms)
		VALUES(?,?,1,?,?,?,?)`, r.job, r.step, event, outcome, want, store.Ms(k.Clock.Now()))
	return err
}

func checkCell(ctx context.Context, platform, cell store.Querier, id string) error {
	instance, _, err := store.GetInstance(ctx, platform)
	if err != nil {
		return err
	}
	link, err := store.GetDatabaseRole(ctx, cell)
	if err != nil {
		return err
	}
	if link.Role != "tenant" || link.TenantID != id || link.PlatformInstanceID != instance {
		return errors.New("keystore: tenant database link mismatch")
	}
	return nil
}

// RotateTenantKey is retried with the SAME explicit target, never current+1
// computed after an uncertain result. Each commit leaves all data readable:
// intent; both KEKs durable; all cell rows durable; outcome. The old state
// change and new row share one platform transaction because 0097 permits
// exactly one active KEK. No cross-database atomic commit is assumed.
func (k *Keystore) RotateTenantKey(ctx context.Context, platform, cell *store.DB, id string, target uint32) error {
	if target < 2 || platform == cell {
		return store.ErrConflict
	}
	r := rotation{"tenant-key:" + hex.EncodeToString([]byte(id)), "rotate-tenant-key", target}
	if err := platform.Tx(ctx, func(tx *sql.Tx) error {
		keys, err := k.readKeys(ctx, tx, id)
		if err != nil {
			return err
		}
		defer keys.zero()
		active := keys[len(keys)-1].version
		if active != target-1 && active != target {
			return store.ErrConflict
		}
		v, err := keys.build()
		if err != nil {
			return err
		}
		defer v.Zero()
		if err := cell.Tx(ctx, func(c *sql.Tx) error {
			if err := checkCell(ctx, tx, c, id); err != nil {
				return err
			}
			return store.CheckCellSecrets(ctx, c, v)
		}); err != nil {
			return err
		}
		return k.record(ctx, tx, r, "intent")
	}); err != nil {
		return err
	}
	if err := platform.Tx(ctx, func(tx *sql.Tx) error {
		keys, err := k.readKeys(ctx, tx, id)
		if err != nil {
			return err
		}
		defer keys.zero()
		active := keys[len(keys)-1].version
		if active == target {
			return nil // already published; never replace the saved key
		}
		if active != target-1 {
			return store.ErrConflict
		}
		sl, err := k.newEnvelope(id, target)
		if err != nil {
			return err
		}
		return store.RotateTenantKey(ctx, tx, id, active, target, sl, k.Clock.Now())
	}); err != nil {
		return err
	}
	// Lock platform first and keep it locked until the cell commit is known.
	// An interrupted outcome is safe: retry authenticates current rows in place.
	return platform.Tx(ctx, func(tx *sql.Tx) error {
		keys, err := k.readKeys(ctx, tx, id)
		if err != nil {
			return err
		}
		defer keys.zero()
		if keys[len(keys)-1].version != target {
			return store.ErrConflict
		}
		v, err := keys.build()
		if err != nil {
			return err
		}
		defer v.Zero()
		if err := cell.Tx(ctx, func(c *sql.Tx) error {
			if err := checkCell(ctx, tx, c, id); err != nil {
				return err
			}
			return store.RewrapCellSecrets(ctx, c, v)
		}); err != nil {
			return err
		}
		return k.record(ctx, tx, r, "outcome")
	})
}

// RewrapTenantKeys covers only tenant_keys, NOT installation key files,
// platform secrets or archives. Before calling, durably provision both KEKs:
// use the new installation vault with the old version registered via AddKey.
// Keep both available through restart. All envelope updates and the outcome
// commit together. A retry verifies even rows already at the requested version.
func (k *Keystore) RewrapTenantKeys(ctx context.Context, platform *store.DB) error {
	target := k.Vault.CurrentVersion()
	if target == 0 {
		return store.ErrConflict
	}
	r := rotation{"installation-key", "rewrap-tenant-keys", target}
	if err := platform.Tx(ctx, func(tx *sql.Tx) error {
		if err := checkPlatform(ctx, tx); err != nil {
			return err
		}
		var newer bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM tenant_keys WHERE wrapping_version>?)`, target).Scan(&newer); err != nil {
			return err
		}
		if newer {
			return store.ErrConflict
		}
		// A wrong source key must not leave an intent that blocks the next
		// valid rotation. Discard each authenticated set before reading another.
		owners, err := store.TenantKeyOwners(ctx, tx)
		if err != nil {
			return err
		}
		for _, id := range owners {
			keys, err := k.readKeys(ctx, tx, id)
			if err != nil {
				return err
			}
			keys.zero()
		}
		return k.record(ctx, tx, r, "intent")
	}); err != nil {
		return err
	}
	return platform.Tx(ctx, func(tx *sql.Tx) error {
		owners, err := store.TenantKeyOwners(ctx, tx)
		if err != nil {
			return err
		}
		for _, id := range owners {
			keys, err := store.ListTenantKeys(ctx, tx, id)
			if err != nil {
				return err
			}
			for _, key := range keys {
				old, err := store.GetSealedTenantKey(ctx, tx, id, key.Version)
				if err != nil {
					return err
				}
				object := tenantObject(id, key.Version)
				if old.KeyVersion == target {
					value, err := k.Vault.Open(object, tenantPurpose, old)
					value.Zero()
					if err != nil {
						return err
					}
					continue
				}
				next, err := k.Vault.Rewrap(object, tenantPurpose, old)
				if err != nil {
					return err
				}
				if err := store.ReplaceTenantWrapping(ctx, tx, id, key.Version, old, next); err != nil {
					return err
				}
			}
		}
		return k.record(ctx, tx, r, "outcome")
	})
}
