package keystore

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func (f *keyFixture) seedSecrets(t *testing.T) {
	t.Helper()
	v := f.load(t, "a")
	defer v.Zero()
	for _, id := range []string{"first", "middle", "last"} {
		must(t, store.PutSecret(t.Context(), f.cell.SQL(), id, "object", "purpose", sealSample(t, v), store.T(3)))
	}
	cell := &Keystore{Vault: v, Clock: f.k.Clock}
	must(t, cell.CheckKEK(t.Context(), f.cell))
}

func (f *keyFixture) checkSecrets(t *testing.T, active, stored uint32) {
	t.Helper()
	ctx := t.Context()
	v := f.load(t, "a")
	defer v.Zero()
	if v.CurrentVersion() != active {
		t.Fatal("wrong active key")
	}
	rows, err := store.ListTenantKeys(ctx, f.platform.SQL(), "a")
	must(t, err)
	if len(rows) != int(active) || rows[active-1].State != "active" || (active > 1 && rows[0].State != "retained") {
		t.Fatal("unexpected key history")
	}
	var count int
	must(t, f.cell.SQL().QueryRowContext(ctx, `SELECT count(*) FROM secrets WHERE key_version=?`, stored).Scan(&count))
	if count != 4 {
		t.Fatal("partial cell rewrite")
	}
	for _, id := range []string{"first", "middle", "last"} {
		row, err := store.GetSecret(ctx, f.cell.SQL(), id)
		must(t, err)
		checkSample(t, v, row.Sealed)
	}
	cell := &Keystore{Vault: v, Clock: f.k.Clock}
	if ok, err := cell.ProveKEK(ctx, f.cell.SQL()); err != nil || !ok {
		t.Fatal("key check lost")
	}
}

func checkJournal(t *testing.T, db *store.DB, step string, done bool) {
	t.Helper()
	var intents, outcomes, total int
	must(t, db.SQL().QueryRowContext(t.Context(), `SELECT count(*) FILTER (WHERE event='intent' AND outcome=''),
		count(*) FILTER (WHERE event='outcome' AND outcome='succeeded'),count(*) FROM journal
		WHERE step=? AND idempotency_key='2' AND detail='' AND at_ms=10`, step).Scan(&intents, &outcomes, &total))
	if intents != 1 || done && outcomes != 1 || !done && outcomes != 0 || total != intents+outcomes {
		t.Fatalf("journal counts: intents=%d outcomes=%d total=%d", intents, outcomes, total)
	}
}

func cancelAfter(t *testing.T, db *store.DB, commits int) context.Context {
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	db.AfterCommit(func(context.Context) {
		commits--
		if commits == 0 {
			cancel()
		}
	})
	return ctx
}

func TestTenantRotationRestart(t *testing.T) {
	for _, at := range []string{"intent", "before-retain", "after-retain", "after-insert", "published", "middle", "cell-committed", "outcome"} {
		t.Run(at, func(t *testing.T) {
			f := fixture(t)
			f.seedSecrets(t)
			other := f.sealed(t, "b", 1)
			archive := sealSample(t, f.load(t, "a"))
			ctx := t.Context()
			var trigger *store.DB
			active, stored := uint32(1), uint32(1)
			switch at {
			case "intent":
				ctx = cancelAfter(t, f.platform, 1)
			case "before-retain", "after-retain", "after-insert":
				trigger = f.platform
				when := map[string]string{"before-retain": "BEFORE UPDATE OF state", "after-retain": "AFTER UPDATE OF state", "after-insert": "AFTER INSERT"}[at]
				exec(t, trigger, `CREATE TRIGGER interrupt `+when+` ON tenant_keys BEGIN SELECT RAISE(ABORT,'stop'); END`)
			case "published":
				ctx = cancelAfter(t, f.platform, 2)
				active = 2
			case "middle":
				active = 2
				trigger = f.cell
				exec(t, trigger, `CREATE TRIGGER interrupt AFTER UPDATE ON secrets WHEN (SELECT count(*) FROM secrets WHERE key_version=2)=2 BEGIN SELECT RAISE(ABORT,'stop'); END`)
			case "cell-committed":
				active, stored = 2, 2
				trigger = f.platform
				exec(t, trigger, `CREATE TRIGGER interrupt BEFORE INSERT ON journal WHEN NEW.event='outcome' BEGIN SELECT RAISE(ABORT,'stop'); END`)
			case "outcome":
				active, stored = 2, 2
			}
			err := f.k.RotateTenantKey(ctx, f.platform, f.cell, "a", 2)
			if (err == nil) != (at == "outcome") {
				t.Fatalf("unexpected rotation result: %v", err)
			}
			if trigger != nil {
				exec(t, trigger, `DROP TRIGGER interrupt`)
			}
			f.restart(t)
			checkJournal(t, f.platform, "rotate-tenant-key", at == "outcome")
			f.checkSecrets(t, active, stored)
			if active == 2 && at != "outcome" {
				if err := f.k.RotateTenantKey(t.Context(), f.platform, f.cell, "a", 3); !errors.Is(err, store.ErrConflict) {
					t.Fatal("advanced past pending rotation")
				}
			}
			var published vault.Sealed
			if active == 2 {
				published = f.sealed(t, "a", 2)
			}
			before, err := store.GetSecret(t.Context(), f.cell.SQL(), "first")
			must(t, err)
			must(t, f.k.RotateTenantKey(t.Context(), f.platform, f.cell, "a", 2))
			f.restart(t)
			checkJournal(t, f.platform, "rotate-tenant-key", true)
			f.checkSecrets(t, 2, 2)
			checkSample(t, f.load(t, "a"), archive)
			if !reflect.DeepEqual(other, f.sealed(t, "b", 1)) || active == 2 && !reflect.DeepEqual(published, f.sealed(t, "a", 2)) {
				t.Fatal("retry replaced an existing KEK")
			}
			after, err := store.GetSecret(t.Context(), f.cell.SQL(), "first")
			must(t, err)
			if stored == 2 && !reflect.DeepEqual(before, after) {
				t.Fatal("retry rewrote an already-current secret")
			}
		})
	}
}

func TestTenantRotationRefusals(t *testing.T) {
	ctx := t.Context()
	f := fixture(t)
	f.seedSecrets(t)
	if err := f.k.RotateTenantKey(ctx, f.platform, f.cell, "b", 2); err == nil {
		t.Fatal("wrong tenant accepted")
	}
	if err := f.k.RotateTenantKey(ctx, f.platform, f.cell, "a", 3); !errors.Is(err, store.ErrConflict) {
		t.Fatal("skipped a version")
	}
	wrong := installation(t, 1, generated(t))
	if err := wrong.RotateTenantKey(ctx, f.platform, f.cell, "a", 2); !errors.Is(err, vault.ErrOpen) {
		t.Fatal("wrong installation key accepted")
	}
	f.checkSecrets(t, 1, 1)
	row, err := store.GetSecret(ctx, f.cell.SQL(), "middle")
	must(t, err)
	foreign := sealSample(t, f.load(t, "b"))
	exec(t, f.cell, `UPDATE secrets SET wrapped_dek=?,ciphertext=? WHERE id='middle'`, foreign.WrappedDEK, foreign.Ciphertext)
	if err := f.k.RotateTenantKey(ctx, f.platform, f.cell, "a", 2); !errors.Is(err, vault.ErrOpen) {
		t.Fatal("foreign data key accepted")
	}
	exec(t, f.cell, `UPDATE secrets SET wrapped_dek=?,ciphertext=? WHERE id='middle'`, row.Sealed.WrappedDEK, row.Sealed.Ciphertext)
	f.checkSecrets(t, 1, 1)
	must(t, f.k.RotateTenantKey(ctx, f.platform, f.cell, "a", 2))
	f.checkSecrets(t, 2, 2)
}

func TestInstallationRewrapWrongSource(t *testing.T) {
	f := fixture(t)
	k := installation(t, 2, generated(t))
	must(t, k.Vault.AddKey(1, generated(t).Reveal()))
	if err := k.RewrapTenantKeys(t.Context(), f.platform); !errors.Is(err, vault.ErrOpen) {
		t.Fatal("wrong old wrapping key accepted")
	}
	var n int
	must(t, f.platform.SQL().QueryRowContext(t.Context(), `SELECT count(*) FROM journal`).Scan(&n))
	if n != 0 {
		t.Fatal("invalid source recorded a rotation")
	}
	f.load(t, "a")
	f.load(t, "b")
}

func TestInstallationRewrapRestart(t *testing.T) {
	for _, at := range []string{"intent", "first", "middle", "last", "before-outcome", "outcome"} {
		t.Run(at, func(t *testing.T) {
			f := fixture(t)
			f.seedSecrets(t)
			oldSample := sealSample(t, f.load(t, "a"))
			otherSample := sealSample(t, f.load(t, "b"))
			must(t, f.k.RotateTenantKey(t.Context(), f.platform, f.cell, "a", 2))
			root := generated(t)
			newRoot := func() *Keystore {
				k := installation(t, 2, root)
				must(t, k.Vault.AddKey(1, f.root.Reveal()))
				return k
			}
			ctx := t.Context()
			switch at {
			case "intent":
				ctx = cancelAfter(t, f.platform, 1)
			case "first", "middle", "last":
				n := map[string]string{"first": "1", "middle": "2", "last": "3"}[at]
				exec(t, f.platform, `CREATE TRIGGER interrupt AFTER UPDATE OF wrapping_version ON tenant_keys WHEN (SELECT count(*) FROM tenant_keys WHERE wrapping_version=2)=`+n+` BEGIN SELECT RAISE(ABORT,'stop'); END`)
			case "before-outcome":
				exec(t, f.platform, `CREATE TRIGGER interrupt BEFORE INSERT ON journal WHEN NEW.event='outcome' BEGIN SELECT RAISE(ABORT,'stop'); END`)
			}
			err := newRoot().RewrapTenantKeys(ctx, f.platform)
			if (err == nil) != (at == "outcome") {
				t.Fatalf("unexpected rewrap result: %v", err)
			}
			exec(t, f.platform, `DROP TRIGGER IF EXISTS interrupt`)
			f.restart(t)
			checkJournal(t, f.platform, "rewrap-tenant-keys", at == "outcome")
			if at == "outcome" {
				f.k = installation(t, 2, root)
			}
			f.checkSecrets(t, 2, 2)
			checkSample(t, f.load(t, "b"), otherSample)
			before := f.sealed(t, "a", 1)
			must(t, newRoot().RewrapTenantKeys(t.Context(), f.platform))
			f.restart(t)
			checkJournal(t, f.platform, "rewrap-tenant-keys", true)
			if _, err := f.k.LoadTenantVault(t.Context(), f.platform, "a"); !errors.Is(err, vault.ErrOpen) {
				t.Fatal("old installation key opened new rows")
			}
			if err := f.k.RewrapTenantKeys(t.Context(), f.platform); !errors.Is(err, store.ErrConflict) {
				t.Fatal("installation key downgrade")
			}
			f.k = installation(t, 2, root) // no old wrapping key
			f.checkSecrets(t, 2, 2)
			checkSample(t, f.load(t, "a"), oldSample)
			checkSample(t, f.load(t, "b"), otherSample)
			after := f.sealed(t, "a", 1)
			if after.KeyVersion != 2 || bytes.Equal(before.WrappedDEK, after.WrappedDEK) != (at == "outcome") {
				t.Fatal("unexpected retained key rewrite")
			}
		})
	}
}
