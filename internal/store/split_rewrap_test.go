package store

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func transferVault(t *testing.T, version uint32) *vault.Vault {
	t.Helper()
	var key [vault.KeySize]byte
	defer clear(key[:])
	_, err := rand.Read(key[:])
	platformOK(t, err)
	v, err := vault.New(version, key[:])
	platformOK(t, err)
	t.Cleanup(v.Zero)
	return v
}

type transferFixture struct {
	db             *DB
	installation   string
	source, target *vault.Vault
	plan           SplitSecretPlan
}

// Replace every inert metadata placeholder with a fresh, authenticated envelope.
// The mixed fixture has 17 tenant IDs, several with multiple consumers.
func newTransferFixture(t *testing.T, mixed bool, version uint32) transferFixture {
	t.Helper()
	ctx := t.Context()
	f := transferFixture{installation: NewID("inst"), source: transferVault(t, version), target: transferVault(t, 1)}
	if mixed {
		f.db = secretPlanDB(t)
	} else {
		f.db = open(t)
		migrationFixtures(t, f.db, splitAuthorityCA+secretPlanProbe)
	}
	_, err := f.db.SQL().ExecContext(ctx, `UPDATE instance SET instance_id=?`, f.installation)
	platformOK(t, err)
	migrationFixtures(t, f.db, `INSERT INTO audit_log(ts_ms,actor,action,outcome,prev_hash,hash) VALUES(1,'fixture','fixture','ok','','fixture')`)
	reader := splitAuthorityReader(t, f.db)
	f.plan, err = ReadSplitSecretPlan(ctx, reader)
	platformOK(t, err)
	platformOK(t, reader.Rollback())
	prior := f.source
	if version != 1 {
		var key [vault.KeySize]byte
		defer clear(key[:])
		_, err = rand.Read(key[:])
		platformOK(t, err)
		platformOK(t, f.source.AddKey(1, key[:]))
		prior, err = vault.New(1, key[:])
		platformOK(t, err)
		defer prior.Zero()
	}
	for id, class := range f.plan {
		sealer := f.source
		if class == SplitSecretKEKProbe || id == transferDNS {
			sealer = prior
		}
		sealTransferFixture(t, f.db.SQL(), id, sealer)
	}
	return f
}

const (
	transferProbe = "sec_000000000000000000000000"
	transferDNS   = "sec_000000000000000000000003"
	transferLast  = "sec_000000000000000000000017"
)

func sealTransferFixture(t *testing.T, q Querier, id string, v *vault.Vault) {
	t.Helper()
	ctx := t.Context()
	var object, purpose string
	platformOK(t, q.QueryRowContext(ctx, `SELECT object_id,purpose FROM main.secrets WHERE id=?`, id).Scan(&object, &purpose))
	var data [37]byte
	defer clear(data[:])
	_, err := rand.Read(data[:])
	platformOK(t, err)
	value := vault.NewSecret(data[:])
	defer value.Zero()
	sealed, err := v.Seal(object, purpose, value)
	platformOK(t, err)
	defer clear(sealed.WrappedDEK)
	defer clear(sealed.Ciphertext)
	if platformChange(q.ExecContext(ctx, `UPDATE main.secrets SET key_version=?,wrapped_dek=?,ciphertext=? WHERE id=?`,
		sealed.KeyVersion, sealed.WrappedDEK, sealed.Ciphertext, id)) != nil {
		t.Fatal("could not seal fixture")
	}
}

// Compare independently against an open, pre-write snapshot. Never print rows.
func (f transferFixture) check(t *testing.T, before *sql.Tx, q Querier, transferred bool) {
	t.Helper()
	var intact bool
	platformOK(t, q.QueryRowContext(t.Context(), `SELECT (SELECT count(*) FROM main.secrets)=?
		AND EXISTS(SELECT 1 FROM main.instance WHERE instance_id=?)
		AND EXISTS(SELECT 1 FROM main.database_role WHERE role='combined' AND preparing=0 AND tenant_id IS NULL AND platform_instance_id IS NULL)
		AND (SELECT count(*) FROM main.audit_log)=1 AND EXISTS(SELECT 1 FROM main.audit_log WHERE seq=1 AND action='fixture')
		AND EXISTS(SELECT 1 FROM main.internal_ca WHERE key_secret_id='sec_aaaaaaaaaaaaaaaaaaaaaaaa')
		AND (SELECT count(*) FROM main.console_certificate WHERE key_secret_id='sec_bbbbbbbbbbbbbbbbbbbbbbbb')=?`,
		len(f.plan), f.installation, b2i(len(f.plan) > 2)).Scan(&intact))
	if !intact {
		t.Fatal("unexpected change outside transfer set")
	}
	for id, class := range f.plan {
		f.checkRow(t, before, q, id, transferred && class != SplitSecretPlatformPair)
	}
}

func (f transferFixture) checkRow(t *testing.T, before *sql.Tx, q Querier, id string, moved bool) {
	t.Helper()
	ctx := t.Context()
	read := func(db Querier) (SecretRow, int64) {
		var r SecretRow
		var created int64
		if db.QueryRowContext(ctx, `SELECT id,object_id,purpose,created_ms,key_version,wrapped_dek,ciphertext
			FROM main.secrets WHERE id=? AND typeof(wrapped_dek)='blob' AND typeof(ciphertext)='blob'`, id).
			Scan(&r.ID, &r.ObjectID, &r.Purpose, &created, &r.Sealed.KeyVersion, &r.Sealed.WrappedDEK, &r.Sealed.Ciphertext) != nil {
			t.Fatal("missing or invalid transfer row")
		}
		return r, created
	}
	old, created := read(before)
	defer clear(old.Sealed.WrappedDEK)
	defer clear(old.Sealed.Ciphertext)
	got, now := read(q)
	defer clear(got.Sealed.WrappedDEK)
	defer clear(got.Sealed.Ciphertext)
	if old.ID != got.ID || old.ObjectID != got.ObjectID || old.Purpose != got.Purpose || created != now ||
		bytes.Equal(got.Sealed.WrappedDEK, old.Sealed.WrappedDEK) == moved || bytes.Equal(got.Sealed.Ciphertext, old.Sealed.Ciphertext) == moved {
		t.Fatal("wrong transfer set, stale box or metadata drift")
	}
	if !moved {
		if old.Sealed.KeyVersion != got.Sealed.KeyVersion {
			t.Fatal("unexpected version change")
		}
		return
	}
	left, err := f.source.Open(old.ObjectID, old.Purpose, old.Sealed)
	defer left.Zero()
	right, otherErr := f.target.Open(got.ObjectID, got.Purpose, got.Sealed)
	defer right.Zero()
	if got.Sealed.KeyVersion != 1 || err != nil || otherErr != nil || left.Len() == 0 || !bytes.Equal(left.Reveal(), right.Reveal()) {
		t.Fatal("content or target version changed incorrectly")
	}
	wrong, err := f.source.Open(got.ObjectID, got.Purpose, got.Sealed)
	wrong.Zero()
	if err == nil {
		t.Fatal("source opened transferred envelope")
	}
	wrong, err = f.target.Open(old.ObjectID, old.Purpose, old.Sealed)
	wrong.Zero()
	if err == nil {
		t.Fatal("target opened original envelope")
	}
}

func TestRewrapSplitSecrets(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mixed   bool
		version uint32
		changes int64
	}{
		{"probe-only", false, 1, 1},
		{"v1-to-v1", true, 1, 18},
		{"v7-and-v1-to-v1", true, 7, 18},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			f := newTransferFixture(t, tc.mixed, tc.version)
			before := splitAuthorityReader(t, f.db)
			_, err := ReadSplitSecretPlan(ctx, before)
			platformOK(t, err)
			writer, err := OpenExisting(ctx, f.db.Path())
			platformOK(t, err)
			t.Cleanup(func() { _ = writer.Close() })
			tx := inventoryTx(t, writer.SQL())
			if plan, err := ReadSplitSecretPlan(ctx, tx); plan != nil || err != ErrConflict {
				t.Fatal("reader accepted writer")
			}
			if _, err := ReadSplitAuthority(ctx, tx); err != ErrConflict {
				t.Fatal("authority reader accepted writer")
			}
			start := transientChanges(t, tx)
			platformOK(t, RewrapSplitSecrets(ctx, tx, f.installation, f.source, f.target))
			if transientChanges(t, tx)-start != tc.changes {
				t.Fatal("unexpected write count for shared references")
			}
			f.check(t, before, tx, true)
			f.check(t, before, f.db.SQL(), false)
			if RewrapSplitSecrets(ctx, tx, f.installation, f.source, f.target) != ErrConflict || transientChanges(t, tx)-start != tc.changes {
				t.Fatal("accepted replay or retried a target-owned row")
			}
			platformOK(t, tx.Rollback())
			f.check(t, before, splitAuthorityReader(t, f.db), false)
		})
	}
}
