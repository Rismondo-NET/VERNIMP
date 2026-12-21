package app

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestCreateSplitBackup(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := newSeededSite(t)
	token := tokenLine.FindStringSubmatch(s.mustInit())[1]
	a := s.open()
	owner, err := a.Auth.Bootstrap(ctx, vault.SecretString(token), "admin", vault.SecretString(store.NewID("test")))
	splitCheck(t, err)
	_, err = a.Auth.CreateUser(ctx, owner.ID, "fallback", vault.SecretString(store.NewID("test")), authz.Admin)
	splitCheck(t, err)
	splitCheck(t, a.Close())
	blockers, err := inspectCombined(ctx, s.cfg)
	splitCheck(t, err)
	if len(blockers) != 0 {
		t.Fatalf("unexpected blockers: %v", blockers)
	}
	lock, err := instancelock.AcquireOffline(s.cfg.Database+".lock", nil)
	splitCheck(t, err)
	defer func() { splitCheck(t, lock.Release()) }()
	db, err := store.OpenExisting(ctx, s.cfg.Database)
	splitCheck(t, err)
	defer func() { splitCheck(t, db.Close()) }()
	ring, err := vault.Load(s.cfg.KEKFile, 1)
	splitCheck(t, err)
	defer ring.Zero()
	id, _, err := store.GetInstance(ctx, db.SQL())
	splitCheck(t, err)
	journal := audit.New(db, s.clk)
	before, err := journal.Head(ctx)
	splitCheck(t, err)
	dir := filepath.Join(t.TempDir(), "attempt")
	splitCheck(t, os.Mkdir(dir, 0700))
	admin, err := store.GetUserByName(ctx, db.SQL(), "admin")
	splitCheck(t, err)
	ref := splitrecovery.IntentRef{AttemptID: store.NewID("split"), InstallationID: id, ApprovalID: store.NewID("apv")}
	intent := splitrecovery.Intent{IntentRef: ref, CellInstanceID: store.NewID("inst"), TenantID: store.NewID("tenant"), TenantName: "Default", AdminID: admin.ID, ServerVersion: "0.1.37", ChainHead: before}
	out := filepath.Join(dir, "backup")
	splitCheck(t, os.Mkdir(out, 0700))
	keys := &keystore.Keystore{Vault: ring, Clock: s.clk}
	attempt := splitBackupAttempt{path: s.cfg.Database, dir: dir, keys: keys, ref: ref}
	refuse := func(a splitBackupAttempt, want splitrecovery.Intent) {
		t.Helper()
		if r, d, err := a.create(ctx, db, want); !errors.Is(err, tenancy.ErrUnavailable) || r != (backup.Record{}) || d != "" {
			t.Fatal("accepted missing or inconsistent intent")
		}
		entries, err := os.ReadDir(out)
		splitCheck(t, err)
		h, err := journal.Head(ctx)
		splitCheck(t, err)
		if len(entries) != 0 || h != before {
			t.Fatal("backup started before intent validation")
		}
	}
	refuse(attempt, intent)
	splitCheck(t, splitrecovery.WriteIntent(ctx, dir, ring, intent))
	wrong := intent
	wrong.InstallationID = store.NewID("inst")
	refuse(attempt, wrong)
	wrong = intent
	wrong.CellInstanceID = store.NewID("inst")
	refuse(attempt, wrong)
	wrongPath := attempt
	wrongPath.path = filepath.Join(dir, "other.db")
	refuse(wrongPath, intent)
	// A second eligible administrator must not stand in for the pinned one.
	splitCheck(t, store.SetUserDisabled(ctx, db.SQL(), admin.ID, true))
	refuse(attempt, intent)
	splitCheck(t, store.SetUserDisabled(ctx, db.SQL(), admin.ID, false))
	record, digest, err := attempt.create(ctx, db, intent)
	splitCheck(t, err)
	after, err := journal.Head(ctx)
	splitCheck(t, err)
	if after.Seq != before.Seq+2 || record.ChainHead != before || len(digest) != 64 || !record.Authenticated {
		t.Fatal("unbound migration backup")
	}
	if backup.RehearseCombined(ctx, backup.RehearseCombinedOptions{From: filepath.Join(out, record.Name), InstanceID: id, ServerVersion: intent.ServerVersion, ArchiveSHA256: digest, ChainHead: after, Installation: ring, Clock: s.clk}) == nil {
		t.Fatal("accepted post-publication head")
	}
	// Use a current head to isolate refusal of the occupied directory.
	opt := backup.CreateCombinedOptions{Source: db, Installation: ring, InstanceID: id, ServerVersion: intent.ServerVersion, Out: out, Clock: s.clk, ChainHead: after}
	if r, d, err := backup.CreateCombined(ctx, opt); err == nil || r != (backup.Record{}) || d != "" {
		t.Fatal("reused occupied attempt")
	}
	end, err := journal.Head(ctx)
	splitCheck(t, err)
	if end != after {
		t.Fatal("repeated publication")
	}
	base := filepath.Dir(s.cfg.Database)
	unexpected := func(splitrecovery.Prepared) error { t.Fatal("unexpected preparation"); return nil }
	if !errors.Is(attempt.stage(ctx, intent, unexpected), tenancy.ErrUnavailable) || !splitDestinationVacant(base) {
		t.Fatal("staged without receipt")
	}
	if !errors.Is(attempt.check(ctx), tenancy.ErrUnavailable) {
		t.Fatal("accepted missing receipt")
	}
	if !errors.Is(attempt.record(ctx, record, "invalid"), tenancy.ErrUnavailable) {
		t.Fatal("accepted unrelated digest")
	}
	splitCheck(t, attempt.record(ctx, record, digest))
	fresh, err := vault.Load(s.cfg.KEKFile, 1)
	splitCheck(t, err)
	defer fresh.Zero()
	reopened := splitBackupAttempt{path: s.cfg.Database, dir: dir, keys: &keystore.Keystore{Vault: fresh, Clock: s.clk}, ref: ref}
	splitCheck(t, reopened.check(ctx))
	wrongRef := reopened
	wrongRef.ref.ApprovalID = store.NewID("apv")
	if !errors.Is(wrongRef.check(ctx), tenancy.ErrUnavailable) {
		t.Fatal("accepted wrong approval reference")
	}
	other := intent
	other.CellInstanceID = store.NewID("inst")
	if !errors.Is(reopened.stage(ctx, other, unexpected), tenancy.ErrUnavailable) || !splitDestinationVacant(base) {
		t.Fatal("staged a different intent")
	}
	var observed splitrecovery.Prepared
	splitCheck(t, reopened.stage(ctx, intent, func(p splitrecovery.Prepared) error {
		for _, path := range []string{s.cfg.Database, filepath.Join(base, splitStageDir, "platform.db")} {
			if l, err := instancelock.AcquireOffline(path+".lock", nil); err == nil {
				_ = l.Release()
				t.Fatal("offline lock released before evidence")
			}
		}
		if p.Intent != intent || p.CombinedHead != after || p.PlatformHead.Seq != 2 {
			t.Fatal("wrong snapshot boundary")
		}
		observed = p
		return splitrecovery.WritePrepared(ctx, dir, fresh, p)
	}))
	splitCheck(t, splitrecovery.CheckPrepared(ctx, dir, ring, observed))
	splitCheck(t, attempt.checkPrepared(ctx, intent))
	if !errors.Is(attempt.checkPrepared(ctx, other), tenancy.ErrUnavailable) {
		t.Fatal("accepted different cell on readback")
	}
	proof := filepath.Join(dir, "migration.prepared")
	splitCheck(t, os.Rename(proof, proof+".held"))
	if !errors.Is(attempt.checkPrepared(ctx, intent), tenancy.ErrUnavailable) {
		t.Fatal("inferred missing proof from platform")
	}
	if _, err := os.Lstat(proof); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("regenerated missing proof")
	}
	splitCheck(t, os.Rename(proof+".held", proof))
	splitCheck(t, reopened.checkPrepared(ctx, intent))
	// Exercise only rollback, never commit a partial role transition.
	const usedBootstrap = `SELECT count(*) FROM main.bootstrap WHERE used_ms IS NOT NULL`
	var n int
	splitCheck(t, db.SQL().QueryRowContext(ctx, usedBootstrap).Scan(&n))
	if n != 1 {
		t.Fatal("missing consumed bootstrap fixture")
	}
	interrupted := errors.New("stop before role change")
	err = db.Tx(ctx, func(tx *sql.Tx) error {
		if err := store.DiscardSplitTransient(ctx, tx, intent.InstallationID); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, usedBootstrap).Scan(&n); err != nil || n != 0 {
			return errors.New("bootstrap remained in writer")
		}
		return interrupted
	})
	if !errors.Is(err, interrupted) {
		t.Fatal("did not reach the interruption boundary")
	}
	splitCheck(t, db.SQL().QueryRowContext(ctx, usedBootstrap).Scan(&n))
	if n != 1 {
		t.Fatal("transient change survived rollback")
	}
	splitCheck(t, reopened.checkPrepared(ctx, intent))
	stale := observed
	stale.CombinedHead = before
	if splitrecovery.CheckPrepared(ctx, dir, ring, stale) == nil {
		t.Fatal("accepted stale head")
	}
	swapped := observed
	swapped.CombinedHead, swapped.PlatformHead = observed.PlatformHead, observed.CombinedHead
	if splitrecovery.CheckPrepared(ctx, dir, ring, swapped) == nil {
		t.Fatal("accepted swapped heads")
	}
	if !errors.Is(reopened.stage(ctx, intent, unexpected), tenancy.ErrUnavailable) {
		t.Fatal("reused private stage")
	}
	unchanged, err := journal.Head(ctx)
	splitCheck(t, err)
	if unchanged != after {
		t.Fatal("recovery changed source audit")
	}
	splitCheck(t, journal.Append(ctx, audit.Event{Actor: "system", Action: "fixture.later", ObjectType: "instance", ObjectID: id}))
	if !errors.Is(reopened.check(ctx), tenancy.ErrUnavailable) {
		t.Fatal("accepted stale publication boundary")
	}
}
