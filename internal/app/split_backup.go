package app

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"runtime"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

// The offline owner must hold the drained installation and file lock, pin
// the original head and record intent before entry. Never retry on error:
// even a failed rehearsal may follow a fully published backup. This result
// is not a durable receipt or authority to flip the database role.
func (a splitBackupAttempt) create(ctx context.Context, source *store.DB, expected splitrecovery.Intent) (backup.Record, string, error) {
	if source == nil || source.Path() != a.path || !filepath.IsAbs(a.path) || filepath.Clean(a.path) != a.path ||
		a.keys == nil || a.keys.Vault == nil || a.keys.Clock == nil || expected.IntentRef != a.ref || ctx.Err() != nil {
		return backup.Record{}, "", tenancy.ErrUnavailable
	}
	var projection string
	if err := a.withSource(ctx, func(tx *sql.Tx, i splitrecovery.Intent) error {
		if i != expected || !splitDestinationVacant(filepath.Dir(a.path)) {
			return tenancy.ErrUnavailable
		}
		head, err := splitSnapshotHead(ctx, tx)
		if err != nil || head != i.ChainHead {
			return tenancy.ErrUnavailable
		}
		if blockers, err := combinedBlockers(ctx, tx, a.path, a.keys); err != nil || len(blockers) != 0 {
			return tenancy.ErrUnavailable
		}
		if i.ChainHead.Seq-3 >= 8 {
			// A changed row after reservation must not become the expected
			// snapshot. Reopen the independent handoff and recover the
			// commitment from the authenticated, spent approval.
			ref, err := approval.ReadSplitHandoff(ctx, a.keys.Vault, i.InstallationID, i.AttemptID, a.dir)
			if err != nil || ref.IntentRef != i.IntentRef || ref.ChainHead != head {
				return tenancy.ErrUnavailable
			}
			s := splitPreviewSource{path: a.path, keys: a.keys, installation: i.InstallationID, version: i.ServerVersion}
			row, err := s.progress(ctx, tx, ref, "backup_started", head)
			if err != nil || row.order.Intent != i {
				return tenancy.ErrUnavailable
			}
			projection = row.order.Spent.Plan.ProjectionSHA256
		}
		return nil
	}); err != nil {
		return backup.Record{}, "", tenancy.ErrUnavailable
	}
	i := expected
	opt := backup.CreateCombinedOptions{
		Source: source, Installation: a.keys.Vault, Clock: a.keys.Clock, Out: filepath.Join(a.dir, "backup"),
		InstanceID: i.InstallationID, ServerVersion: i.ServerVersion, ChainHead: i.ChainHead,
	}
	// The sealed admission suffix has exactly three events. H0 of 5 or
	// 6 belongs to the original bootstrap profiles.
	if i.ChainHead.Seq-3 >= 8 {
		if i.AdminID == "" {
			return backup.Record{}, "", tenancy.ErrUnavailable
		}
		opt.UsedLocalAdmin = i.AdminID
		opt.UsedLocalProjection = projection
	}
	ctx = audit.WithoutActingTeam(ctx)
	record, digest, err := backup.CreateCombined(ctx, opt)
	if err != nil || !record.Authenticated || record.ChainHead != opt.ChainHead || !filepath.IsLocal(record.Name) || filepath.Base(record.Name) != record.Name {
		return backup.Record{}, "", tenancy.ErrUnavailable
	}
	// The source head has advanced. Never substitute it for the pinned head.
	if err := backup.RehearseCombined(ctx, backup.RehearseCombinedOptions{
		From: filepath.Join(opt.Out, record.Name), InstanceID: opt.InstanceID,
		ServerVersion: opt.ServerVersion, ArchiveSHA256: digest, ChainHead: opt.ChainHead,
		Installation: opt.Installation, Clock: opt.Clock,
	}); err != nil || ctx.Err() != nil {
		return backup.Record{}, "", tenancy.ErrUnavailable
	}
	return record, digest, nil
}

// The caller holds the original offline lock and supplies independently
// authenticated evidence. Do not reuse a snapshot from before publication.
type splitBackupAttempt struct {
	path, dir string
	keys      *keystore.Keystore
	ref       splitrecovery.IntentRef
}

func (a splitBackupAttempt) check(ctx context.Context) error {
	return a.verify(ctx, nil, "", nil)
}

func (a splitBackupAttempt) record(ctx context.Context, record backup.Record, digest string) error {
	return a.verify(ctx, &record, digest, nil)
}

// stage requires the offline owner to hold the original lock and separately
// validate approval before entry. No installed caller or automatic retry.
func (a splitBackupAttempt) stage(ctx context.Context, expected splitrecovery.Intent, observe func(splitrecovery.Prepared) error) error {
	if observe == nil || expected.IntentRef != a.ref {
		return tenancy.ErrUnavailable
	}
	return a.verify(ctx, nil, "", func(tx *sql.Tx, i splitrecovery.Intent) error {
		if i != expected {
			return tenancy.ErrUnavailable
		}
		intent := splitStageIntent{installation: i.InstallationID, tenant: i.TenantID, name: i.TenantName, administrator: i.AdminID}
		return stagePlatform(ctx, tx, a.path, a.keys, intent, func(combined audit.Head, platform stagedObservation) error {
			if combined.Seq-2 != i.ChainHead.Seq || platform.head.Seq != 2 {
				return tenancy.ErrUnavailable
			}
			return observe(splitrecovery.Prepared{Intent: i, CombinedHead: combined, PlatformHead: platform.head, CellEnvelopeSHA256: platform.envelope})
		})
	})
}

// checkPrepared is diagnostic only, before the role change. The owner holds
// the source lock. Never create a missing stage or infer permission to flip.
func (a splitBackupAttempt) checkPrepared(ctx context.Context, expected splitrecovery.Intent) error {
	return a.withPrepared(ctx, expected, nil)
}

// visit runs only after the receipt, both snapshots and the preparation proof
// agree, while both offline locks still protect the pair. No authorization is
// implied: the register and the live writer must be checked separately.
func (a splitBackupAttempt) withPrepared(ctx context.Context, expected splitrecovery.Intent, visit func(*sql.Tx, string, splitrecovery.Prepared, backup.CombinedEvidence) error) error {
	return a.withSource(ctx, func(tx *sql.Tx, i splitrecovery.Intent) (err error) {
		evidence, err := backup.ReadCombinedEvidence(ctx, tx, a.receiptOptions(i))
		if err != nil {
			return err
		}
		base := filepath.Dir(a.path)
		dir := filepath.Join(base, splitStageDir)
		target := filepath.Join(dir, "platform.db")
		st, err := os.Lstat(dir)
		if i != expected || err != nil || !st.IsDir() || (runtime.GOOS != "windows" && st.Mode().Perm()&0077 != 0) || !splitCanonicalVacant(base) {
			return tenancy.ErrUnavailable
		}
		if info, err := os.Lstat(target + ".lock"); err != nil || !info.Mode().IsRegular() {
			return tenancy.ErrUnavailable
		}
		lock, err := instancelock.AcquireOffline(target+".lock", nil)
		if err != nil {
			return tenancy.ErrUnavailable
		}
		defer func() { err = errors.Join(err, lock.Release()) }()
		if _, err := os.Lstat(target + ".erasures"); !errors.Is(err, os.ErrNotExist) {
			return tenancy.ErrUnavailable
		}
		if blockers, err := combinedBlockers(ctx, tx, a.path, a.keys); err != nil || len(blockers) != 0 {
			return tenancy.ErrUnavailable
		}
		combined, err := splitSnapshotHead(ctx, tx)
		if err != nil {
			return err
		}
		p := splitrecovery.Prepared{Intent: i, CombinedHead: combined}
		intent := splitStageIntent{installation: i.InstallationID, tenant: i.TenantID, name: i.TenantName, administrator: i.AdminID}
		var observed stagedObservation
		if err := verifyStagedPlatform(ctx, tx, target, a.keys, intent, splitStageChecks{}, &observed); err != nil {
			return err
		}
		p.PlatformHead, p.CellEnvelopeSHA256 = observed.head, observed.envelope
		if err := splitrecovery.CheckPrepared(ctx, a.dir, a.keys.Vault, p); err != nil || visit == nil {
			return err
		}
		return visit(tx, target, p, evidence)
	})
}

func (a splitBackupAttempt) receiptOptions(i splitrecovery.Intent) backup.CombinedReceiptOptions {
	return backup.CombinedReceiptOptions{Out: filepath.Join(a.dir, "backup"), Installation: a.keys.Vault, Clock: a.keys.Clock,
		Expected: backup.CombinedReceiptBinding{AttemptID: i.AttemptID, InstanceID: i.InstallationID, ServerVersion: i.ServerVersion, ChainHead: i.ChainHead, TenantID: i.TenantID, TenantName: i.TenantName, AdminID: i.AdminID}}
}

func (a splitBackupAttempt) verify(ctx context.Context, record *backup.Record, digest string, checked func(*sql.Tx, splitrecovery.Intent) error) error {
	return a.withSource(ctx, func(tx *sql.Tx, i splitrecovery.Intent) error {
		opt := a.receiptOptions(i)
		if record != nil {
			return backup.RecordCombinedReceipt(ctx, tx, opt, *record, digest)
		}
		if err := backup.CheckCombinedReceipt(ctx, tx, opt); err != nil {
			return err
		}
		if checked != nil {
			return checked(tx, i)
		}
		return nil
	})
}

func (a splitBackupAttempt) withSource(ctx context.Context, visit func(*sql.Tx, splitrecovery.Intent) error) (err error) {
	path, keys := a.path, a.keys
	if keys == nil || keys.Clock == nil || keys.Vault == nil || !filepath.IsAbs(path) || filepath.Clean(path) != path || ctx.Err() != nil {
		return tenancy.ErrUnavailable
	}
	i, err := splitrecovery.ReadIntent(ctx, a.dir, keys.Vault, a.ref)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	for _, file := range []string{path, path + ".audit-anchor"} {
		if st, e := os.Lstat(file); e != nil || !st.Mode().IsRegular() || st.Size() == 0 {
			return tenancy.ErrUnavailable
		}
	}
	db, err := store.OpenReadOnly(ctx, path)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	defer func() {
		if db.Close() != nil {
			err = tenancy.ErrUnavailable
		}
	}()
	if err := db.Tx(ctx, func(tx *sql.Tx) error {
		snap := inspectSplitDatabase(ctx, tx, path, keys)
		if !snap.Verified || snap.InstanceID != i.InstallationID || snap.Role != (store.DatabaseRole{Role: "combined"}) {
			return tenancy.ErrUnavailable
		}
		if store.CheckSplitAdministrator(ctx, tx, i.InstallationID, i.AdminID) != nil {
			return tenancy.ErrUnavailable
		}
		return visit(tx, i)
	}); err != nil || ctx.Err() != nil {
		return tenancy.ErrUnavailable
	}
	return nil
}
