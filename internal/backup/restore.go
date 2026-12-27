package backup

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// RestoreOptions describes an offline restore into a configuration without a
// database. Own, if non-nil, hands newly installed files to the service account.
type RestoreOptions struct {
	Database, From, KEKFile string
	KEKVersion              uint32
	AllowUnauthenticated    bool
	Clock                   clock.Clock
	Progress                Step
	Own                     func(*os.File) error
	// Inspect reads the verified snapshot. Its error ends the restore before
	// anything exists at the destination.
	Inspect func(context.Context, *store.DB) error
	// RestoreUpdate only: its staging directory is not the live data directory.
	RollbackDatabase string
	// Set only by RestoreSet: the open key of this database, and that it is
	// one part of a set that may hold a finished conversion.
	vault *vault.Vault
	set   bool
	// Set only by RestoreTenant. Standalone extraction has no trusted platform.
	platform *store.DB
	tenant   string
}

// RestoreTenant is for an offline split restore. The caller holds the platform
// stable through publication. Startup repeats the check before admission.
func RestoreTenant(ctx context.Context, opt RestoreOptions, platform *store.DB, tenant string) (Manifest, error) {
	if platform == nil || tenant == "" || opt.AllowUnauthenticated || opt.Clock == nil {
		return Manifest{}, store.ErrConflict
	}
	if err := checkRestoreRegister(ctx, platform); err != nil {
		return Manifest{}, err
	}
	if err := verifyPlatformChain(ctx, platform, opt.Clock); err != nil {
		return Manifest{}, err
	}
	opt.platform, opt.tenant = platform, tenant
	return Restore(ctx, opt)
}

// Restore verifies the archive and key before touching the destination. It
// writes the quarantine and fork record into the staged DB and reconciles
// erasures before publishing the anchor and DB without replacing either.
func Restore(ctx context.Context, opt RestoreOptions) (Manifest, error) {
	return restore(ctx, opt, "", "")
}

// RestoreUpdate reuses the archive, key, schema and publication checks. Only
// the updater's offline service invokes it, with the installation identity
// and exact previous release from the root journal. It is not a CLI option
// of the ordinary restore command.
func RestoreUpdate(ctx context.Context, opt RestoreOptions, instance, version string) (Manifest, error) {
	if instance == "" || version == "" || opt.AllowUnauthenticated {
		return Manifest{}, errors.New("update rollback requires the original instance, version and authenticated backup")
	}
	return restore(ctx, opt, instance, version)
}

func restore(ctx context.Context, opt RestoreOptions, instance, version string) (Manifest, error) {
	var m Manifest
	if opt.Database == "" || opt.From == "" || opt.KEKFile == "" && opt.vault == nil || opt.Clock == nil {
		return m, errors.New("restore requires a database, archive, key-encryption key file and clock")
	}
	if err := destinationEmpty(opt.Database); err != nil {
		return m, err
	}
	work, err := os.MkdirTemp("", "vernimp-verify-")
	if err != nil {
		return m, fileError(err)
	}
	defer os.RemoveAll(work)
	snapshot := filepath.Join(work, databaseName)
	v := opt.vault
	if v == nil {
		if v, err = loadKey(opt.KEKFile, opt.KEKVersion); err != nil {
			return m, wrap("restore_key_unavailable", "the configured key-encryption key file could not be loaded", err)
		}
	}
	m, files, err := verify(ctx, opt.Clock, opt.From, snapshot, v, opt.AllowUnauthenticated)
	if err != nil {
		return m, err
	}
	if instance != "" && (m.InstanceID != instance || m.ServerVersion != version || m.FormatVersion == legacyFormat) {
		return m, errors.New("backup does not identify this update's original instance and version")
	}
	if m.FormatVersion == legacyFormat {
		opt.Progress.say("Warning: this legacy archive's origin and contents are not authenticated. Checksums cannot rule out deliberate replacement or data changes.")
	} else {
		opt.Progress.say("Archive authentication verified with the separate key-encryption key.")
	}
	opt.Progress.say("Archive checksums, database schema and audit anchor verified.")
	// Reject recorded conversions on the verified snapshot before touching
	// the destination. An isolated conversion rehearsal never publishes it.
	if err := proveKey(ctx, snapshot, v, func(db *store.DB) error {
		register := checkRestoreRegister
		if opt.set {
			register = checkSetRegister
		}
		if err := register(ctx, db); err != nil || opt.Inspect == nil {
			return err
		}
		return opt.Inspect(ctx, db)
	}); err != nil {
		return m, err
	}
	if err := proveIssuingCAKeys(ctx, snapshot, v); err != nil {
		return m, err
	}
	opt.Progress.say("The separate key-encryption key opens a secret in the snapshot.")

	dir := filepath.Dir(opt.Database)
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return m, fileError(err)
		}
		if opt.Own != nil {
			if err := ownDirectory(dir, opt.Own); err != nil {
				return m, fileError(err)
			}
		}
	} else if err != nil {
		return m, fileError(err)
	}
	lockPath := opt.Database + ".lock"
	lock, err := instancelock.AcquireOffline(lockPath, opt.Own)
	if errors.Is(err, instancelock.ErrHeld) {
		return m, wrap("restore_instance_running", "stop the VERNIMP service for this database before restoring", err)
	}
	if err != nil {
		return m, fileError(err)
	}
	defer lock.Release()
	// Recheck under the same lock that startup acquires before touching the DB.
	if err := destinationEmpty(opt.Database); err != nil {
		return m, err
	}
	if left, err := leftStages(opt.Database); err != nil {
		return m, fileError(err)
	} else if len(left) != 0 {
		if err := os.Remove(opt.Database + ".audit-anchor"); err != nil && !errors.Is(err, os.ErrNotExist) {
			return m, fileError(err)
		}
		// The folders say what the anchor was, so they go last.
		if err := errors.Join(syncDir(dir), removeStages(left)); err != nil {
			return m, fileError(err)
		}
		opt.Progress.say("What an interrupted restore left was removed.")
	}
	stage, err := os.MkdirTemp(dir, stagePrefix(opt.Database)+"*")
	if err != nil {
		return m, fileError(err)
	}
	defer os.RemoveAll(stage)
	stageDB, stageAnchor := filepath.Join(stage, databaseName), filepath.Join(stage, anchorName)
	if err := copySnapshot(ctx, snapshot, stageDB, m.SHA256[databaseName]); err != nil {
		return m, fileError(err)
	}
	if instance == "" {
		if err := markRestore(ctx, opt, stageDB, m); err != nil {
			return m, wrap("restore_quarantine_failed", "the staged database could not be put into restore quarantine", err)
		}
	} else if err := markUpdateRollback(ctx, opt.Clock, stageDB, m, nil); err != nil {
		return m, err
	}
	destination := opt.Database
	if instance != "" && opt.RollbackDatabase != "" {
		destination = opt.RollbackDatabase
	}
	if err := restoreErasures(ctx, opt, stageDB, destination, v, files.ledger, m.CreatedAt, instance != ""); err != nil {
		return m, err
	}
	// A VACUUM INTO database is standalone, but confirm no SQLite sidecar is
	// needed after committing the restore edits and closing the staged handle.
	if err := noSidecars(stageDB); err != nil {
		return m, err
	}
	f, err := instancelock.OpenPlain(stageAnchor, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return m, fileError(err)
	}
	_, err = f.Write(files.anchor)
	anchorInfo, statErr := f.Stat()
	if err := errors.Join(err, statErr, f.Close()); err != nil {
		return m, fileError(err)
	}
	for _, p := range []string{stageDB, stageAnchor} {
		if err := finishFile(p, opt.Own); err != nil {
			return m, fileError(err)
		}
	}
	anchorPath := opt.Database + ".audit-anchor"
	if err := publish(stageAnchor, anchorPath); err != nil {
		return m, fileError(err)
	}
	installed := false
	defer func() {
		if !installed {
			if current, err := os.Lstat(anchorPath); err == nil && os.SameFile(anchorInfo, current) {
				_ = os.Remove(anchorPath)
				_ = syncDir(dir)
			}
		}
	}()
	if err := syncDir(dir); err != nil {
		return m, fileError(err)
	}
	if err := ctx.Err(); err != nil {
		return m, err
	}
	if err := publish(stageDB, opt.Database); err != nil {
		return m, fileError(err)
	}
	installed = true
	if err := syncDir(dir); err != nil {
		return m, wrap("restore_durability_uncertain", "the quarantined database was installed, but the directory could not be flushed; inspect the destination before retrying", err)
	}
	opt.Progress.say("The snapshot, audit anchor and original instance ID are in place.")
	if instance == "" {
		opt.Progress.say("Restore quarantine is active; review every target before an administrator acknowledges it.")
		opt.Progress.say("Restored backup taken at " + m.CreatedAt.UTC().Format(time.RFC3339Nano) + ". Revocations and leaf issuance after that time are unknown.")
	}
	return m, nil
}

// ConditionErasuresUnknown is open after an ordinary restore when no ledger
// longer than the archive's own was supplied: keys deleted after the backup
// may be back. Acknowledging the restore closes it.
const ConditionErasuresUnknown = cause.ErasuresAfterBackupUnknown

// restoreErasures applies the erasure ledger to the staged database. update
// marks the updater's restore: its live ledger is the authority, so it raises
// no warning about unknown later deletions.
func restoreErasures(ctx context.Context, opt RestoreOptions, stageDB, destination string, v *vault.Vault, ledger []byte, cutoff time.Time, update bool) error {
	db, err := store.OpenExisting(ctx, stageDB)
	if err != nil {
		return fileError(err)
	}
	aud := audit.New(db, opt.Clock)
	newer, err := erasure.Restore(ctx, db, v, aud, ledger, destination, update && opt.RollbackDatabase != "", opt.Own)
	if err == nil && !newer && !update {
		msg := "Certificate keys deleted after the backup of " + cutoff.UTC().Format(time.RFC3339) + " may be back: no newer record of deleted keys was supplied with the restore. " +
			"Check deletions since then against your own records before restored keys are used. Acknowledging the restore closes this warning."
		opt.Progress.say(msg)
		err = aud.RaiseAlert(ctx, db.SQL(), erasure.AlertObjectType, erasure.AlertObjectID, ConditionErasuresUnknown, msg)
	}
	if err = errors.Join(err, db.Close()); err != nil {
		if errors.Is(err, erasure.ErrLedger) {
			opt.Progress.say(erasure.ErrLedger.Error())
			return erasure.ErrLedger
		}
		return wrap("restore_quarantine_failed", "could not reconcile certificate key erasures in the staged database", err)
	}
	return nil
}

// ResumeUpdateErasures rechecks an unpublished rollback receipt under the
// updater's live instance lock. Never move an uncheckpointed staged DB.
func ResumeUpdateErasures(ctx context.Context, opt RestoreOptions) error {
	if opt.Database == "" || opt.RollbackDatabase == "" || opt.Database == opt.RollbackDatabase || opt.Clock == nil {
		return errors.New("rollback erasure recovery requires distinct staged and live paths and a clock")
	}
	v, err := loadKey(opt.KEKFile, opt.KEKVersion)
	if err != nil {
		return err
	}
	db, err := store.OpenExisting(ctx, opt.Database)
	if err != nil {
		return err
	}
	err = checkRestoreRegister(ctx, db)
	if err == nil {
		err = erasure.ResumeRollback(ctx, db, &keystore.Keystore{Vault: v, Clock: opt.Clock}, audit.New(db, opt.Clock), opt.RollbackDatabase)
	}
	if err = errors.Join(err, db.Close()); err != nil {
		return err
	}
	return noSidecars(opt.Database)
}

func checkRestoreRegister(ctx context.Context, db *store.DB) error {
	err := db.Tx(ctx, func(tx *sql.Tx) error {
		return store.CheckNoSplitAttempt(ctx, tx, true)
	})
	if err != nil {
		return wrap("restore_converted", "this backup was made during or after a conversion to separate tenants and cannot be restored this way. See “Restore an archive” in the runbook", err)
	}
	return nil
}

func destinationEmpty(db string) error {
	left, err := leftStages(db)
	if err != nil {
		return fileError(err)
	}
	if len(left) != 0 {
		if err := absent(db); cause.Of(err).Code == "restore_destination_exists" {
			return wrap("restore_already_finished", "the database is already in place. If the interrupted restore put it there, that restore is complete. Start the service. To restore another backup, first move the database and the files beside it to another directory", err)
		} else if err != nil {
			return err
		}
		return noSidecars(db) // the audit anchor is that of the interrupted restore
	}
	return absent(db, db+".audit-anchor", db+"-wal", db+"-shm", db+"-journal")
}

func noSidecars(db string) error { return absent(db+"-wal", db+"-shm", db+"-journal") }

// absent names every file that is in the way, and the command that puts an
// existing installation aside by itself.
func absent(paths ...string) error {
	var found []string
	for _, path := range paths {
		if _, err := os.Lstat(path); err == nil {
			found = append(found, path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return fileError(err)
		}
	}
	if len(found) == 0 {
		return nil
	}
	return wrap("restore_destination_exists", "a restore never overwrites, and these files already exist: "+strings.Join(found, ", ")+".\nOn a server that was set up with the installer, this command keeps them and restores: sudo "+RestoreCommand+
		"\nOtherwise stop the service, move these files to another directory and run this command again", nil)
}

func loadKey(path string, version uint32) (*vault.Vault, error) {
	if version == 0 {
		version = 1
	}
	return vault.Load(path, version)
}

// inspect may borrow the immutable snapshot only after the KEK proof succeeds.
func proveKey(ctx context.Context, path string, v *vault.Vault, inspect func(*store.DB) error) error {
	db, err := store.OpenSnapshot(ctx, path)
	if err != nil {
		return fileError(err)
	}
	defer db.Close()
	ok, err := (&keystore.Keystore{Vault: v}).ProveKEK(ctx, db.SQL())
	if errors.Is(err, keystore.ErrWrongKEK) {
		return wrap("restore_wrong_key", "the configured key-encryption key cannot open a secret in this snapshot; use the original key and key version", err)
	}
	if err != nil || !ok {
		return wrap("restore_key_unverifiable", "there is no readable sealed secret in the snapshot with which to verify the key-encryption key", err)
	}
	if inspect != nil {
		return inspect(db)
	}
	return nil
}

func copySnapshot(ctx context.Context, from, to, hash string) error {
	f, err := os.Open(from)
	if err != nil {
		return err
	}
	defer f.Close()
	return extractDB(contextReader{ctx, f}, to, hash)
}

func ownDirectory(path string, own func(*os.File) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(own(f), f.Close())
}

func finishFile(path string, own func(*os.File) error) error {
	f, err := instancelock.OpenPlain(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	if own != nil {
		if err := own(f); err != nil {
			return errors.Join(err, f.Close())
		}
	}
	return errors.Join(f.Sync(), f.Close())
}

// pauseRestoredReissues waits for a person: orders placed since the backup are
// unknown here. An older backup does not have the table.
func pauseRestoredReissues(ctx context.Context, tx *sql.Tx) error {
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='ca_reissues')`).Scan(&exists); err != nil || !exists {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE ca_reissues SET state='paused',note='Paused by a restore. Compare the certificates with the CA before you resume it.' WHERE state='running'`)
	return err
}

// WithdrawnRenewal identifies a cancelled reservation, never a spent attempt.
const WithdrawnRenewal = "The restore released this unstarted renewal. Resume the systems or renew now."

// Only cancel reservations which have never recorded intent. Anything that
// could have reached the CA must continue on the original job. The archive
// may predate migrations, so use only columns present in the first schema.
func pauseSystems(ctx context.Context, tx *sql.Tx, now time.Time) (systems, withdrawn []string, err error) {
	var ids string
	if err = tx.QueryRowContext(ctx, `SELECT json_group_array(id) FROM consumers WHERE paused=0`).Scan(&ids); err != nil {
		return
	}
	if err = json.Unmarshal([]byte(ids), &systems); err != nil || len(systems) == 0 {
		return
	}
	if _, err = tx.ExecContext(ctx, `UPDATE consumers SET paused=1 WHERE paused=0`); err != nil {
		return
	}
	rows, err := tx.QueryContext(ctx, `UPDATE jobs SET state='cancelled',last_error=?,updated_ms=?
		WHERE kind='issue' AND state IN ('queued','running') AND attempt=0
		AND json_extract(params,'$.action')='renew' AND json_extract(params,'$.early_replacement') IS NOT 'true'
		AND subject_id IN (SELECT certificate_id FROM bindings WHERE consumer_id IN (SELECT value FROM json_each(?)))
		AND NOT EXISTS (SELECT 1 FROM journal WHERE job_id=jobs.id AND event='intent')
		AND NOT EXISTS (SELECT 1 FROM acme_orders WHERE job_id=jobs.id)
		RETURNING id`, WithdrawnRenewal, store.Ms(now), ids)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, nil, err
		}
		withdrawn = append(withdrawn, id)
	}
	return systems, withdrawn, rows.Err()
}

func markRestore(ctx context.Context, opt RestoreOptions, path string, m Manifest) error {
	clk := opt.Clock
	db, err := store.OpenExisting(ctx, path)
	if err != nil {
		return err
	}
	aud := audit.New(db, clk)
	err = db.Tx(ctx, func(tx *sql.Tx) error {
		if opt.platform != nil {
			q := opt.platform.SQL()
			instance, _, err := store.GetInstance(ctx, q)
			if err != nil || instance == "" {
				return store.ErrConflict
			}
			role, err := store.GetDatabaseRole(ctx, q)
			if err != nil || role != (store.DatabaseRole{Role: "platform"}) {
				return store.ErrConflict
			}
			role, err = store.GetDatabaseRole(ctx, tx)
			if err != nil || role != (store.DatabaseRole{Role: "tenant", TenantID: opt.tenant, PlatformInstanceID: instance}) {
				return store.ErrConflict
			}
			row, err := store.GetTenant(ctx, q, opt.tenant)
			if err != nil || row.State == "deleted" {
				return store.ErrConflict
			}
			if err := audit.CheckTenantHead(ctx, q, opt.tenant, tx); errors.Is(err, audit.ErrChainBroken) {
				return errors.Join(err, audit.New(opt.platform, clk).RaiseAlert(ctx, q, "tenant", opt.tenant, "tenant_unavailable", "The restore candidate does not contain the platform audit checkpoint. Restore a matching backup before restarting the cell."))
			} else if err != nil {
				return err
			}
		}
		const actor = restoreActor
		// Active permissions end; job references are also detached so that a
		// historical, spent single-use approval cannot authorize a resumed job.
		res, err := tx.ExecContext(ctx, `UPDATE approvals SET state='revoked',revoked_ms=?,revoked_by=? WHERE state='active'`, store.Ms(clk.Now()), actor)
		if err != nil {
			return err
		}
		ended, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE jobs SET approval_id='' WHERE state NOT IN ('succeeded','cancelled') AND approval_id<>''`); err != nil {
			return err
		}
		// Session cookies from the backup may have been revoked or signed out
		// since it was made. Require a fresh sign-in before restoring authority.
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions`); err != nil {
			return err
		}
		mcpRevoked, err := store.ResetRestoredMCP(ctx, tx, clk.Now())
		if err != nil {
			return err
		}
		if err := store.LoseDeviceProofs(ctx, tx); err != nil {
			return err
		}
		addressesHeld, err := store.ResetRestoredDeviceAddresses(ctx, tx)
		if err != nil {
			return err
		}
		// What administrators allowed in the console was allowed on the host of
		// the backup, at the time of the backup.
		settingsHeld, err := store.HoldRestoredServerSettings(ctx, tx, clk.Now(), "A backup was restored before anyone confirmed the change.")
		if err != nil {
			return err
		}
		if err := resetRestoredMonitoring(ctx, tx, aud, actor, clk.Now(), true); err != nil {
			return err
		}
		// Acknowledging the instance does not authorize reverting a target.
		// Require separate, explicit resumption of each restored consumer.
		systems, withdrawn, err := pauseSystems(ctx, tx, clk.Now())
		if err != nil {
			return err
		}
		if err := pauseRestoredReissues(ctx, tx); err != nil {
			return err
		}
		if err := cancelRestoredNotifications(ctx, tx, store.Ms(clk.Now())); err != nil {
			return err
		}
		if err := store.MarkIssuingCRLRestoreMargin(ctx, tx); err != nil {
			return err
		}
		if err := aud.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "backup.restored", ObjectType: "instance", ObjectID: m.InstanceID,
			Detail: map[string]any{"fork_head_seq": m.ChainHead.Seq, "fork_head_hash": m.ChainHead.Hash, "approvals_ended": ended,
				"systems_paused": systems, "renewals_withdrawn": withdrawn,
				"authenticated": m.FormatVersion != legacyFormat, "backup_created_at": m.CreatedAt.UTC().Format(time.RFC3339Nano),
				"device_addresses_held": addressesHeld, "server_settings_restored": settingsHeld, "mcp_disabled": true, "mcp_tokens_revoked": mcpRevoked, "mcp_approval_modes_reset": true}}); err != nil {
			return err
		}
		if err := aud.RaiseAlert(ctx, tx, "system", restoreID, ConditionRestored, cause.Sentence(cause.Cause{Code: ConditionRestored}, false)); err != nil {
			return err
		}
		if err := suspendRestoredWorkers(ctx, tx, aud, store.Ms(clk.Now())); err != nil {
			return err
		}
		if err := resetRestoredAgentUpdates(ctx, tx, aud, store.Ms(clk.Now())); err != nil {
			return err
		}
		// The staged database has its original schema. Do not query columns
		// that might have been added after that snapshot was created.
		profiles, err := restoreProfileIDs(ctx, tx)
		if err != nil {
			return err
		}
		for _, id := range profiles {
			if err := aud.RaiseAlert(ctx, tx, "connection_profile", id, ConditionNotContacted, cause.Sentence(cause.Cause{Code: ConditionNotContacted}, false)); err != nil {
				return err
			}
		}
		return nil
	})
	return errors.Join(err, db.Close())
}

func restoreProfileIDs(ctx context.Context, q store.Querier) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT id FROM connection_profiles ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

type failure struct {
	message string
	inner   error
}

func (e failure) Error() string { return e.message }
func (e failure) Unwrap() error { return e.inner }

func wrap(code, message string, err error) error {
	return cause.With(failure{message, err}, code, nil)
}

func fileError(err error) error {
	// Directory and archive paths are not stored in audit or echoed; neither are
	// arbitrary errors produced while opening an untrusted archive database.
	return wrap("backup_file_failed", fmt.Sprintf("backup or restore file operation failed (%s)", fileFailureKind(err)), err)
}

func fileFailureKind(err error) string {
	switch {
	case errors.Is(err, os.ErrPermission):
		return "permission denied"
	case errors.Is(err, os.ErrExist):
		return "file already exists"
	case errors.Is(err, os.ErrNotExist):
		return "file or directory not found"
	case errors.Is(err, instancelock.ErrNotPlain):
		return "it is a link, has a second name or is not a regular file"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "unexpected end of file"
	default:
		return "check directory permissions, hard link support and available space"
	}
}
