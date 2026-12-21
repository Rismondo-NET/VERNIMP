package backup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// RehearseCombinedOptions requires independent evidence for the pre-split
// snapshot, not values discovered by reading the candidate. ArchiveSHA256 is
// lowercase hex over the entire file. ChainHead precedes backup.created.
// Installation is borrowed. There is no live database or destination option.
type RehearseCombinedOptions struct {
	From, InstanceID, ServerVersion, ArchiveSHA256 string
	ChainHead                                      audit.Head
	Installation                                   *vault.Vault
	Clock                                          clock.Clock
}

// RehearseCombined exercises an ordinary, quarantined restore at the archived
// point in time. Success says nothing about later erasures or split readiness.
func RehearseCombined(ctx context.Context, opt RehearseCombinedOptions) error {
	err := rehearseCombined(ctx, opt)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return wrap("backup_archive_invalid", "the isolated combined restore rehearsal did not complete", err)
	}
	return nil
}

func rehearseCombined(ctx context.Context, opt RehearseCombinedOptions) (result error) {
	if ctx.Err() != nil || opt.Clock == nil || opt.Installation == nil || opt.Installation.CurrentVersion() == 0 ||
		!filepath.IsAbs(opt.From) || filepath.Clean(opt.From) != opt.From || !instancePattern.MatchString(opt.InstanceID) ||
		strings.TrimSpace(opt.ServerVersion) == "" || !digestPattern.MatchString(opt.ArchiveSHA256) ||
		opt.ChainHead.Seq < 1 || int64(opt.ChainHead.Rows) != opt.ChainHead.Seq || !digestPattern.MatchString(opt.ChainHead.Hash) {
		return errArchive
	}
	st, err := os.Lstat(opt.From)
	if err != nil || !st.Mode().IsRegular() {
		return errArchive
	}
	root, err := os.MkdirTemp("", "vernimp-rehearse-combined-")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, os.RemoveAll(root)) }()

	snapshot := filepath.Join(root, databaseName)
	m, files, err := verify(ctx, opt.Clock, opt.From, snapshot, opt.Installation, false)
	if err != nil {
		return err
	}
	if m.FormatVersion != formatVersion || !os.SameFile(st, files.archiveInfo) || st.Size() != files.archiveInfo.Size() ||
		files.archiveSHA256 != opt.ArchiveSHA256 || m.InstanceID != opt.InstanceID || m.ServerVersion != opt.ServerVersion || m.ChainHead != opt.ChainHead {
		return errArchive
	}
	// Only the closed, hash-checked staging copy can ever be opened writable.
	path := filepath.Join(root, "restored.sqlite")
	if err := copySnapshot(ctx, snapshot, path, m.SHA256[databaseName]); err != nil {
		return err
	}
	if err := os.WriteFile(path+".audit-anchor", files.anchor, 0600); err != nil {
		return err
	}
	if err := os.WriteFile(path+erasure.Suffix, files.ledger, 0600); err != nil {
		return err
	}
	if err := opt.checkCopy(ctx, path, m, false); err != nil {
		return err
	}
	restore := RestoreOptions{Clock: opt.Clock}
	if err := markRestore(ctx, restore, path, m); err != nil {
		return err
	}
	if err := restoreErasures(ctx, restore, path, path, opt.Installation, files.ledger, m.CreatedAt, false); err != nil {
		return err
	}
	return opt.checkCopy(ctx, path, m, true)
}

func (opt RehearseCombinedOptions) checkCopy(ctx context.Context, path string, m Manifest, restored bool) error {
	if err := noSidecars(path); err != nil {
		return err
	}
	anchor, err := readAnchor(path + ".audit-anchor")
	if err != nil || !exactSidecar(path+".audit-anchor", anchor, m.SHA256[anchorName]) {
		return errArchive
	}
	if restored {
		observed, err := describe(ctx, opt.Clock, path, anchor, m)
		if err != nil || observed.InstanceID != opt.InstanceID || observed.SchemaVersion != m.SchemaVersion || observed.ChainHead.Seq <= opt.ChainHead.Seq {
			return errArchive
		}
	}
	if err := proveIssuingCAKeys(ctx, path, opt.Installation); err != nil {
		return err
	}
	return proveKey(ctx, path, opt.Installation, func(db *store.DB) error {
		q := db.SQL()
		role, err := store.GetDatabaseRole(ctx, q)
		if err != nil || role != (store.DatabaseRole{Role: "combined"}) {
			return errArchive
		}
		held, err := Quarantined(ctx, q)
		if err != nil || held != restored {
			return errArchive
		}
		ledger, err := erasure.Snapshot(ctx, db, path, opt.Installation)
		if err != nil || !exactSidecar(path+erasure.Suffix, ledger, m.SHA256[erasureName]) {
			return errArchive
		}
		if !restored {
			return VerifyCurrentSchema(ctx, q)
		}
		// The ordinary restore must preserve the entire expected prefix and
		// identify this particular authenticated fork, not an older restore.
		if err := audit.New(db, opt.Clock).CheckAnchor(ctx, opt.ChainHead.Seq, opt.ChainHead.Hash); err != nil {
			return err
		}
		unknown, err := alertOpen(ctx, q, erasure.AlertObjectID, ConditionErasuresUnknown)
		if err != nil || !unknown {
			return errArchive
		}
		var count int
		err = q.QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE seq>? AND actor='system:restore'
			AND action='backup.restored' AND object_type='instance' AND object_id=? AND outcome='ok'
			AND json_extract(detail,'$.authenticated')=1 AND json_extract(detail,'$.fork_head_seq')=?
			AND json_extract(detail,'$.fork_head_hash')=?`, opt.ChainHead.Seq, opt.InstanceID, opt.ChainHead.Seq, opt.ChainHead.Hash).Scan(&count)
		if err != nil || count != 1 {
			return errArchive
		}
		return ctx.Err()
	})
}
