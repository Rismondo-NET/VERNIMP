package backup

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// RehearseUpdateSet restores the archived point in time into disposable copies.
// There is deliberately no destination parameter, live ledger or publish step.
func RehearseUpdateSet(ctx context.Context, opt OpenUpdateSetOptions) error {
	if err := rehearseUpdateSet(ctx, opt); err != nil {
		return wrap("backup_archive_invalid", "the offline update restore rehearsal did not complete", err)
	}
	return nil
}

func rehearseUpdateSet(ctx context.Context, opt OpenUpdateSetOptions) (result error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	root, err := os.MkdirTemp("", "vernimp-rehearse-update-")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, os.RemoveAll(root)) }()
	opt.Expected.Members = append([]UpdateSetMember(nil), opt.Expected.Members...)
	r := &updateRehearsal{OpenUpdateSetOptions: opt, root: root, copies: make(map[string]Manifest)}
	reader := updateSetReader{OpenUpdateSetOptions: opt, rehearsal: r}
	if err := reader.open(ctx); err != nil {
		return err
	}
	// No writable database is opened until the entire set has passed.
	if err := r.restore(ctx); err != nil {
		return err
	}
	return r.reopen(ctx)
}

type updateRehearsal struct {
	OpenUpdateSetOptions
	root, plan string
	copies     map[string]Manifest
	self       store.BackupSetMember
}

// The signed set gives the member outcome, not the lost publication intent.
// Require the actual MAC-bound intent and never manufacture it from a checksum.
func (r *updateRehearsal) bind(ctx context.Context, s *backupSet, manifest setManifest, m UpdateSetMember) error {
	raw := r.Expected.PlatformPublication
	if len(raw) == 0 || len(raw) > maxManifest {
		return errArchive
	}
	a, err := s.checkPublication(platformTarget, raw)
	if err != nil || a.Actor != "system:update" || a.KeyVersion != manifest.KeyVersion ||
		a.Record.Name != m.Record.Name || a.Record.SizeBytes != m.Record.SizeBytes || a.Record.ChainHead != m.Record.ChainHead ||
		!a.Record.CreatedAt.Equal(m.Record.CreatedAt) || hex.EncodeToString(a.SHA256[:]) != m.SHA256 {
		return errArchive
	}
	canonical, err := json.Marshal(a)
	if err != nil || string(canonical) != raw {
		return errArchive
	}
	if _, err := store.LastBackupIntent(ctx, s.platform.SQL(), s.id, "publish", platformTarget); !errors.Is(err, store.ErrNotFound) {
		return errArchive
	}
	for _, item := range manifest.Members {
		if item.Target == platformTarget {
			r.plan = s.plan
			r.self = store.BackupSetMember{SetID: s.id, Target: platformTarget, State: "success", Archive: item.Archive,
				SHA256: a.SHA256, Finished: store.T(item.Finished)}
			return nil
		}
	}
	return errArchive
}

func (r *updateRehearsal) path(target string) string {
	return filepath.Join(memberDir(r.root, target), databaseName)
}

func (r *updateRehearsal) stage(ctx context.Context, member UpdateSetMember, source string, m Manifest, files *sidecars) error {
	path := r.path(member.Target)
	if err := os.Mkdir(filepath.Dir(path), 0700); err != nil {
		return err
	}
	if err := copySnapshot(ctx, source, path, m.SHA256[databaseName]); err != nil {
		return err
	}
	if err := os.WriteFile(path+".audit-anchor", files.anchor, 0600); err != nil {
		return err
	}
	if err := os.WriteFile(path+erasure.Suffix, files.ledger, 0600); err != nil {
		return err
	}
	r.copies[member.Target] = m
	return nil
}

// Commit the missing outcome together with the restore marker. The set's
// original terminal commit time is not in the manifest: record this new
// reconciliation at the injected clock, not a guessed historical instant.
func (r *updateRehearsal) reconcile(ctx context.Context, tx *sql.Tx, aud *audit.Writer) error {
	id := r.self.SetID
	plan, err := store.LastBackupIntent(ctx, tx, id, "plan", r.InstanceID)
	if err != nil || plan != r.plan {
		return errArchive
	}
	if _, err := store.LastBackupIntent(ctx, tx, id, "publish", platformTarget); !errors.Is(err, store.ErrNotFound) {
		return errArchive
	}
	now := r.Clock.Now()
	if err := store.BackupIntent(ctx, tx, id, "publish", platformTarget, r.Expected.PlatformPublication, now); err != nil {
		return err
	}
	if err := store.FinishBackupMember(ctx, tx, r.self); err != nil {
		return err
	}
	if err := store.FinishBackupSet(ctx, tx, id, now); err != nil {
		return err
	}
	return aud.AppendTx(ctx, tx, audit.Event{Actor: "system:update", Action: "update.backup_set_reconciled", ObjectType: "instance", ObjectID: r.InstanceID,
		Detail: map[string]any{"setId": id, "manifest_sha256": r.Expected.ManifestSHA256, "rehearsal": true}})
}

func (r *updateRehearsal) restore(ctx context.Context) error {
	if len(r.copies) != len(r.Expected.Members) || r.self.SetID != r.Expected.ID {
		return errArchive
	}
	// Recheck every closed copy before using any of them as a key source
	// or opening one for writes. Only the archived SQLite bytes are eligible.
	for _, member := range r.Expected.Members {
		path := r.path(member.Target)
		if err := noSidecars(path); err != nil {
			return err
		}
		st, err := os.Lstat(path)
		if err != nil || !st.Mode().IsRegular() || st.Size() > maxDatabase {
			return errArchive
		}
		hash, err := fileDigest(ctx, path)
		if err != nil || hash != r.copies[member.Target].SHA256[databaseName] {
			return errArchive
		}
	}
	// Release the immutable platform handle before editing that copy last.
	err := proveKey(ctx, r.path(platformTarget), r.Installation, func(platform *store.DB) error {
		return r.eachCell(ctx, platform, func(m UpdateSetMember, v *vault.Vault) error {
			return r.restoreMember(ctx, m.Target, v, nil)
		})
	})
	if err != nil {
		return err
	}
	return r.restoreMember(ctx, platformTarget, r.Installation, r)
}

func (r *updateRehearsal) eachCell(ctx context.Context, platform *store.DB, visit func(UpdateSetMember, *vault.Vault) error) error {
	ks := keystore.Keystore{Vault: r.Installation, Clock: r.Clock}
	for _, m := range r.Expected.Members {
		if m.Target == platformTarget {
			continue
		}
		ring, err := ks.LoadTenantVault(ctx, platform, m.Target)
		if err != nil {
			return err
		}
		err = visit(m, ring)
		ring.Zero()
		if err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (r *updateRehearsal) restoreMember(ctx context.Context, target string, v *vault.Vault, platform *updateRehearsal) error {
	path, m := r.path(target), r.copies[target]
	st, err := os.Lstat(path + erasure.Suffix)
	if err != nil || !st.Mode().IsRegular() || st.Size() > erasure.MaxSize {
		return errArchive
	}
	ledger, err := os.ReadFile(path + erasure.Suffix)
	if err != nil || digest(ledger) != m.SHA256[erasureName] {
		return errArchive
	}
	if err := markUpdateRollback(ctx, r.Clock, path, m, platform); err != nil {
		return err
	}
	return restoreErasures(ctx, RestoreOptions{Clock: r.Clock}, path, path, v, ledger, m.CreatedAt, true)
}

func (r *updateRehearsal) reopen(ctx context.Context) error {
	return r.reopenMember(ctx, platformTarget, r.Installation, func(platform *store.DB) error {
		q := platform.SQL()
		pending, err := store.PendingBackupSets(ctx, q)
		if err != nil || len(pending) != 0 {
			return errArchive
		}
		var count int
		err = q.QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE seq>? AND action='update.backup_set_reconciled'
			AND object_type='instance' AND object_id=? AND outcome='ok' AND json_extract(detail,'$.setId')=?
			AND json_extract(detail,'$.manifest_sha256')=? AND json_extract(detail,'$.rehearsal')=1`,
			r.copies[platformTarget].ChainHead.Seq, r.InstanceID, r.Expected.ID, r.Expected.ManifestSHA256).Scan(&count)
		if err != nil || count != 1 {
			return errArchive
		}
		cells := make(map[string]UpdateCell)
		for _, m := range r.Expected.Members {
			if m.Target != platformTarget {
				cells[m.Target] = UpdateCell{InstanceID: m.InstanceID, Generation: m.Generation}
			}
		}
		version := r.copies[platformTarget].SchemaVersion
		binding, err := updateBinding(ctx, q, r.InstanceID, r.RequestID, version, cells)
		if err != nil {
			return err
		}
		var original setPlan
		if json.Unmarshal([]byte(r.plan), &original) != nil {
			return errArchive
		}
		s := backupSet{platform: platform, instance: r.InstanceID, installation: r.Installation, id: r.Expected.ID, plan: r.plan,
			opt: CreateOptions{Out: r.From, ServerVersion: r.ServerVersion}, update: &UpdateSetOptions{Cells: cells}}
		_, plan, err := s.inventoryPlan(ctx, q, original.Destination, binding)
		if err != nil || plan != r.plan {
			return errArchive
		}
		// The ordinary readback must validate the completed copy, including
		// its platform publication tag, against the original signed bytes.
		got, err := s.updateResult(ctx)
		if err != nil || got.ManifestSHA256 != r.Expected.ManifestSHA256 || got.PlatformPublication != r.Expected.PlatformPublication {
			return errArchive
		}
		return r.eachCell(ctx, platform, func(m UpdateSetMember, v *vault.Vault) error {
			return r.reopenMember(ctx, m.Target, v, func(db *store.DB) error {
				role := store.DatabaseRole{Role: "tenant", TenantID: m.Target, PlatformInstanceID: r.InstanceID}
				if err := updateSource(ctx, db.SQL(), m.InstanceID, role, version); err != nil {
					return err
				}
				if err := audit.CheckTenantHead(ctx, q, m.Target, db.SQL()); err != nil {
					return err
				}
				return db.Tx(ctx, func(tx *sql.Tx) error { return store.CheckCellSecrets(ctx, tx, v) })
			})
		})
	})
}

func exactSidecar(path string, raw []byte, expected string) bool {
	st, err := os.Lstat(path)
	return err == nil && st.Mode().IsRegular() && st.Size() == int64(len(raw)) && digest(raw) == expected
}

func (r *updateRehearsal) reopenMember(ctx context.Context, target string, v *vault.Vault, check func(*store.DB) error) error {
	path, m := r.path(target), r.copies[target]
	if err := noSidecars(path); err != nil {
		return err
	}
	// The normal readers tolerate a missing empty ledger and partial tails
	// from interrupted live appends. A closed copy must match exact bytes.
	anchor, err := readAnchor(path + ".audit-anchor")
	if err != nil || !exactSidecar(path+".audit-anchor", anchor, m.SHA256[anchorName]) {
		return errArchive
	}
	observed, err := describe(ctx, r.Clock, path, anchor, m)
	if err != nil || observed.InstanceID != m.InstanceID || observed.SchemaVersion != m.SchemaVersion || observed.ChainHead.Seq <= m.ChainHead.Seq {
		return errArchive
	}
	if err := proveIssuingCAKeys(ctx, path, v); err != nil {
		return err
	}
	return proveKey(ctx, path, v, func(db *store.DB) error {
		ledger, err := erasure.Snapshot(ctx, db, path, v)
		if err != nil || !exactSidecar(path+erasure.Suffix, ledger, m.SHA256[erasureName]) {
			return errArchive
		}
		var count int
		err = db.SQL().QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE seq>? AND action='update.rollback_restored'
			AND object_type='instance' AND object_id=? AND outcome='ok' AND json_extract(detail,'$.fork_head_seq')=?
			AND json_extract(detail,'$.fork_head_hash')=? AND json_extract(detail,'$.version')=?
			AND EXISTS(SELECT 1 FROM audit_log WHERE seq=? AND hash=?)`, m.ChainHead.Seq, m.InstanceID, m.ChainHead.Seq,
			m.ChainHead.Hash, m.ServerVersion, m.ChainHead.Seq, m.ChainHead.Hash).Scan(&count)
		if err != nil || count != 1 {
			return errArchive
		}
		return check(db)
	})
}
