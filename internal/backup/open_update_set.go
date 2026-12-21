package backup

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// OpenUpdateSetOptions borrows the original installation vault and pins a
// trusted CreateUpdateSet result (or authenticated transaction receipt).
// From is a stable, private archive directory, not a database destination.
type OpenUpdateSetOptions struct {
	RequestID, InstanceID, ServerVersion, From string
	Installation                               *vault.Vault
	Expected                                   UpdateSet
	Clock                                      clock.Clock
}

// OpenUpdateSet proves the archived set in isolation. It neither publishes
// files nor reconciles deletions made since the backup. No handle escapes.
func OpenUpdateSet(ctx context.Context, opt OpenUpdateSetOptions) error {
	reader := updateSetReader{OpenUpdateSetOptions: opt}
	if err := reader.open(ctx); err != nil {
		return wrap("backup_archive_invalid", "the offline update backup set could not be verified", err)
	}
	return nil
}

type updateSetReader struct {
	OpenUpdateSetOptions
	rehearsal *updateRehearsal // nil for verification only
}

func (opt updateSetReader) open(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if opt.Installation == nil || opt.Clock == nil || !updateRequest.MatchString(opt.RequestID) ||
		!instancePattern.MatchString(opt.InstanceID) || opt.ServerVersion == "" ||
		!filepath.IsAbs(opt.From) || filepath.Clean(opt.From) != opt.From ||
		opt.Expected.ID != updateSetPrefix+digest([]byte(opt.RequestID)) {
		return errArchive
	}
	st, err := os.Lstat(opt.From)
	if err != nil || !st.IsDir() {
		return errArchive
	}
	raw, err := readSetManifest(opt.From, opt.Expected.ID)
	if err != nil || digest(raw) != opt.Expected.ManifestSHA256 {
		return errArchive
	}
	var manifest setManifest
	if json.Unmarshal(raw[:len(raw)-sha256.Size], &manifest) != nil || manifest.Version != 1 ||
		manifest.ID != opt.Expected.ID || !manifest.Complete || manifest.Platform != opt.InstanceID ||
		len(manifest.Members) < 2 || len(manifest.Members) != len(opt.Expected.Members) {
		return errArchive
	}
	canonical, err := manifest.encode(opt.Installation)
	if err != nil || !hmac.Equal(raw, canonical) {
		return errArchive
	}
	members := make(map[string]UpdateSetMember, len(manifest.Members))
	for _, m := range opt.Expected.Members {
		if _, duplicate := members[m.Target]; duplicate || m.Target == "" || !m.Record.Authenticated ||
			m.Directory != memberDir("", m.Target) || ArchiveBasename(m.Record.Name, m.InstanceID) == "" {
			return errArchive
		}
		members[m.Target] = m
	}
	// Signed members are in the same strict target order as the journal.
	for i, item := range manifest.Members {
		m, ok := members[item.Target]
		if !ok || (i > 0 && item.Target <= manifest.Members[i-1].Target) || item.State != "success" ||
			item.Archive != m.Record.Name || item.SHA256 != m.SHA256 || !digestPattern.MatchString(item.SHA256) {
			return errArchive
		}
	}
	p, ok := members[platformTarget]
	if !ok || p.InstanceID != opt.InstanceID || p.Generation != 0 {
		return errArchive
	}
	return opt.inspect(ctx, p, opt.Installation, func(platform *store.DB, version int) error {
		return opt.checkPlatform(ctx, platform, version, manifest, members)
	})
}

// The platform was captured after all tenant results but before its own
// publication. Only the external signed manifest can attest to that last file.
func (opt updateSetReader) checkPlatform(ctx context.Context, platform *store.DB, version int, manifest setManifest, members map[string]UpdateSetMember) error {
	q := platform.SQL()
	cells := make(map[string]UpdateCell, len(members)-1)
	for id, m := range members {
		if id != platformTarget {
			cells[id] = UpdateCell{InstanceID: m.InstanceID, Generation: m.Generation}
		}
	}
	binding, err := updateBinding(ctx, q, opt.InstanceID, opt.RequestID, version, cells)
	if err != nil {
		return err
	}
	pending, err := store.PendingBackupSets(ctx, q)
	if err != nil || len(pending) != 1 || pending[0].ID != manifest.ID || !pending[0].Finished.IsZero() {
		return errArchive
	}
	s := backupSet{platform: platform, instance: opt.InstanceID, id: manifest.ID, installation: opt.Installation,
		opt: CreateOptions{ServerVersion: opt.ServerVersion}}
	s.plan, err = store.LastBackupIntent(ctx, q, s.id, "plan", s.instance)
	var original setPlan
	if err != nil || json.Unmarshal([]byte(s.plan), &original) != nil || !digestPattern.MatchString(original.Destination) {
		return errArchive
	}
	// A copy may have moved. Preserve the original destination fingerprint
	// covered by the publication tags; never use it as a filesystem path.
	_, plan, err := s.inventoryPlan(ctx, q, original.Destination, binding)
	if err != nil || plan != s.plan {
		return errArchive
	}
	rows, err := store.ListBackupSetMembers(ctx, q, s.id)
	if err != nil || len(rows) != len(manifest.Members) {
		return errArchive
	}
	for i, row := range rows {
		item := manifest.Members[i]
		if row.Target != item.Target || item.Finished < store.Ms(pending[0].Created) {
			return errArchive
		}
		if row.Target == platformTarget {
			if row.State != "pending" || row.Archive != "" || row.SHA256 != [32]byte{} || !row.Finished.IsZero() {
				return errArchive
			}
			continue
		}
		if row.State != "success" || row.Archive != item.Archive || hex.EncodeToString(row.SHA256[:]) != item.SHA256 || store.Ms(row.Finished) != item.Finished {
			return errArchive
		}
		r, err := s.checkedRecord(ctx, row)
		want := members[row.Target].Record
		if err != nil || r.SizeBytes != want.SizeBytes || !r.CreatedAt.Equal(want.CreatedAt) || r.ChainHead != want.ChainHead {
			return errArchive
		}
	}
	if opt.rehearsal != nil {
		if err := opt.rehearsal.bind(ctx, &s, manifest, members[platformTarget]); err != nil {
			return err
		}
	}
	for _, row := range rows {
		if row.Target != platformTarget {
			if err := opt.checkCell(ctx, platform, version, members[row.Target]); err != nil {
				return err
			}
		}
	}
	return ctx.Err()
}

func (opt updateSetReader) checkCell(ctx context.Context, platform *store.DB, version int, m UpdateSetMember) error {
	ks := keystore.Keystore{Vault: opt.Installation, Clock: opt.Clock}
	ring, err := ks.LoadTenantVault(ctx, platform, m.Target)
	if err != nil {
		return err
	}
	defer ring.Zero()
	return opt.inspect(ctx, m, ring, func(db *store.DB, _ int) error {
		role := store.DatabaseRole{Role: "tenant", TenantID: m.Target, PlatformInstanceID: opt.InstanceID}
		if err := updateSource(ctx, db.SQL(), m.InstanceID, role, version); err != nil {
			return err
		}
		return db.Tx(ctx, func(tx *sql.Tx) error { return store.CheckCellSecrets(ctx, tx, ring) })
	})
}

// Keep at most the platform and one cell open for verification. The rehearsal
// retains separate copies in its own fresh private directory.
func (opt updateSetReader) inspect(ctx context.Context, m UpdateSetMember, v *vault.Vault, check func(*store.DB, int) error) (result error) {
	dir := memberDir(opt.From, m.Target)
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() {
		return errArchive
	}
	path := filepath.Join(dir, m.Record.Name)
	st, err = os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() != m.Record.SizeBytes {
		return errArchive
	}
	work, err := os.MkdirTemp("", "vernimp-check-update-")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, os.RemoveAll(work)) }()
	snapshot := filepath.Join(work, databaseName)
	archive, files, err := verify(ctx, opt.Clock, path, snapshot, v, false)
	if err != nil {
		return err
	}
	if !os.SameFile(st, files.archiveInfo) || files.archiveInfo.Size() != m.Record.SizeBytes || files.archiveSHA256 != m.SHA256 ||
		archive.FormatVersion != formatVersion || archive.InstanceID != m.InstanceID || archive.ServerVersion != opt.ServerVersion ||
		!archive.CreatedAt.Equal(m.Record.CreatedAt) || archive.ChainHead != m.Record.ChainHead {
		return errArchive
	}
	if err := proveIssuingCAKeys(ctx, snapshot, v); err != nil {
		return err
	}
	if err := os.WriteFile(snapshot+erasure.Suffix, files.ledger, 0o600); err != nil {
		return err
	}
	return proveKey(ctx, snapshot, v, func(db *store.DB) error {
		ledger, err := erasure.Snapshot(ctx, db, snapshot, v)
		if err != nil || !bytes.Equal(ledger, files.ledger) {
			return errArchive
		}
		if err := check(db, archive.SchemaVersion); err != nil {
			return err
		}
		if opt.rehearsal != nil {
			return opt.rehearsal.stage(ctx, m, snapshot, archive, files)
		}
		return nil
	})
}
