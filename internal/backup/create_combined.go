package backup

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"hash"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// CreateCombinedOptions borrows an existing database and vault. The migration
// owner holds exclusive maintenance and instance locks, pins the instance and
// audit head, and supplies a private empty directory outside normal retention.
type CreateCombinedOptions struct {
	Source                         *store.DB
	Installation                   *vault.Vault
	InstanceID, ServerVersion, Out string
	ChainHead                      audit.Head
	Clock                          clock.Clock
	Progress                       Step
	// Match the existing installation's grants, history and confirmed
	// inventory in the actual archive snapshot before publication.
	UsedLocalAdmin, UsedLocalProjection string
}

// CreateCombined publishes one pre-migration archive. The lowercase SHA-256
// includes the entire trailer and comes only from writeArchive's output.
// Any error, including cancellation, may leave a durable intent or archive:
// stop and reconcile rather than creating another backup.
func CreateCombined(ctx context.Context, opt CreateCombinedOptions) (Record, string, error) {
	p := combinedPublication{CreateCombinedOptions: opt, stream: sha256.New()}
	record, err := p.create(ctx)
	if ctx.Err() != nil {
		return Record{}, "", ctx.Err()
	}
	if err != nil {
		return Record{}, "", wrap("backup_file_failed", "the combined migration backup was not confirmed; inspect the original attempt before proceeding", err)
	}
	return record, p.digest(), nil
}

type combinedPublication struct {
	CreateCombinedOptions
	stream   hash.Hash
	verified os.FileInfo
	version  int
}

func (p *combinedPublication) digest() string { return hex.EncodeToString(p.stream.Sum(nil)) }

func validCombinedSource(instance, version string, head audit.Head) bool {
	return instancePattern.MatchString(instance) && strings.TrimSpace(version) != "" &&
		head.Seq >= 1 && int64(head.Rows) == head.Seq && digestPattern.MatchString(head.Hash)
}

func privateCombinedDir(path string) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return false
	}
	st, err := os.Lstat(path)
	return err == nil && st.IsDir() && (runtime.GOOS == "windows" || st.Mode().Perm()&0077 == 0)
}

func (p *combinedPublication) create(ctx context.Context) (Record, error) {
	if ctx.Err() != nil || p.Source == nil || p.Source.SQL() == nil || !filepath.IsAbs(p.Source.Path()) ||
		p.Installation == nil || p.Installation.CurrentVersion() == 0 || p.Clock == nil ||
		!validCombinedSource(p.InstanceID, p.ServerVersion, p.ChainHead) || !privateCombinedDir(p.Out) {
		return Record{}, store.ErrConflict
	}
	entries, err := os.ReadDir(p.Out)
	if err != nil || len(entries) != 0 {
		return Record{}, store.ErrConflict
	}
	p.version, err = store.LatestSchemaVersion()
	if err != nil {
		return Record{}, err
	}
	q := p.Source.SQL()
	if err := updateSource(ctx, q, p.InstanceID, store.DatabaseRole{Role: "combined"}, p.version); err != nil {
		return Record{}, err
	}
	if ok, err := (&keystore.Keystore{Vault: p.Installation}).ProveKEK(ctx, q); err != nil || !ok {
		return Record{}, store.ErrConflict
	}
	opt := CreateOptions{Database: p.Source.Path(), Out: p.Out, ServerVersion: p.ServerVersion,
		Clock: p.Clock, Progress: p.Progress, migration: p}
	return createArchive(ctx, opt, p.Source, p.Installation, nil)
}

func (p *combinedPublication) checkSnapshot(ctx context.Context, snap *store.DB, m Manifest) error {
	if m.InstanceID != p.InstanceID || m.ChainHead != p.ChainHead || m.SchemaVersion != p.version {
		return store.ErrConflict
	}
	if err := VerifyCurrentSchema(ctx, snap.SQL()); err != nil {
		return err
	}
	if p.UsedLocalAdmin != "" || p.UsedLocalProjection != "" {
		if err := snap.Tx(ctx, func(tx *sql.Tx) error {
			got, err := splitrecovery.PlanProjectionSHA256(ctx, tx, p.InstanceID, p.UsedLocalAdmin)
			if err != nil || got != p.UsedLocalProjection {
				return store.ErrConflict
			}
			return store.CheckSplitUsedLocalTeams(ctx, tx, p.UsedLocalAdmin, p.ChainHead.Seq-3)
		}); err != nil {
			return store.ErrConflict
		}
	}
	return updateSource(ctx, snap.SQL(), p.InstanceID, store.DatabaseRole{Role: "combined"}, p.version)
}

// Readback is only a comparison, never the source of the returned digest.
func checkCombinedFile(ctx context.Context, path string, verified os.FileInfo, digest string) error {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || !os.SameFile(st, verified) || st.Size() != verified.Size() {
		return errArchive
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) {
		return errArchive
	}
	h := sha256.New()
	n, err := io.Copy(h, contextReader{ctx, io.LimitReader(f, st.Size()+1)})
	if err != nil || n != st.Size() || hex.EncodeToString(h.Sum(nil)) != digest {
		return errArchive
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(st, after) || after.Size() != st.Size() {
		return errArchive
	}
	return ctx.Err()
}

const (
	combinedIntent  = "migration.backup_publish_intent"
	combinedCreated = "migration.backup_created"
)

func (p *combinedPublication) evidence(r Record) CheckCombinedOptions {
	return CheckCombinedOptions{InstanceID: p.InstanceID, ServerVersion: p.ServerVersion, Out: p.Out,
		ChainHead: p.ChainHead, Record: r, ArchiveSHA256: p.digest()}
}

func (opt CheckCombinedOptions) event(action string) audit.Event {
	e := opt.Record.event("system:migration", opt.InstanceID)
	e.Action = action
	e.Detail["archive_sha256"] = opt.ArchiveSHA256
	e.Detail["server_version"] = opt.ServerVersion
	return e
}

func (p *combinedPublication) prepare(ctx context.Context, path string, r Record) error {
	if err := checkCombinedFile(ctx, path, p.verified, p.digest()); err != nil {
		return err
	}
	return p.Source.Tx(ctx, func(tx *sql.Tx) error {
		var seq int64
		var hash string
		if err := tx.QueryRowContext(ctx, `SELECT seq,hash FROM audit_log ORDER BY seq DESC LIMIT 1`).Scan(&seq, &hash); err != nil || seq != p.ChainHead.Seq || hash != p.ChainHead.Hash {
			return store.ErrConflict
		}
		return audit.New(p.Source, p.Clock).AppendTx(ctx, tx, p.evidence(r).event(combinedIntent))
	})
}

// No other writer may intervene between the pinned snapshot, intent and
// outcome. Check in the same transactions as the link and the success event.
func (p *combinedPublication) checkBoundary(ctx context.Context, tx *sql.Tx) error {
	if err := updateSource(ctx, tx, p.InstanceID, store.DatabaseRole{Role: "combined"}, p.version); err != nil {
		return err
	}
	var ok bool
	err := tx.QueryRowContext(ctx, `SELECT seq=? AND prev_hash=? AND action=? AND object_type='instance' AND object_id=?
		AND json_extract(detail,'$.archive_sha256')=? FROM audit_log ORDER BY seq DESC LIMIT 1`,
		p.ChainHead.Seq+1, p.ChainHead.Hash, combinedIntent, p.InstanceID, p.digest()).Scan(&ok)
	if err != nil || !ok {
		return store.ErrConflict
	}
	return ctx.Err()
}

func (p *combinedPublication) confirm(ctx context.Context, r Record) error {
	opt := p.evidence(r)
	if err := checkCombinedFile(ctx, filepath.Join(p.Out, r.Name), p.verified, opt.ArchiveSHA256); err != nil {
		return err
	}
	aud := audit.New(p.Source, p.Clock)
	if err := p.Source.Tx(ctx, func(tx *sql.Tx) error {
		if err := p.checkBoundary(ctx, tx); err != nil {
			return err
		}
		return aud.AppendTx(ctx, tx, opt.event(combinedCreated))
	}); err != nil {
		return err
	}
	// A successful call alone is not evidence of a committed outcome.
	if err := aud.CheckAnchor(ctx, p.ChainHead.Seq, p.ChainHead.Hash); err != nil {
		return err
	}
	return opt.checkEvents(ctx, p.Source.SQL())
}
