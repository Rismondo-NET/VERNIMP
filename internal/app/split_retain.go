package app

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

var errFlipRetentionUnknown = errors.New("offline flip evidence may have been published")

// A single supervisor owns this guard even when its observation is copied.
// The caller protects the private state directory independently of both
// databases, the installation key and their backups throughout the handoff.
type splitFlipGuard struct {
	retained                             atomic.Pointer[splitrecovery.FlipWitness]
	dispatched                           atomic.Bool
	used                                 atomic.Bool
	attempt                              splitBackupAttempt
	original, stage, key                 splitFlipPath
	attemptDir, state, reserved, restart splitFlipPath
	anchor                               os.FileInfo
	digest                               [32]byte
}

type splitFlipPath struct {
	path string
	file os.FileInfo
}

func privateFlipDir(info os.FileInfo) bool {
	return info.IsDir() && (runtime.GOOS == "windows" || info.Mode().Perm() == 0700)
}

func (p *splitFlipPath) pinDir(path string) bool {
	if !splitrecovery.ValidEvidenceDirectoryPath(path) {
		return false
	}
	info, err := os.Lstat(path)
	if err != nil || !privateFlipDir(info) {
		return false
	}
	*p = splitFlipPath{path, info}
	return true
}

func (p *splitFlipPath) pinFile(path string) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	*p = splitFlipPath{path, info}
	return true
}

func pinFlipGuard(a splitBackupAttempt, file os.FileInfo, state, keyFile string) (*splitFlipGuard, error) {
	if file == nil || !file.Mode().IsRegular() || !filepath.IsAbs(keyFile) || filepath.Clean(keyFile) != keyFile ||
		!separateSplitDirectory(state, a.dir, filepath.Dir(a.path), filepath.Dir(keyFile)) {
		return nil, errAnchorRefused
	}
	g := &splitFlipGuard{attempt: a, original: splitFlipPath{a.path, file}}
	if !g.key.pinFile(keyFile) || !g.stage.pinFile(filepath.Join(filepath.Dir(a.path), splitStageDir, "platform.db")) ||
		!g.attemptDir.pinDir(a.dir) || !g.state.pinDir(state) ||
		!g.reserved.pinDir(filepath.Join(state, "reserved")) || !g.restart.pinDir(filepath.Join(state, "restart")) ||
		os.SameFile(g.reserved.file, g.restart.file) || !g.reserved.empty() || !g.restart.empty() {
		return nil, errAnchorRefused
	}
	return g, nil
}

func (p splitFlipPath) empty() bool {
	dir, err := os.Open(p.path)
	if err != nil {
		return false
	}
	info, statErr := dir.Stat()
	_, readErr := dir.Readdirnames(1)
	return dir.Close() == nil && statErr == nil && os.SameFile(p.file, info) && readErr == io.EOF
}

func (g *splitFlipGuard) current() bool {
	for _, p := range [...]splitFlipPath{g.original, g.stage, g.key, g.attemptDir, g.state, g.reserved, g.restart} {
		info, err := os.Lstat(p.path)
		if err != nil || !os.SameFile(p.file, info) || (p.file.IsDir() && !privateFlipDir(info)) {
			return false
		}
	}
	return true
}

// Check fresh committed snapshots while the original writer waits. Its
// private transaction must still be invisible. Do not reacquire its locks.
func (g *splitFlipGuard) predecessor(ctx context.Context, w splitrecovery.FlipWitness) bool {
	a, p := g.attempt, w.Ref.Prepared
	key := a.keys.Vault
	if !g.current() || !splitCanonicalVacant(filepath.Dir(a.path)) {
		return false
	}
	err := a.withSource(ctx, func(tx *sql.Tx, i splitrecovery.Intent) error {
		h, err := splitSnapshotHead(ctx, tx)
		if err != nil || i != p.Intent || h != p.CombinedHead || audit.CheckSnapshot(ctx, tx, h.Seq, h.Hash) != nil {
			return tenancy.ErrUnavailable
		}
		evidence, err := backup.ReadCombinedEvidence(ctx, tx, a.receiptOptions(i))
		if err != nil || evidence.ReceiptSHA256 != w.Ref.ReceiptSHA256 || evidence.ArchiveSHA256 != w.Ref.ArchiveSHA256 ||
			sha256.Sum256([]byte(evidence.ArchivePath)) != w.Ref.ArchivePathSHA256 {
			return tenancy.ErrUnavailable
		}
		mac, err := splitrecovery.CombinedProjectionMAC(ctx, tx, key, p)
		if err != nil || !hmac.Equal(mac[:], w.CombinedProjectionMAC[:]) {
			return tenancy.ErrUnavailable
		}
		refs, err := store.SplitRetainedReferencesSHA256(ctx, tx)
		if err != nil || refs != w.RetainedReferencesSHA256 {
			return tenancy.ErrUnavailable
		}
		users, err := splitCellUsersMAC(ctx, tx, key, p, false)
		if err != nil || !hmac.Equal(users[:], w.CellUsersMAC[:]) {
			return tenancy.ErrUnavailable
		}
		cellRefs, err := store.SplitCellReferencesMAC(ctx, tx, key, i.AttemptID)
		if err != nil || !hmac.Equal(cellRefs[:], w.CellReferencesMAC[:]) {
			return tenancy.ErrUnavailable
		}
		intent := splitStageIntent{installation: i.InstallationID, tenant: i.TenantID, name: i.TenantName, administrator: i.AdminID}
		return verifyStagedPlatform(ctx, tx, g.stage.path, a.keys, intent, splitStageChecks{flip: &w}, nil)
	})
	return err == nil && g.current()
}

// Only the independent supervisor may acknowledge the waiting writer. A
// refusal consumes the observation too. Neither record proves a commit.
func (o splitPreparedObservation) retainFlip(ctx context.Context, proposal splitrecovery.FlipRef) error {
	g := o.guard
	if g == nil || g.used.Swap(true) || ctx == nil || ctx.Err() != nil {
		return tenancy.ErrUnavailable
	}
	a := g.attempt
	plan := o.progress.order.Spent.Plan
	last := a.keys.Clock.Now()
	if !g.current() || plan.CheckWindow(last) != nil {
		return tenancy.ErrUnavailable
	}
	key := a.keys.Vault
	path := filepath.Join(a.dir, "cell.key")
	readDigest := func() ([32]byte, error) {
		box, digest, err := splitrecovery.ReadRedundantKey(ctx, a.dir, path, key, o.prepared)
		clear(box.WrappedDEK)
		clear(box.Ciphertext)
		return digest, err
	}
	digest, err := readDigest()
	if err != nil {
		return tenancy.ErrUnavailable
	}
	want, err := a.flipRef(o.progress, o.prepared, o.evidence, path, digest)
	if err != nil || want != proposal {
		return tenancy.ErrUnavailable
	}
	w, err := splitrecovery.ReadFlipWitness(ctx, a.dir, key, want)
	phase := o.progress.phase
	if err != nil || w.AdmittedMS != phase.AdmittedMS || w.ChangedMS != phase.ChangedMS ||
		!hmac.Equal(o.combined[:], w.CombinedProjectionMAC[:]) {
		return tenancy.ErrUnavailable
	}
	valid := func() bool {
		now := a.keys.Clock.Now()
		if now.Before(last) || now.UnixMilli() < w.FlipMS || plan.CheckWindow(now) != nil || !g.current() {
			return false
		}
		last = now
		sum, err := splitClosedHash(a.path+".audit-anchor", g.anchor)
		if err != nil || sum != g.digest {
			return false
		}
		current, err := readDigest()
		return err == nil && current == digest && ctx.Err() == nil
	}
	reserved, restart := g.reserved.path, g.restart.path
	if !g.predecessor(ctx, w) || !valid() || !g.reserved.empty() || !g.restart.empty() {
		return tenancy.ErrUnavailable
	}
	if splitrecovery.WriteFlipReservation(ctx, reserved, key, w) != nil ||
		splitrecovery.CheckFlipReservation(ctx, reserved, key, w) != nil || !valid() ||
		splitrecovery.WriteRestartRef(ctx, restart, key, want) != nil {
		return errFlipRetentionUnknown
	}
	ref, err := splitrecovery.ReadRestartRef(ctx, restart, key, a.ref.InstallationID)
	if err != nil || ref != want {
		return errFlipRetentionUnknown
	}
	got, err := splitrecovery.ReadFlipWitness(ctx, a.dir, key, ref)
	if err != nil || got != w || splitrecovery.CheckFlipReservation(ctx, reserved, key, w) != nil || !g.predecessor(ctx, w) || !valid() {
		return errFlipRetentionUnknown
	}
	g.retained.Store(&w)
	return nil
}
