package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

// RecoverCheckpoint is an offline operation under the original supervisor
// lock. It needs a separately protected live receipt from the claimed run.
// It cannot authorize an arbitrary local checkpoint or reuse a launch.
// The caller must fence the old process and protect all parent directories.
func (l TenantLaunch) RecoverCheckpoint(ctx context.Context, cfg Config, clk clock.Clock, guard func() bool) (digest [32]byte, err error) {
	var zero [32]byte
	if ctx == nil || ctx.Err() != nil || clk == nil || guard == nil || !l.validFor(cfg, l.Version) || !guard() {
		return zero, tenancy.ErrUnavailable
	}
	s := l.storage(cfg)
	slot, dir, e := s.open(ctx)
	if e != nil {
		return zero, tenancy.ErrUnavailable
	}
	defer slot.Key.Zero()
	defer func() {
		if dir.Close() != nil || ctx.Err() != nil || !guard() {
			digest, err = zero, tenancy.ErrUnavailable
		}
	}()
	receipt, e := splitrecovery.NewLiveReceipt(s.Records, slot.Key, s.binding(), l.Previous)
	if e != nil || slot.CheckPrevious(ctx, l.Previous) != nil {
		return zero, tenancy.ErrUnavailable
	}
	raw, e := receipt.Read(ctx)
	var stopped splitStop
	if e != nil || json.Unmarshal(raw, &stopped) != nil || stopped.splitRuntimeStore != s.serviceRecord() ||
		stopped.Version != l.Version || stopped.ID == "" || stopped.First.Plan == "" || len(stopped.Files) < 2 ||
		stopped.digest() != stopDigest(raw) || stopped.digest() == l.Previous {
		return zero, tenancy.ErrUnavailable
	}
	pair, e := stopped.lockStopped()
	if e != nil {
		return zero, tenancy.ErrUnavailable
	}
	defer func() {
		if pair.release() != nil {
			digest, err = zero, tenancy.ErrUnavailable
		}
	}()
	current := func() bool {
		if ctx.Err() != nil || !guard() || slot.CheckPrevious(ctx, l.Previous) != nil {
			return false
		}
		got, err := receipt.Read(ctx)
		return err == nil && bytes.Equal(raw, got)
	}
	if !current() {
		return zero, tenancy.ErrUnavailable
	}
	// Recover WAL into isolated copies first. A receded database, stale
	// anchor or changed committed frame must fail before touching originals.
	for i, item := range stopped.Files {
		path, e := stopped.path(i)
		if e != nil || !item.checkCrashCopy(ctx, path) {
			return zero, tenancy.ErrUnavailable
		}
	}
	if !current() {
		return zero, tenancy.ErrUnavailable
	}
	for i, item := range stopped.Files {
		path, e := stopped.path(i)
		if e != nil || !safeCrashFiles(path) || !checkpointImage(ctx, path, item.Main) {
			return zero, tenancy.ErrUnavailable
		}
	}
	keys := &keystore.Keystore{Vault: slot.Key, Clock: clk}
	if !current() || stopped.captureStopped(pair) != nil || !stopped.verifyStopped(ctx, pair, keys) || !current() ||
		!stopped.unchanged(pair) || slot.CheckWritable(ctx, l.Previous) != nil {
		return zero, tenancy.ErrUnavailable
	}
	original, e := stopDirectoryInfo(dir)
	if e != nil {
		return zero, tenancy.ErrUnavailable
	}
	next, e := writeStopRecord(dir, stopped)
	records := s.serviceRecord()
	if e != nil || next != stopped.digest() || !records.confirmLocal(original, next) || !current() || !stopped.unchanged(pair) ||
		slot.Publish(ctx, l.Previous, next) != nil || slot.CheckPendingAfter(ctx, l.Previous, next) != nil ||
		!records.confirmLocal(original, next) || !guard() || !receipt.Invalidate() {
		return zero, tenancy.ErrUnavailable
	}
	return next, nil
}

func noCrashConflict(path string) bool {
	for _, suffix := range []string{"-journal", ".erasures"} {
		if _, err := os.Lstat(path + suffix); !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	return true
}

func safeCrashFiles(path string) bool {
	if !noCrashConflict(path) {
		return false
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		p := path + suffix
		st, err := os.Lstat(p)
		if suffix != "" && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !st.Mode().IsRegular() || st.Size() > 64<<20 {
			return false
		}
		f, err := os.Open(p)
		if err != nil {
			return false
		}
		info, e := f.Stat()
		ok := e == nil && os.SameFile(st, info) && instancelock.OfflineFileMatches(p, f)
		if f.Close() != nil || !ok {
			return false
		}
	}
	return true
}

func (item stoppedDatabase) checkCrashCopy(ctx context.Context, path string) (ok bool) {
	if ctx.Err() != nil || !safeCrashFiles(path) {
		return false
	}
	anchor := path + ".audit-anchor"
	st, err := os.Lstat(anchor)
	if err != nil {
		return false
	}
	hash, err := boundedClosedHash(anchor, st, st.Size())
	if err != nil || hash != item.Anchor {
		return false
	}
	tmp, err := os.MkdirTemp(filepath.Dir(path), ".vernimp-recovery-")
	if err != nil {
		return false
	}
	dst := filepath.Join(tmp, "image.db")
	defer func() {
		for _, p := range []string{dst + "-shm", dst + "-wal", dst} {
			if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
				ok = false
			}
		}
		if os.Remove(tmp) != nil {
			ok = false
		}
	}()
	for _, suffix := range []string{"", "-wal"} {
		src := path + suffix
		st, err := os.Lstat(src)
		if suffix != "" && (errors.Is(err, os.ErrNotExist) || err == nil && st.Size() == 0) {
			continue
		}
		if err != nil {
			return false
		}
		hash, err := splitClosedHash(src, st)
		if err != nil || copySplitFile(src, dst+suffix, st, hash) != nil {
			return false
		}
	}
	return checkpointImage(ctx, dst, item.Main)
}

func checkpointImage(ctx context.Context, path string, want [32]byte) bool {
	db, err := store.OpenExisting(ctx, path)
	if err != nil {
		return false
	}
	var integrity string
	ok := db.SQL().QueryRowContext(ctx, "PRAGMA main.integrity_check").Scan(&integrity) == nil && integrity == "ok" && checkpointStopped(ctx, db)
	if db.Close() != nil || !ok || !noStoppedSidecars(path) {
		return false
	}
	st, err := os.Lstat(path)
	if err != nil {
		return false
	}
	sum, err := splitClosedHash(path, st)
	return err == nil && sum == want && ctx.Err() == nil
}
