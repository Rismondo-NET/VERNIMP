package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"runtime"
	"unicode/utf8"

	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// The supervisor supplies all paths independently of the stopped databases.
// External must be provisioned outside the VM and its restore domain. Records
// may be restored with the VM. They never decide which stop is current.
type splitRuntimeStore struct {
	Origin            splitRestartPaths
	Records, External string
	// Retained independently by the supervisor at provisioning. Never
	// derive this expectation from a directory found during startup.
	Enrollment [32]byte
}

func (s splitRuntimeStore) binding() [32]byte {
	for _, path := range []string{s.Records, s.External, s.Origin.Original, s.Origin.Attempt, s.Origin.State, s.Origin.KeyFile} {
		if !utf8.ValidString(path) {
			return [32]byte{}
		}
	}
	body, err := json.Marshal(s.serviceRecord())
	if err != nil || s.Enrollment == [32]byte{} {
		return [32]byte{}
	}
	return sha256.Sum256(body)
}

// Require the independently provisioned stop history before spending the
// first-start receipt. A missing mount must not strand the first runtime.
func (s splitRuntimeStore) readyForFirst(ctx context.Context, first string) bool {
	if !separateSplitDirectory(first, s.Records, s.External) {
		return false
	}
	slot, dir, err := s.open(ctx)
	if err != nil {
		return false
	}
	defer slot.Key.Zero()
	return dir.Close() == nil && slot.CheckPrevious(ctx, [32]byte{}) == nil
}

// Probe only after confirming the independent enrollment and predecessor.
// The probe cannot guarantee capacity or future availability. An interrupted
// probe must remain visible and must never be treated as a stop receipt.
const stopWriteProbe = ".stop-write.pending"

func stopFileMode(mode os.FileMode, windows bool) bool {
	return mode.IsRegular() && (windows || mode.Perm() == 0600)
}

func writableStopDirectory(dir *os.Root) bool {
	f, err := dir.OpenFile(stopWriteProbe, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return false
	}
	_, writeErr := f.Write([]byte{1})
	owner, err := f.Stat()
	if errors.Join(writeErr, err, f.Sync(), f.Close()) != nil || !syncStopDirectory(dir) {
		return false
	}
	// Match the exact mode and read access required by the real record.
	// A restrictive umask can allow creation but prevent later readback.
	read, err := dir.Open(stopWriteProbe)
	if err != nil {
		return false
	}
	opened, statErr := read.Stat()
	var raw [1]byte
	_, readErr := io.ReadFull(read, raw[:])
	if errors.Join(statErr, readErr, read.Close()) != nil || raw[0] != 1 || !os.SameFile(owner, opened) {
		return false
	}
	got, err := dir.Lstat(stopWriteProbe)
	return err == nil && stopFileMode(got.Mode(), runtime.GOOS == "windows") && got.Size() == 1 &&
		os.SameFile(owner, got) && dir.Remove(stopWriteProbe) == nil && syncStopDirectory(dir)
}

func syncStopDirectory(dir *os.Root) bool {
	if runtime.GOOS == "windows" {
		return true // File sync only. Directory durability remains external.
	}
	d, err := dir.Open(".")
	return err == nil && errors.Join(d.Sync(), d.Close()) == nil
}

func (s splitRuntimeStore) writableFirst(ctx context.Context, first string) bool {
	if !separateSplitDirectory(first, s.Records, s.External) {
		return false
	}
	slot, dir, err := s.open(ctx)
	if err != nil {
		return false
	}
	defer slot.Key.Zero()
	ok := slot.CheckWritable(ctx, [32]byte{}) == nil && writableStopDirectory(dir)
	return dir.Close() == nil && ok && ctx.Err() == nil
}

const maxStopRecord = 1 << 20

func stopRecordName(digest [32]byte) string {
	return "stop-" + hex.EncodeToString(digest[:]) + ".json"
}

func (s splitRuntimeStore) open(ctx context.Context) (splitrecovery.RuntimeSlot, *os.Root, error) {
	var zero splitrecovery.RuntimeSlot
	if s.binding() == [32]byte{} {
		return zero, nil, tenancy.ErrUnavailable
	}
	slot, dir, err := s.locations(ctx)
	if err != nil {
		return zero, nil, tenancy.ErrUnavailable
	}
	bound, err := slot.Bind(ctx)
	if err == nil {
		id, err := bound.Enrollment(ctx)
		if err == nil && id == s.Enrollment {
			return bound, dir, nil
		}
	}
	_ = dir.Close()
	slot.Key.Zero()
	return zero, nil, tenancy.ErrUnavailable
}

func (s splitRuntimeStore) locations(ctx context.Context) (splitrecovery.RuntimeSlot, *os.Root, error) {
	var zero splitrecovery.RuntimeSlot
	var local, external splitFlipPath
	if ctx == nil || ctx.Err() != nil || s.Origin.Installation == "" ||
		!local.pinDir(s.Records) || !external.pinDir(s.External) ||
		os.SameFile(local.file, external.file) || !s.Origin.separateSlot(s.Records) ||
		!s.Origin.separateSlot(s.External) || !separateSplitDirectory(s.Records, s.External) {
		return zero, nil, tenancy.ErrUnavailable
	}
	dir, err := os.OpenRoot(s.Records)
	if err != nil {
		return zero, nil, tenancy.ErrUnavailable
	}
	if st, err := dir.Stat("."); err != nil || !os.SameFile(local.file, st) || !privateFlipDir(st) {
		_ = dir.Close()
		return zero, nil, tenancy.ErrUnavailable
	}
	key, err := vault.Load(s.Origin.KeyFile, 1)
	if err != nil {
		_ = dir.Close()
		return zero, nil, tenancy.ErrUnavailable
	}
	return splitrecovery.RuntimeSlot{Dir: s.External, Installation: s.Origin.Installation, Key: key}, dir, nil
}

func (s splitRuntimeStore) read(dir *os.Root, digest [32]byte) (splitStop, error) {
	var empty splitStop
	name := stopRecordName(digest)
	info, err := dir.Lstat(name)
	if err != nil || !stopFileMode(info.Mode(), runtime.GOOS == "windows") || info.Size() <= 0 || info.Size() > maxStopRecord {
		return empty, tenancy.ErrUnavailable
	}
	f, err := dir.Open(name)
	if err != nil {
		return empty, tenancy.ErrUnavailable
	}
	got, err := f.Stat()
	if err != nil || !os.SameFile(info, got) {
		_ = f.Close()
		return empty, tenancy.ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxStopRecord+1))
	if errors.Join(err, f.Close()) != nil || int64(len(raw)) != info.Size() || stopDigest(raw) != digest {
		return empty, tenancy.ErrUnavailable
	}
	// Authenticate the exact bytes before interpreting any path or ID.
	var record splitStop
	if json.Unmarshal(raw, &record) != nil || record.splitRuntimeStore != s {
		return empty, tenancy.ErrUnavailable
	}
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(raw, canonical) {
		return empty, tenancy.ErrUnavailable
	}
	return record, nil
}

func stopDigest(raw []byte) [32]byte {
	return sha256.Sum256(append([]byte("VERNIMP supervised stop v1\n"), raw...))
}

// Create a new record before publishing its digest. A partial write is
// harmless without a matching external entry. Preserve it for inspection.
func writeStopRecord(dir *os.Root, record splitStop) ([32]byte, error) {
	var zero [32]byte
	raw, err := json.Marshal(record)
	if err != nil || len(raw) > maxStopRecord {
		return zero, tenancy.ErrUnavailable
	}
	digest := stopDigest(raw)
	f, err := dir.OpenFile(stopRecordName(digest), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return zero, tenancy.ErrUnavailable
	}
	_, err = f.Write(raw)
	if errors.Join(err, f.Sync(), f.Close()) != nil {
		return zero, tenancy.ErrUnavailable
	}
	if !syncStopDirectory(dir) {
		return zero, tenancy.ErrUnavailable
	}
	return digest, nil
}

// On Windows a path-based Stat may defer looking up the file ID until
// SameFile. Pin the ID from an open handle before the directory can move.
func stopDirectoryInfo(dir *os.Root) (os.FileInfo, error) {
	f, err := dir.Open(".")
	if err != nil {
		return nil, tenancy.ErrUnavailable
	}
	info, err := f.Stat()
	if errors.Join(err, f.Close()) != nil || !privateFlipDir(info) {
		return nil, tenancy.ErrUnavailable
	}
	return info, nil
}

// Reopen by the configured name. An open handle may still point at an
// unlinked directory that the next process cannot reach.
func (s splitRuntimeStore) confirmLocal(original os.FileInfo, digest [32]byte) bool {
	var pin splitFlipPath
	if !pin.pinDir(s.Records) || !os.SameFile(original, pin.file) {
		return false
	}
	dir, err := os.OpenRoot(s.Records)
	if err != nil {
		return false
	}
	got, err := stopDirectoryInfo(dir)
	ok := err == nil && os.SameFile(original, got)
	if ok {
		_, err = s.read(dir, digest)
	}
	return dir.Close() == nil && ok && err == nil
}

// Only the running owner supplies the predecessor. Never infer it from
// files after a failure, even if a newer record appears to be complete.
func (s splitRuntimeStore) stop(ctx context.Context, a *App) (splitStop, error) {
	var empty splitStop
	if a == nil || a.initialPair == nil || a.initialPair.origin != s.Origin || a.initialPair.storage != s {
		return empty, tenancy.ErrUnavailable
	}
	previous := a.initialPair.runtimeParent
	slot, dir, err := s.open(ctx)
	if err != nil {
		return empty, tenancy.ErrUnavailable
	}
	defer slot.Key.Zero()
	original, err := stopDirectoryInfo(dir)
	if err != nil || slot.CheckWritable(ctx, previous) != nil || !writableStopDirectory(dir) {
		_ = dir.Close()
		return empty, tenancy.ErrUnavailable
	}
	record, err := a.stopMigrated(ctx)
	if err != nil || record.splitRuntimeStore != s || ctx.Err() != nil {
		_ = dir.Close()
		return empty, tenancy.ErrUnavailable
	}
	digest, err := writeStopRecord(dir, record)
	if errors.Join(err, dir.Close()) != nil || ctx.Err() != nil || !s.confirmLocal(original, digest) ||
		slot.Publish(ctx, previous, digest) != nil || !s.confirmLocal(original, digest) || ctx.Err() != nil {
		return empty, tenancy.ErrUnavailable
	}
	return record, nil
}

// The supervisor must retain confirmed from a successful stop, never
// reconstruct it from Pending or the local directory. Publication can
// precede a failure or a lost response. Neither grants a restart.
func (s splitRuntimeStore) start(ctx context.Context, cfg Config, opt Options, confirmed [32]byte) (*App, error) {
	if confirmed == [32]byte{} || cfg.Database != s.Origin.Original || cfg.KEKFile != s.Origin.KeyFile {
		return nil, tenancy.ErrUnavailable
	}
	slot, dir, err := s.open(ctx)
	if err != nil {
		return nil, tenancy.ErrUnavailable
	}
	defer slot.Key.Zero()
	digest, err := slot.Pending(ctx)
	if err != nil || digest != confirmed {
		_ = dir.Close()
		return nil, tenancy.ErrUnavailable
	}
	record, err := s.read(dir, digest)
	if err != nil || ctx.Err() != nil {
		_ = dir.Close()
		return nil, tenancy.ErrUnavailable
	}
	// The external consume is itself an exclusive write. Verify that we
	// can still write the next local stop before using up that authority.
	closed := false
	defer func() {
		if !closed {
			_ = dir.Close()
		}
	}()
	return record.resume(ctx, cfg, opt, digest, func(expected [32]byte) error {
		original, err := stopDirectoryInfo(dir)
		if err != nil || !writableStopDirectory(dir) || !s.confirmLocal(original, expected) {
			return tenancy.ErrUnavailable
		}
		closed = true
		if dir.Close() != nil {
			return tenancy.ErrUnavailable
		}
		return slot.Consume(ctx, expected)
	})
}
