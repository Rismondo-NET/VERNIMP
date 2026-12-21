// Package schemaswap replaces a set of SQLite database files with migrated
// copies, and puts the originals back, using one atomic exchange per file.
//
// The caller owns the schema migration and the authenticated record of the
// set. This package only stages bytewise copies, exchanges them with the live
// files and exchanges them back. Every decision is taken from SHA-256 sums of
// the live file and its staged partner, so a run that was cut off (process
// killed, power lost) is resumed or reverted by calling Apply or Rollback again
// with the same members and attempt.
//
// Caller contract:
//   - The application holds every database lock and keeps every member's
//     directory protected for the whole of Prepare, migration, Apply and
//     Rollback. All SQLite connections to live and staged files are closed
//     before Apply and Rollback: a -wal, -shm or -journal file next to either
//     file is refused.
//   - members[0] is the platform database, the rest are the tenant databases.
//     Apply publishes the tenants in the given order and the platform last;
//     Rollback reverts the platform first and then the tenants in reverse.
//   - Before is the authenticated SHA-256 of the live file. After is zero for
//     Prepare and the authenticated SHA-256 of the migrated staged copy for
//     Apply and Rollback; it must differ from Before.
//   - guard is called before every effect. When it returns false the call
//     stops with ErrGuard and nothing further changes.
//
// Nothing is ever deleted except a partial staged copy this process created
// itself in the same call. Staged files that are left over (the old database
// after a successful Apply, the migrated copy after Rollback) stay for the
// caller to dispose of.
//
// Only Linux performs the exchange (renameat2 RENAME_EXCHANGE). On every
// other system Prepare, Apply and Rollback return ErrUnsupported.
package schemaswap

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

// Member is one database file of the set.
type Member struct {
	Path   string
	Before [32]byte
	After  [32]byte
}

var (
	// ErrUnsupported means this operating system cannot exchange files
	// atomically; nothing was changed.
	ErrUnsupported = errors.New("schemaswap: atomic file exchange is not supported on this system")
	// ErrGuard means the guard refused before an effect.
	ErrGuard = errors.New("schemaswap: guard refused")
	// ErrInvalid means the arguments are unusable.
	ErrInvalid = errors.New("schemaswap: invalid request")
	// ErrState means the files on disk are not in a state this call accepts.
	ErrState = errors.New("schemaswap: files are not in an accepted state")
)

const stageMarker = ".schemaswap-"

// sidecars are the SQLite files that may sit next to a database.
func sidecars() []string { return []string{"-wal", "-shm", "-journal"} }

// StagePath returns the hidden staging name next to the live file for this
// attempt. It is deterministic: the same path and attempt give the same name.
func StagePath(path string, attempt [32]byte) string {
	dir, base := filepath.Split(filepath.Clean(path))
	return filepath.Join(dir, "."+base+stageMarker+hex.EncodeToString(attempt[:]))
}

// Prepare creates, for every member, a private bytewise copy of the live file
// at StagePath. The live files are not changed. Every live file must match
// Before; a staged copy that already exists is accepted only if it matches
// Before as well, otherwise nothing is created.
func Prepare(ctx context.Context, members []Member, attempt [32]byte, guard func() bool) error {
	return prepare(ctx, platform(), members, attempt, guard)
}

// Apply exchanges every staged copy with its live file: the tenants in order,
// the platform (members[0]) last. Members already exchanged are skipped, so a
// cut-off Apply is resumed by calling it again.
func Apply(ctx context.Context, members []Member, attempt [32]byte, guard func() bool) error {
	return run(ctx, platform(), members, attempt, guard, true)
}

// Rollback exchanges every applied member back: the platform first, then the
// tenants in reverse order. Members not yet exchanged are skipped, so it also
// reverts a cut-off Apply or finishes a cut-off Rollback.
func Rollback(ctx context.Context, members []Member, attempt [32]byte, guard func() bool) error {
	return run(ctx, platform(), members, attempt, guard, false)
}

// fileInfo is what the filesystem layer reports about one regular file.
type fileInfo struct {
	dev, ino uint64
	nlink    uint64
	perm     uint32
	uid, gid uint32
}

// fileSystem is the platform layer. Implementations refuse symbolic links and
// anything that is not a regular file.
type fileSystem interface {
	supported() error
	// checkDir refuses a directory that is not a real directory or is reached
	// through a symbolic link.
	checkDir(dir string) error
	// stat reports a regular file without following links; exists is false
	// only when nothing is at path.
	stat(path string) (info fileInfo, exists bool, err error)
	// hash reads the file through a no-follow handle, checks that the handle
	// is the file at path and did not change while it was read, and
	// optionally flushes it to disk.
	hash(path string, flush bool) ([32]byte, fileInfo, error)
	// copyNew creates dst exclusively, copies src into it, sets perm,
	// flushes file and directory, and returns the sum of the bytes written.
	// On failure it removes only the file it created.
	copyNew(src, dst string, perm uint32) ([32]byte, error)
	// exchange swaps two names in one directory atomically and flushes the
	// directory.
	exchange(dir, a, b string) error
}

type plan struct {
	index int
	m     Member
	dir   string
	live  string
	stage string
}

func validate(members []Member, attempt [32]byte, forApply bool) ([]plan, error) {
	if len(members) == 0 {
		return nil, fmt.Errorf("%w: no members", ErrInvalid)
	}
	if attempt == [32]byte{} {
		return nil, fmt.Errorf("%w: zero attempt", ErrInvalid)
	}
	plans := make([]plan, len(members))
	names := make(map[string]int, 2*len(members))
	for i, m := range members {
		if m.Path == "" || !filepath.IsAbs(m.Path) || filepath.Clean(m.Path) != m.Path {
			return nil, fmt.Errorf("%w: member %d: path must be absolute and clean", ErrInvalid, i)
		}
		base := filepath.Base(m.Path)
		if base == "." || base == string(filepath.Separator) || strings.HasPrefix(base, ".") {
			return nil, fmt.Errorf("%w: member %d: unusable file name", ErrInvalid, i)
		}
		for _, s := range sidecars() {
			if strings.HasSuffix(base, s) {
				return nil, fmt.Errorf("%w: member %d: %s files are not databases", ErrInvalid, i, s)
			}
		}
		if m.Before == [32]byte{} {
			return nil, fmt.Errorf("%w: member %d: Before is empty", ErrInvalid, i)
		}
		if !forApply && m.After != [32]byte{} {
			return nil, fmt.Errorf("%w: member %d: After must be empty for Prepare", ErrInvalid, i)
		}
		if forApply && (m.After == [32]byte{} || m.After == m.Before) {
			return nil, fmt.Errorf("%w: member %d: After must be set and differ from Before", ErrInvalid, i)
		}
		stage := StagePath(m.Path, attempt)
		if len(filepath.Base(stage))+len("-journal") > 255 {
			return nil, fmt.Errorf("%w: member %d: file name too long", ErrInvalid, i)
		}
		for _, n := range []string{m.Path, stage} {
			if j, dup := names[n]; dup {
				return nil, fmt.Errorf("%w: members %d and %d share a name", ErrInvalid, j, i)
			}
			names[n] = i
		}
		plans[i] = plan{index: i, m: m, dir: filepath.Dir(m.Path), live: m.Path, stage: stage}
	}
	return plans, nil
}

func allow(ctx context.Context, guard func() bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if guard == nil || !guard() {
		return ErrGuard
	}
	return nil
}

// checkSidecars refuses SQLite journal, WAL and shared-memory files next to
// the given database name.
func checkSidecars(fs fileSystem, p plan, name string) error {
	for _, s := range sidecars() {
		if _, exists, err := fs.stat(name + s); err != nil || exists {
			if err == nil {
				err = errors.New("present")
			}
			return fmt.Errorf("%w: member %d: %s: %v", ErrState, p.index, filepath.Base(name+s), err)
		}
	}
	return nil
}

// statSingle requires a regular file with exactly one name.
func statSingle(fs fileSystem, p plan, name string) (fileInfo, bool, error) {
	info, exists, err := fs.stat(name)
	if err != nil {
		return fileInfo{}, false, fmt.Errorf("%w: member %d: %s: %v", ErrState, p.index, filepath.Base(name), err)
	}
	if exists && info.nlink != 1 {
		return fileInfo{}, false, fmt.Errorf("%w: member %d: %s has %d names", ErrState, p.index, filepath.Base(name), info.nlink)
	}
	return info, exists, nil
}

func sameKind(a, b fileInfo) bool {
	return a.perm == b.perm && a.uid == b.uid && a.gid == b.gid && a.dev == b.dev
}

func hashExpect(fs fileSystem, p plan, name string, flush bool, info fileInfo) ([32]byte, error) {
	sum, got, err := fs.hash(name, flush)
	if err != nil {
		return [32]byte{}, fmt.Errorf("%w: member %d: %s: %v", ErrState, p.index, filepath.Base(name), err)
	}
	if got != info {
		return [32]byte{}, fmt.Errorf("%w: member %d: %s changed while it was checked", ErrState, p.index, filepath.Base(name))
	}
	return sum, nil
}

func distinct(inodes map[[2]uint64]int, p plan, info fileInfo) error {
	k := [2]uint64{info.dev, info.ino}
	if j, dup := inodes[k]; dup {
		return fmt.Errorf("%w: members %d and %d are the same file", ErrState, j, p.index)
	}
	inodes[k] = p.index
	return nil
}

func prepare(ctx context.Context, fs fileSystem, members []Member, attempt [32]byte, guard func() bool) error {
	if err := fs.supported(); err != nil {
		return err
	}
	plans, err := validate(members, attempt, false)
	if err != nil {
		return err
	}
	// Check every member completely before the first effect.
	todo := make([]bool, len(plans))
	perms := make([]uint32, len(plans))
	inodes := map[[2]uint64]int{}
	for i, p := range plans {
		if err := fs.checkDir(p.dir); err != nil {
			return fmt.Errorf("%w: member %d: directory: %v", ErrState, i, err)
		}
		live, exists, err := statSingle(fs, p, p.live)
		if err != nil {
			return err
		}
		if !exists {
			return fmt.Errorf("%w: member %d: live file is missing", ErrState, i)
		}
		if err := distinct(inodes, p, live); err != nil {
			return err
		}
		if err := checkSidecars(fs, p, p.live); err != nil {
			return err
		}
		if err := checkSidecars(fs, p, p.stage); err != nil {
			return err
		}
		sum, err := hashExpect(fs, p, p.live, false, live)
		if err != nil {
			return err
		}
		if sum != p.m.Before {
			return fmt.Errorf("%w: member %d: live file does not match Before", ErrState, i)
		}
		perms[i] = live.perm
		stage, exists, err := statSingle(fs, p, p.stage)
		if err != nil {
			return err
		}
		if !exists {
			todo[i] = true
			continue
		}
		if !sameKind(stage, live) {
			return fmt.Errorf("%w: member %d: staged copy differs in mode, owner or device", ErrState, i)
		}
		sum, err = hashExpect(fs, p, p.stage, false, stage)
		if err != nil {
			return err
		}
		if sum != p.m.Before {
			return fmt.Errorf("%w: member %d: unknown file at the staging name; refusing to overwrite it", ErrState, i)
		}
	}
	for i, p := range plans {
		if !todo[i] {
			continue
		}
		if err := allow(ctx, guard); err != nil {
			return err
		}
		sum, err := fs.copyNew(p.live, p.stage, perms[i])
		if err != nil {
			return fmt.Errorf("member %d: staging copy: %w", i, err)
		}
		if sum != p.m.Before {
			return fmt.Errorf("%w: member %d: live file changed while it was copied", ErrState, i)
		}
	}
	return nil
}

const (
	statePrepared = iota + 1 // live = Before, stage = After
	stateApplied             // live = After, stage = Before
)

// order returns the publication order: tenants as given, platform last.
func order(n int) []int {
	o := make([]int, 0, n)
	for i := 1; i < n; i++ {
		o = append(o, i)
	}
	return append(o, 0)
}

func run(ctx context.Context, fs fileSystem, members []Member, attempt [32]byte, guard func() bool, apply bool) error {
	if err := fs.supported(); err != nil {
		return err
	}
	plans, err := validate(members, attempt, true)
	if err != nil {
		return err
	}
	// Check the pair of every member before the first effect.
	states := make([]int, len(plans))
	inodes := map[[2]uint64]int{}
	for i, p := range plans {
		if err := fs.checkDir(p.dir); err != nil {
			return fmt.Errorf("%w: member %d: directory: %v", ErrState, i, err)
		}
		live, liveOK, err := statSingle(fs, p, p.live)
		if err != nil {
			return err
		}
		stage, stageOK, err := statSingle(fs, p, p.stage)
		if err != nil {
			return err
		}
		if !liveOK || !stageOK {
			return fmt.Errorf("%w: member %d: live file or staged copy is missing", ErrState, i)
		}
		if !sameKind(live, stage) {
			return fmt.Errorf("%w: member %d: live file and staged copy differ in mode, owner or device", ErrState, i)
		}
		if err := distinct(inodes, p, live); err != nil {
			return err
		}
		if err := distinct(inodes, p, stage); err != nil {
			return err
		}
		if err := checkSidecars(fs, p, p.live); err != nil {
			return err
		}
		if err := checkSidecars(fs, p, p.stage); err != nil {
			return err
		}
		ls, err := hashExpect(fs, p, p.live, true, live)
		if err != nil {
			return err
		}
		ss, err := hashExpect(fs, p, p.stage, true, stage)
		if err != nil {
			return err
		}
		switch {
		case ls == p.m.Before && ss == p.m.After:
			states[i] = statePrepared
		case ls == p.m.After && ss == p.m.Before:
			states[i] = stateApplied
		default:
			return fmt.Errorf("%w: member %d: live file and staged copy match neither prepared nor applied", ErrState, i)
		}
	}
	// Apply and Rollback both leave the applied members as a prefix of the
	// publication order; any other mix was not produced by this package.
	o := order(len(plans))
	seenPrepared := false
	for _, i := range o {
		if states[i] == statePrepared {
			seenPrepared = true
		} else if seenPrepared {
			return fmt.Errorf("%w: member %d is applied after a member that is not", ErrState, i)
		}
	}
	if !apply {
		for l, r := 0, len(o)-1; l < r; l, r = l+1, r-1 {
			o[l], o[r] = o[r], o[l]
		}
	}
	for _, i := range o {
		p := plans[i]
		want := statePrepared
		if !apply {
			want = stateApplied
		}
		if states[i] != want {
			continue
		}
		if err := allow(ctx, guard); err != nil {
			return err
		}
		if err := fs.exchange(p.dir, filepath.Base(p.stage), filepath.Base(p.live)); err != nil {
			return fmt.Errorf("member %d: exchange: %w", i, err)
		}
		liveWant, stageWant := p.m.After, p.m.Before
		if !apply {
			liveWant, stageWant = p.m.Before, p.m.After
		}
		if err := verify(fs, p, liveWant, stageWant); err != nil {
			return err
		}
	}
	return nil
}

// verify reads both files back after an exchange.
func verify(fs fileSystem, p plan, liveWant, stageWant [32]byte) error {
	ls, _, err := fs.hash(p.live, false)
	if err != nil {
		return fmt.Errorf("%w: member %d: reading back live file: %v", ErrState, p.index, err)
	}
	ss, _, err := fs.hash(p.stage, false)
	if err != nil {
		return fmt.Errorf("%w: member %d: reading back staged copy: %v", ErrState, p.index, err)
	}
	if !bytes.Equal(ls[:], liveWant[:]) || !bytes.Equal(ss[:], stageWant[:]) {
		return fmt.Errorf("%w: member %d: files after the exchange are not the expected pair", ErrState, p.index)
	}
	return nil
}
