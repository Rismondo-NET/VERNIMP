package schemaswap

import (
	"context"
	"crypto/sha256"
	"errors"
	"hash/fnv"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// portableFS is a test-only stand-in for systems without renameat2. Its
// exchange is three renames and not atomic; it exists so the decision logic
// runs on every system. On Linux the tests use the real implementation.
type portableFS struct{}

func (portableFS) supported() error { return nil }
func (portableFS) checkDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return errors.New("not a directory")
	}
	return nil
}
func (portableFS) stat(path string) (fileInfo, bool, error) {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return fileInfo{}, false, nil
	}
	if err != nil {
		return fileInfo{}, false, err
	}
	if !fi.Mode().IsRegular() {
		return fileInfo{}, true, errors.New("not a regular file")
	}
	h := fnv.New64a()
	_, _ = io.WriteString(h, path)
	return fileInfo{ino: h.Sum64(), nlink: 1, perm: 0o600}, true, nil
}
func (p portableFS) hash(path string, _ bool) ([32]byte, fileInfo, error) {
	info, ok, err := p.stat(path)
	if err == nil && !ok {
		err = os.ErrNotExist
	}
	if err != nil {
		return [32]byte{}, fileInfo{}, err
	}
	b, err := os.ReadFile(path)
	return sha256.Sum256(b), info, err
}
func (portableFS) copyNew(src, dst string, _ uint32) ([32]byte, error) {
	b, err := os.ReadFile(src)
	if err != nil {
		return [32]byte{}, err
	}
	f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return [32]byte{}, err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return [32]byte{}, err
	}
	return sha256.Sum256(b), f.Close()
}
func (portableFS) exchange(dir, a, b string) error {
	tmp := filepath.Join(dir, ".exchange-test")
	if err := os.Rename(filepath.Join(dir, a), tmp); err != nil {
		return err
	}
	if err := os.Rename(filepath.Join(dir, b), filepath.Join(dir, a)); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, b))
}

func testFS() fileSystem {
	if platform().supported() == nil {
		return platform()
	}
	return portableFS{}
}

func testAttempt() [32]byte { return [32]byte{0x37, 1, 2, 3} }

// newSet writes an invented platform database and two tenant databases.
func newSet(t *testing.T) []Member {
	t.Helper()
	dir := t.TempDir()
	var ms []Member
	for _, name := range []string{"platform.db", "tenant-a.db", "tenant-b.db"} {
		p := filepath.Join(dir, name)
		body := []byte("invented schema v1 for " + name)
		if err := os.WriteFile(p, body, 0o600); err != nil {
			t.Fatal(err)
		}
		ms = append(ms, Member{Path: p, Before: sha256.Sum256(body)})
	}
	return ms
}

func sumOf(t *testing.T, path string) [32]byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return sha256.Sum256(b)
}

// migrate stands in for the caller's schema migration of the staged copies.
func migrate(t *testing.T, ms []Member) []Member {
	t.Helper()
	out := append([]Member(nil), ms...)
	for i := range out {
		body := []byte("invented schema v2 for " + filepath.Base(out[i].Path))
		if err := os.WriteFile(StagePath(out[i].Path, testAttempt()), body, 0o600); err != nil {
			t.Fatal(err)
		}
		out[i].After = sha256.Sum256(body)
	}
	return out
}

func always() bool { return true }

// limit allows n effects and refuses the rest, like a lost lock would.
func limit(n int) func() bool {
	return func() bool { n--; return n >= 0 }
}

func expect(t *testing.T, ms []Member, applied ...bool) {
	t.Helper()
	for i, m := range ms {
		live, stage := m.Before, m.After
		if applied[i] {
			live, stage = m.After, m.Before
		}
		if sumOf(t, m.Path) != live || sumOf(t, StagePath(m.Path, testAttempt())) != stage {
			t.Fatalf("member %d: applied=%v expected, files disagree", i, applied[i])
		}
	}
}

func TestPartialApplyThenRollback(t *testing.T) {
	fs, ctx := testFS(), context.Background()
	ms := newSet(t)
	if err := prepare(ctx, fs, ms, testAttempt(), always); err != nil {
		t.Fatal(err)
	}
	for _, m := range ms {
		if sumOf(t, StagePath(m.Path, testAttempt())) != m.Before || sumOf(t, m.Path) != m.Before {
			t.Fatal("prepare did not leave live intact and an exact copy staged")
		}
	}
	// A repeated Prepare accepts its own copies.
	if err := prepare(ctx, fs, ms, testAttempt(), always); err != nil {
		t.Fatal(err)
	}
	ms = migrate(t, ms)

	// The guard stops after two exchanges: both tenants published, platform not.
	if err := run(ctx, fs, ms, testAttempt(), limit(2), true); !errors.Is(err, ErrGuard) {
		t.Fatalf("partial apply: got %v", err)
	}
	expect(t, ms, false, true, true)

	// Rollback after the cut-off Apply, itself cut off after one exchange.
	if err := run(ctx, fs, ms, testAttempt(), limit(1), false); !errors.Is(err, ErrGuard) {
		t.Fatalf("partial rollback: got %v", err)
	}
	expect(t, ms, false, true, false)
	if err := run(ctx, fs, ms, testAttempt(), always, false); err != nil {
		t.Fatal(err)
	}
	expect(t, ms, false, false, false)

	// Resumed Apply, then Apply again is a no-op, then a full Rollback.
	if err := run(ctx, fs, ms, testAttempt(), limit(1), true); !errors.Is(err, ErrGuard) {
		t.Fatalf("partial apply: got %v", err)
	}
	if err := run(ctx, fs, ms, testAttempt(), always, true); err != nil {
		t.Fatal(err)
	}
	expect(t, ms, true, true, true)
	if err := run(ctx, fs, ms, testAttempt(), func() bool { t.Fatal("effect on a finished Apply"); return false }, true); err != nil {
		t.Fatal(err)
	}
	if err := run(ctx, fs, ms, testAttempt(), always, false); err != nil {
		t.Fatal(err)
	}
	expect(t, ms, false, false, false)
}

func TestRefusesOtherStates(t *testing.T) {
	fs, ctx := testFS(), context.Background()
	never := func() bool { t.Fatal("guard reached on a refused state"); return false }

	t.Run("platform applied before tenants", func(t *testing.T) {
		ms := newSet(t)
		if err := prepare(ctx, fs, ms, testAttempt(), always); err != nil {
			t.Fatal(err)
		}
		ms = migrate(t, ms)
		if err := fs.exchange(filepath.Dir(ms[0].Path), filepath.Base(StagePath(ms[0].Path, testAttempt())), filepath.Base(ms[0].Path)); err != nil {
			t.Fatal(err)
		}
		for _, apply := range []bool{true, false} {
			if err := run(ctx, fs, ms, testAttempt(), never, apply); !errors.Is(err, ErrState) {
				t.Fatalf("apply=%v: got %v", apply, err)
			}
		}
	})
	t.Run("staged copy with unknown content", func(t *testing.T) {
		ms := newSet(t)
		if err := prepare(ctx, fs, ms, testAttempt(), always); err != nil {
			t.Fatal(err)
		}
		ms = migrate(t, ms)
		if err := os.WriteFile(StagePath(ms[2].Path, testAttempt()), []byte("tampered"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := run(ctx, fs, ms, testAttempt(), never, true); !errors.Is(err, ErrState) {
			t.Fatalf("got %v", err)
		}
		expect(t, ms[:2], false, false)
	})
	t.Run("journal next to a member", func(t *testing.T) {
		ms := newSet(t)
		if err := prepare(ctx, fs, ms, testAttempt(), always); err != nil {
			t.Fatal(err)
		}
		ms = migrate(t, ms)
		if err := os.WriteFile(StagePath(ms[1].Path, testAttempt())+"-wal", nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := run(ctx, fs, ms, testAttempt(), never, true); !errors.Is(err, ErrState) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("unknown file at the staging name is kept", func(t *testing.T) {
		ms := newSet(t)
		stage := StagePath(ms[2].Path, testAttempt())
		if err := os.WriteFile(stage, []byte("someone else's"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := prepare(ctx, fs, ms, testAttempt(), never); !errors.Is(err, ErrState) {
			t.Fatalf("got %v", err)
		}
		if b, _ := os.ReadFile(stage); string(b) != "someone else's" {
			t.Fatal("unknown file was changed")
		}
		if _, err := os.Lstat(StagePath(ms[0].Path, testAttempt())); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("a copy was created although the set was refused")
		}
	})
	t.Run("guard refuses the first effect", func(t *testing.T) {
		ms := newSet(t)
		if err := prepare(ctx, fs, ms, testAttempt(), func() bool { return false }); !errors.Is(err, ErrGuard) {
			t.Fatalf("got %v", err)
		}
		if _, err := os.Lstat(StagePath(ms[0].Path, testAttempt())); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("copy created without the guard's consent")
		}
	})
	t.Run("invalid requests", func(t *testing.T) {
		ms := newSet(t)
		bad := [][]Member{
			nil,
			{{Path: ms[0].Path + "-wal", Before: ms[0].Before}},
			{ms[0], ms[0]},
			{{Path: "relative.db", Before: ms[0].Before}},
		}
		for i, b := range bad {
			if err := prepare(ctx, fs, b, testAttempt(), never); !errors.Is(err, ErrInvalid) {
				t.Fatalf("case %d: got %v", i, err)
			}
		}
		same := append([]Member(nil), ms...)
		same[0].After = same[0].Before
		if err := run(ctx, fs, same, testAttempt(), never, true); !errors.Is(err, ErrInvalid) {
			t.Fatalf("After equal to Before: got %v", err)
		}
	})
}

// The exported functions perform the real exchange on Linux and refuse
// everywhere else without touching the files.
func TestPublicAPI(t *testing.T) {
	ctx := context.Background()
	ms := newSet(t)
	if platform().supported() != nil {
		for name, f := range map[string]func(context.Context, []Member, [32]byte, func() bool) error{
			"Prepare": Prepare, "Apply": Apply, "Rollback": Rollback,
		} {
			if err := f(ctx, ms, testAttempt(), always); !errors.Is(err, ErrUnsupported) {
				t.Fatalf("%s: got %v", name, err)
			}
		}
		if _, err := os.Lstat(StagePath(ms[0].Path, testAttempt())); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("refused Prepare created a file")
		}
		return
	}
	if err := Prepare(ctx, ms, testAttempt(), always); err != nil {
		t.Fatal(err)
	}
	ms = migrate(t, ms)
	if err := Apply(ctx, ms, testAttempt(), always); err != nil {
		t.Fatal(err)
	}
	expect(t, ms, true, true, true)
	if err := Rollback(ctx, ms, testAttempt(), always); err != nil {
		t.Fatal(err)
	}
	expect(t, ms, false, false, false)
}

func TestStagePath(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tenant-a.db")
	s := StagePath(p, testAttempt())
	if s != StagePath(p, testAttempt()) || filepath.Dir(s) != filepath.Dir(p) || filepath.Base(s)[0] != '.' {
		t.Fatalf("unexpected stage path %q", s)
	}
	other := testAttempt()
	other[31] = 1
	if StagePath(p, other) == s {
		t.Fatal("different attempts share a stage path")
	}
}
