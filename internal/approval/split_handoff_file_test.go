package approval

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func newHandoffDirectory(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "attempt")
	if os.Mkdir(dir, 0700) != nil {
		t.Fatal("could not prepare private attempt directory")
	}
	return dir
}

func checkHandoffOnly(t *testing.T, dir, name string) func() {
	t.Helper()
	path := filepath.Join(dir, name)
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() <= sha256.Size || st.Size() > 2048+sha256.Size ||
		(runtime.GOOS != "windows" && st.Mode().Perm() != 0600) {
		t.Fatal("unexpected handoff metadata")
	}
	before, err := os.ReadFile(path)
	t.Cleanup(func() { clear(before) })
	if err != nil {
		t.Fatal("could not snapshot test evidence")
	}
	check := func() {
		t.Helper()
		files, err := os.ReadDir(dir)
		if err != nil || len(files) != 1 || files[0].Name() != name {
			t.Fatal("unexpected attempt directory contents")
		}
		after, err := os.Lstat(path)
		if err != nil || !os.SameFile(st, after) || !st.ModTime().Equal(after.ModTime()) {
			t.Fatal("evidence replaced or rewritten")
		}
		raw, err := os.ReadFile(path)
		defer clear(raw)
		if err != nil || !bytes.Equal(before, raw) {
			t.Fatal("evidence bytes changed")
		}
	}
	check()
	return check
}

func rejectHandoffRead(t *testing.T, v *vault.Vault, ref SplitOrderRef, dir string) {
	t.Helper()
	got, err := ReadSplitHandoff(t.Context(), v, ref.InstallationID, ref.AttemptID, dir)
	if err != ErrInvalid || got != (SplitOrderRef{}) {
		t.Fatal("unconfirmed handoff returned data or unexpected error")
	}
}

func TestSplitHandoffFilePublication(t *testing.T) {
	dir, v := newHandoffDirectory(t), orderVault(t, 1, nil)
	o, ref := orderFixture(t)
	rejectHandoffRead(t, v, ref, dir)
	if WriteSplitHandoff(t.Context(), v, ref, dir) != nil {
		t.Fatal("handoff publication failed")
	}
	unchanged := checkHandoffOnly(t, dir, "migration.handoff")
	body, tag := sealHandoff(t, v, ref, dir)
	raw, err := os.ReadFile(filepath.Join(dir, "migration.handoff"))
	defer clear(raw)
	if err != nil || len(raw) != len(body)+sha256.Size || !bytes.Equal(raw[:len(body)], body) || !bytes.Equal(raw[len(body):], tag.Reveal()) {
		t.Fatal("published handoff did not match canonical body and tag")
	}
	other := ref
	other.ApprovalID = store.NewID("apv")
	for _, candidate := range []SplitOrderRef{ref, other} {
		if WriteSplitHandoff(t.Context(), v, candidate, dir) != ErrInvalid {
			t.Fatal("second publication accepted")
		}
		got, err := ReadSplitHandoff(t.Context(), v, ref.InstallationID, ref.AttemptID, dir)
		if err != nil || got != ref {
			t.Fatal("published handoff could not be read")
		}
		orderBody, orderTag := sealOrder(t, v, o)
		if opened, err := OpenSplitOrder(v, got, orderBody, orderTag); err != nil || opened != o {
			t.Fatal("readback did not bind order")
		}
		unchanged()
	}
	other = ref
	other.AttemptID = store.NewID("split")
	rejectHandoffRead(t, v, other, dir)
	other = ref
	other.InstallationID = store.NewID("inst")
	rejectHandoffRead(t, v, other, dir)
	rejectHandoffRead(t, orderVault(t, 1, nil), ref, dir)
	copied := newHandoffDirectory(t)
	if os.WriteFile(filepath.Join(copied, splitHandoffFile), raw, 0600) != nil {
		t.Fatal("copy failed")
	}
	rejectHandoffRead(t, v, ref, copied)
	unchanged()
}

func TestSplitHandoffFileCorruption(t *testing.T) {
	v := orderVault(t, 1, nil)
	_, ref := orderFixture(t)
	for _, name := range []string{"empty", "tag only", "short", "oversize", "body", "tag", "trailing", "noncanonical"} {
		t.Run(name, func(t *testing.T) {
			dir := newHandoffDirectory(t)
			body, tag := sealHandoff(t, v, ref, dir)
			if name == "noncanonical" {
				body = append(body, '\n')
				tag = orderTestTag(t, v, splitHandoffPurpose, body)
			}
			raw := make([]byte, len(body)+sha256.Size+1)
			defer clear(raw)
			copy(raw, body)
			copy(raw[len(body):], tag.Reveal())
			raw = raw[:len(raw)-1]
			switch name {
			case "empty":
				raw = nil
			case "tag only":
				raw = raw[len(body):]
			case "short":
				raw = raw[:len(raw)-1]
			case "oversize":
				raw = make([]byte, 2048+sha256.Size+1)
			case "body":
				raw[1] ^= 1
			case "tag":
				raw[len(raw)-1] ^= 1
			case "trailing":
				raw = append(raw, 0)
			}
			path := filepath.Join(dir, splitHandoffFile)
			if os.WriteFile(path, raw, 0600) != nil {
				t.Fatal("fixture publication failed")
			}
			rejectHandoffRead(t, v, ref, dir)
			if WriteSplitHandoff(t.Context(), v, ref, dir) != ErrInvalid {
				t.Fatal("corrupt handoff replaced")
			}
			after, err := os.ReadFile(path)
			defer clear(after)
			if err != nil || !bytes.Equal(after, raw) {
				t.Fatal("invalid evidence modified")
			}
		})
	}
}

func TestSplitHandoffFileUnavailable(t *testing.T) {
	dir, v := newHandoffDirectory(t), orderVault(t, 1, nil)
	_, ref := orderFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if WriteSplitHandoff(ctx, v, ref, dir) != context.Canceled {
		t.Fatal("write lost cancellation")
	}
	if got, err := ReadSplitHandoff(ctx, v, ref.InstallationID, ref.AttemptID, dir); err != context.Canceled || got != (SplitOrderRef{}) {
		t.Fatal("read lost cancellation")
	}
	for _, bad := range []string{".", dir + string(filepath.Separator) + ".", filepath.Join(dir, "missing")} {
		if WriteSplitHandoff(t.Context(), v, ref, bad) != ErrInvalid {
			t.Fatal("invalid directory accepted")
		}
		rejectHandoffRead(t, v, ref, bad)
	}
	if WriteSplitHandoff(t.Context(), nil, ref, dir) != ErrInvalid || WriteSplitHandoff(t.Context(), v, SplitOrderRef{}, dir) != ErrInvalid {
		t.Fatal("invalid write inputs accepted")
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatal("failed validation wrote files")
	}
	if os.Mkdir(filepath.Join(dir, splitHandoffFile), 0700) != nil {
		t.Fatal("could not prepare occupied destination")
	}
	rejectHandoffRead(t, v, ref, dir)
	if WriteSplitHandoff(t.Context(), v, ref, dir) != ErrInvalid {
		t.Fatal("nonregular destination accepted")
	}
	if runtime.GOOS != "windows" {
		private := newHandoffDirectory(t)
		if os.Chmod(private, 0755) != nil || WriteSplitHandoff(t.Context(), v, ref, private) != ErrInvalid {
			t.Fatal("public attempt directory accepted")
		}
		if os.Chmod(private, 0700) != nil || WriteSplitHandoff(t.Context(), v, ref, private) != nil {
			t.Fatal("private publication failed")
		}
		path := filepath.Join(private, splitHandoffFile)
		if os.Chmod(path, 0644) != nil {
			t.Fatal("fixture permissions failed")
		}
		rejectHandoffRead(t, v, ref, private)
		if os.Chmod(path, 0600) != nil || os.Rename(path, path+".other") != nil || os.Symlink(path+".other", path) != nil {
			t.Fatal("fixture link failed")
		}
		rejectHandoffRead(t, v, ref, private)
		link := filepath.Join(t.TempDir(), "link")
		if os.Symlink(newHandoffDirectory(t), link) != nil || WriteSplitHandoff(t.Context(), v, ref, link) != ErrInvalid {
			t.Fatal("directory symlink accepted")
		}
	}
}

// Observe a real filesystem boundary, not the number of calls to Err.
type handoffBoundary struct {
	context.Context
	path      string
	onReached func()
}

func (c handoffBoundary) Err() error {
	if _, err := os.Lstat(c.path); err == nil {
		c.onReached()
	}
	return c.Context.Err()
}

func TestSplitHandoffFileLateConflict(t *testing.T) {
	dir, v := newHandoffDirectory(t), orderVault(t, 1, nil)
	_, ref := orderFixture(t)
	other := ref
	other.ApprovalID = store.NewID("apv")
	body, tag := sealHandoff(t, v, other, dir)
	raw := append(body, tag.Reveal()...)
	defer clear(raw)
	final := filepath.Join(dir, splitHandoffFile)
	pending := filepath.Join(dir, splitHandoffPending)
	var winner os.FileInfo
	ctx := handoffBoundary{t.Context(), pending, func() {
		if winner != nil {
			return
		}
		f, err := os.OpenFile(final, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal("could not create competing destination")
		}
		_, err = f.Write(raw)
		if errors.Join(err, f.Close()) != nil {
			t.Fatal("could not write competing destination")
		}
		winner, err = os.Lstat(final)
		if err != nil {
			t.Fatal("missing competing destination")
		}
	}}
	if WriteSplitHandoff(ctx, v, ref, dir) != ErrInvalid || winner == nil {
		t.Fatal("late destination conflict did not block publication")
	}
	after, err := os.Lstat(final)
	if err != nil || !os.SameFile(winner, after) || !winner.ModTime().Equal(after.ModTime()) {
		t.Fatal("competing destination replaced or rewritten")
	}
	got, err := ReadSplitHandoff(t.Context(), v, ref.InstallationID, ref.AttemptID, dir)
	if err != nil || got != other {
		t.Fatal("reader did not preserve the competing publication")
	}
}

func TestSplitHandoffFileCanceled(t *testing.T) {
	v := orderVault(t, 1, nil)
	_, ref := orderFixture(t)
	for _, name := range []string{splitHandoffPending, splitHandoffFile} {
		t.Run(name, func(t *testing.T) {
			dir := newHandoffDirectory(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			c := handoffBoundary{ctx, filepath.Join(dir, name), cancel}
			if err := WriteSplitHandoff(c, v, ref, dir); !errors.Is(err, context.Canceled) {
				t.Fatal("expected cancellation at publication boundary")
			}
			unchanged := checkHandoffOnly(t, dir, name)
			if name == splitHandoffPending {
				rejectHandoffRead(t, v, ref, dir)
			} else if got, err := ReadSplitHandoff(t.Context(), v, ref.InstallationID, ref.AttemptID, dir); err != nil || got != ref {
				t.Fatal("uncertain publication could not be reconciled")
			}
			if WriteSplitHandoff(t.Context(), v, ref, dir) != ErrInvalid {
				t.Fatal("re-entry accepted after cancellation")
			}
			unchanged()
		})
	}
}
