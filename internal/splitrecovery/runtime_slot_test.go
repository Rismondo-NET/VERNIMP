package splitrecovery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func runtimeTestSlot(t *testing.T) RuntimeSlot {
	t.Helper()
	return RuntimeSlot{Dir: intentDir(t), Installation: store.NewID("inst"), Key: intentVault(t, 3)}
}

func noRuntimeStop(t *testing.T, s RuntimeSlot) {
	t.Helper()
	if got, err := s.Pending(t.Context()); err == nil || got != [32]byte{} {
		t.Fatal("returned an unconfirmed stop")
	}
}

func rejectRuntimeSlot(t *testing.T, s RuntimeSlot) {
	t.Helper()
	noRuntimeStop(t, s)
	ctx := t.Context()
	if id, err := s.Enrollment(ctx); err == nil || id != [32]byte{} {
		t.Fatal("returned unconfirmed enrollment")
	}
	if bound, err := s.Bind(ctx); err == nil || bound != (RuntimeSlot{}) {
		t.Fatal("bound a disputed slot")
	}
	if s.Enroll(ctx) == nil || s.Publish(ctx, [32]byte{}, [32]byte{1}) == nil ||
		s.Publish(ctx, [32]byte{1}, [32]byte{2}) == nil ||
		s.CheckPrevious(ctx, [32]byte{}) == nil || s.CheckPrevious(ctx, [32]byte{1}) == nil ||
		s.CheckWritable(ctx, [32]byte{}) == nil || s.CheckWritable(ctx, [32]byte{1}) == nil ||
		s.Consume(ctx, [32]byte{1}) == nil || s.Consume(ctx, [32]byte{2}) == nil {
		t.Fatal("disputed slot accepted a transition")
	}
}

func TestRuntimeSlotPendingAfter(t *testing.T) {
	ctx, raw := t.Context(), runtimeTestSlot(t)
	zero, one, two, three := [32]byte{}, [32]byte{1}, [32]byte{2}, [32]byte{3}
	if err := raw.Enroll(ctx); err != nil {
		t.Fatal(err)
	}
	s, err := raw.Bind(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	want := zero
	for _, next := range [][32]byte{one, two, three} {
		if s.CheckPendingAfter(ctx, want, next) == nil || s.Publish(ctx, want, next) != nil ||
			raw.CheckPendingAfter(ctx, want, next) == nil || s.CheckPendingAfter(cancelled, want, next) == nil {
			t.Fatal("unconfirmed stop")
		}
		for _, prior := range [][32]byte{zero, one, two, three} {
			for _, end := range [][32]byte{zero, one, two, three} {
				if (s.CheckPendingAfter(ctx, prior, end) == nil) != (prior == want && end == next) {
					t.Fatal("accepted a gap or lost the immediate successor")
				}
			}
		}
		if s.Consume(ctx, next) != nil || s.CheckPendingAfter(ctx, want, next) == nil {
			t.Fatal("wrong consumption boundary")
		}
		want = next
	}
}

func TestRuntimeSlotCycles(t *testing.T) {
	ctx, s := t.Context(), runtimeTestSlot(t)
	zero, a, b := [32]byte{}, [32]byte{1}, [32]byte{2}
	if s.CheckPrevious(ctx, zero) == nil || s.Enroll(ctx) != nil || s.Enroll(ctx) == nil || s.Publish(ctx, a, b) == nil ||
		s.Publish(ctx, zero, zero) == nil || s.Consume(ctx, zero) == nil {
		t.Fatal("incorrect initial boundary")
	}
	noRuntimeStop(t, s)
	previous := zero
	for _, stop := range [][32]byte{a, b} {
		if s.CheckPrevious(ctx, previous) != nil || s.CheckPrevious(ctx, stop) == nil ||
			s.Publish(ctx, previous, stop) != nil || s.Publish(ctx, previous, stop) == nil ||
			s.CheckPrevious(ctx, previous) == nil || s.CheckPrevious(ctx, stop) == nil ||
			s.Publish(ctx, stop, [32]byte{3}) == nil || s.Consume(ctx, previous) == nil {
			t.Fatal("stop was lost, replayed or superseded")
		}
		for range 2 {
			if got, err := s.Pending(ctx); err != nil || got != stop {
				t.Fatal("missing or stale pending digest")
			}
		}
		if s.Consume(ctx, stop) != nil || s.Consume(ctx, stop) == nil ||
			s.CheckPrevious(ctx, previous) == nil || s.CheckPrevious(ctx, stop) != nil ||
			s.Publish(ctx, previous, [32]byte{3}) == nil || s.Publish(ctx, stop, a) == nil {
			t.Fatal("replayed consumption, predecessor or historical stop")
		}
		noRuntimeStop(t, s)
		previous = stop
	}
	checkIntentFiles(t, s.Dir, runtimeEntry(0).name, runtimeEntry(1).name,
		runtimeEntry(2).name, runtimeEntry(3).name, runtimeEntry(4).name)
	for i := range 5 {
		raw, err := os.ReadFile(filepath.Join(s.Dir, runtimeEntry(i).name))
		if err != nil || bytes.Contains(raw, []byte(s.Dir)) || bytes.Contains(raw, []byte(s.Installation)) {
			t.Fatal("missing record or raw identifier persisted")
		}
	}
}

func TestRuntimeSlotProvisioning(t *testing.T) {
	ctx, s := t.Context(), runtimeTestSlot(t)
	bad := s
	bad.Installation = "inst_short"
	rejectRuntimeSlot(t, bad)
	bad = s
	bad.Key = nil
	rejectRuntimeSlot(t, bad)
	bad = s
	bad.Dir = "relative"
	rejectRuntimeSlot(t, bad)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if !errors.Is(s.Enroll(canceled), context.Canceled) || s.Publish(ctx, [32]byte{}, [32]byte{1}) == nil {
		t.Fatal("implicit enrollment")
	}
	checkIntentFiles(t, s.Dir)
	if s.Enroll(ctx) != nil || s.Publish(ctx, [32]byte{}, [32]byte{1}) != nil {
		t.Fatal("setup failed")
	}
	if os.Rename(s.Dir, s.Dir+"-detached") != nil {
		t.Fatal("fixture detach failed")
	}
	rejectRuntimeSlot(t, s)
	if os.Mkdir(s.Dir, 0700) != nil {
		t.Fatal("slot recreated missing mount")
	}
	noRuntimeStop(t, s)
	if s.Publish(ctx, [32]byte{}, [32]byte{1}) == nil || s.Consume(ctx, [32]byte{1}) == nil {
		t.Fatal("empty replacement accepted")
	}
	checkIntentFiles(t, s.Dir)
	if os.Mkdir(filepath.Join(s.Dir, "other"), 0700) != nil {
		t.Fatal("fixture failed")
	}
	rejectRuntimeSlot(t, s)
}

func TestRuntimeSlotBinding(t *testing.T) {
	ctx, s := t.Context(), runtimeTestSlot(t)
	if s.Enroll(ctx) != nil || s.Publish(ctx, [32]byte{}, [32]byte{1}) != nil {
		t.Fatal("setup failed")
	}
	other := s
	other.Key = intentVault(t, s.Key.CurrentVersion())
	rejectRuntimeSlot(t, other)
	other = s
	other.Installation = store.NewID("inst")
	rejectRuntimeSlot(t, other)
	other = s
	other.Dir += "-moved"
	if os.Rename(s.Dir, other.Dir) != nil {
		t.Fatal("fixture relocation failed")
	}
	rejectRuntimeSlot(t, other)
}

func TestRuntimeSlotDrift(t *testing.T) {
	t.Parallel()
	for _, fault := range []string{"gap", "extra", "replay", "old MAC", "sequence", "previous", "version", "consumption", "duplicate", "noncanonical", "enrollment"} {
		t.Run(fault, func(t *testing.T) {
			ctx, s := t.Context(), runtimeTestSlot(t)
			a, b := [32]byte{1}, [32]byte{2}
			if s.Enroll(ctx) != nil || s.Publish(ctx, [32]byte{}, a) != nil ||
				s.Consume(ctx, a) != nil || s.Publish(ctx, a, b) != nil {
				t.Fatal("setup failed")
			}
			path := func(i int) string { return filepath.Join(s.Dir, runtimeEntry(i).name) }
			var err error
			switch fault {
			case "gap":
				err = os.Rename(path(2), s.Dir+"-lost")
			case "extra":
				err = os.WriteFile(path(5), nil, 0600)
			case "replay":
				var past []byte
				past, err = os.ReadFile(path(1))
				if err == nil {
					err = os.WriteFile(path(3), past, 0600)
				}
			case "old MAC":
				err = os.WriteFile(path(0), make([]byte, 80), 0600)
			default:
				// Generate an authenticated but impossible final record.
				i := 3
				if fault == "consumption" {
					i = 2
					if os.Rename(path(3), s.Dir+"-later") != nil {
						t.Fatal("fixture failed")
					}
				}
				raw, readErr := os.ReadFile(path(i))
				var r runtimeRecord
				if readErr != nil || len(raw) <= 32 || json.Unmarshal(raw[:len(raw)-32], &r) != nil {
					t.Fatal("fixture read failed")
				}
				switch fault {
				case "sequence":
					r.Sequence++
				case "previous":
					r.Previous[0] ^= 1
				case "version":
					r.KeyVersion++
				case "enrollment":
					r.Enrollment[0] ^= 1
				case "consumption":
					r.Stop = b
				case "duplicate":
					r.Stop = a
				}
				body, marshalErr := json.Marshal(r)
				if fault == "noncanonical" {
					body = append(body, ' ')
				}
				tag, macErr := s.Key.MAC(runtimeEntry(i).purpose, body)
				defer clear(tag)
				if marshalErr != nil || macErr != nil {
					t.Fatal("fixture construction failed")
				}
				err = os.WriteFile(path(i), append(body, tag...), 0600)
			}
			if err != nil {
				t.Fatal("fixture mutation failed")
			}
			rejectRuntimeSlot(t, s)
			if s.Publish(ctx, b, [32]byte{3}) == nil {
				t.Fatal("accepted disputed predecessor")
			}
		})
	}
}

func TestRuntimeSlotInterrupted(t *testing.T) {
	for _, boundary := range []string{runtimeEntry(2).pending, runtimeEntry(2).name} {
		t.Run(boundary, func(t *testing.T) {
			ctx, s := t.Context(), runtimeTestSlot(t)
			stop := [32]byte{1}
			if s.Enroll(ctx) != nil || s.Publish(ctx, [32]byte{}, stop) != nil {
				t.Fatal("setup failed")
			}
			at := &decisionPause{Context: ctx, path: filepath.Join(s.Dir, boundary), reached: make(chan struct{}), proceed: make(chan struct{})}
			done := make(chan error, 1)
			go func() { done <- s.Consume(at, stop) }()
			select {
			case <-done:
				t.Fatal("missed publication boundary")
			case <-at.reached:
			}
			func() {
				defer close(at.proceed)
				rejectRuntimeSlot(t, s)
				if os.WriteFile(filepath.Join(s.Dir, runtimeEntry(0).name), nil, 0600) != nil {
					t.Fatal("fixture mutation failed")
				}
			}()
			if <-done == nil {
				t.Fatal("drift during publication went unnoticed")
			}
			rejectRuntimeSlot(t, s)
			if _, err := os.Lstat(at.path); err != nil {
				t.Fatal("interrupted evidence removed")
			}
			if boundary == runtimeEntry(2).pending {
				if _, err := os.Lstat(filepath.Join(s.Dir, runtimeEntry(2).name)); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("linked after predecessor drift")
				}
			}
		})
	}
}

func TestRuntimeSlotCanceledPublication(t *testing.T) {
	for _, boundary := range []string{runtimeEntry(1).pending, runtimeEntry(1).name} {
		t.Run(boundary, func(t *testing.T) {
			s := runtimeTestSlot(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if s.Enroll(ctx) != nil {
				t.Fatal("setup failed")
			}
			at := &decisionPause{Context: ctx, path: filepath.Join(s.Dir, boundary), reached: make(chan struct{}), proceed: make(chan struct{})}
			done := make(chan error, 1)
			go func() { done <- s.Publish(at, [32]byte{}, [32]byte{1}) }()
			select {
			case <-done:
				t.Fatal("missed publication boundary")
			case <-at.reached:
			}
			cancel()
			close(at.proceed)
			if <-done == nil {
				t.Fatal("canceled publication succeeded")
			}
			rejectRuntimeSlot(t, s)
			if _, err := os.Lstat(at.path); err != nil {
				t.Fatal("interrupted evidence removed")
			}
		})
	}
}

func TestRuntimeSlotConcurrent(t *testing.T) {
	ctx, s := t.Context(), runtimeTestSlot(t)
	compete := func(write func(byte) error) byte {
		t.Helper()
		const count = 8
		start, done := make(chan struct{}), make(chan byte, count)
		for i := range count {
			go func() {
				<-start
				id := byte(i + 1)
				if write(id) != nil {
					id = 0
				}
				done <- id
			}()
		}
		close(start)
		var winner byte
		for range count {
			if id := <-done; id != 0 {
				if winner != 0 {
					t.Fatal("multiple winners")
				}
				winner = id
			}
		}
		if winner == 0 {
			t.Fatal("missing winner")
		}
		return winner
	}
	compete(func(byte) error { return s.Enroll(ctx) })
	id := compete(func(i byte) error { return s.Publish(ctx, [32]byte{}, [32]byte{i}) })
	stop, err := s.Pending(ctx)
	if err != nil || stop != [32]byte{id} {
		t.Fatal("wrong winner")
	}
	compete(func(byte) error { return s.Consume(ctx, stop) })
	noRuntimeStop(t, s)
}
