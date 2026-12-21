package splitrecovery

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestFlipConfirmationConflict(t *testing.T) {
	for _, entries := range [][]string{
		{abortExpectationFile, flipConfirmationFile},
		{abortExpectationPending}, {flipConfirmationPending}, {decisionPending},
		{abortExpectationPending, flipConfirmationPending},
		{abortExpectationFile, flipConfirmationPending}, {flipConfirmationFile, abortExpectationPending},
		{abortExpectationFile, abortExpectationPending}, {flipConfirmationFile, flipConfirmationPending},
		{abortExpectationFile, decisionPending}, {flipConfirmationFile, decisionPending},
	} {
		t.Run(entries[0], func(t *testing.T) {
			ctx := t.Context()
			dir, v, w, x := abortFixture(t)
			reserved := reservationWant(t, dir, v, w)
			files := map[string][]byte{flipReservationFile: reserved}
			for _, name := range entries {
				var raw []byte // even an empty pending entry blocks both choices
				switch name {
				case abortExpectationFile:
					raw = abortWant(t, v, reserved, x, w.FlipMS)
				case flipConfirmationFile:
					raw = confirmationWant(t, v, reserved, w)
				}
				if err := os.WriteFile(filepath.Join(dir, name), raw, 0600); err != nil {
					t.Fatal(err)
				}
				files[name] = raw
			}
			rejectAbort(t, ctx, dir, v, w, x, w.FlipMS)
			rejectConfirmation(t, ctx, dir, v, w)
			rejectReservation(t, ctx, dir, v, w)
			if got, err := os.ReadDir(dir); err != nil || len(got) != len(files) {
				t.Fatal("unexpected files after conflict")
			}
			for name, raw := range files {
				if !bytes.Equal(raw, preparedBytes(t, dir, name)) {
					t.Fatal("conflicting evidence changed")
				}
			}
		})
	}
}

func TestFlipConfirmationInterrupted(t *testing.T) {
	for _, name := range []string{flipConfirmationPending, flipConfirmationFile} {
		t.Run(name, func(t *testing.T) {
			dir, v, w, x := abortFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			at := reservationCancel{ctx, cancel, filepath.Join(dir, name)}
			if WriteFlipConfirmation(at, dir, v, w) != context.Canceled || ctx.Err() != context.Canceled {
				t.Fatal("expected cancellation at forward boundary")
			}
			want := confirmationWant(t, v, reservationWant(t, dir, v, w), w)
			if !bytes.Equal(want, preparedBytes(t, dir, name)) {
				t.Fatal("unexpected interrupted evidence")
			}
			rejectAbort(t, t.Context(), dir, v, w, x, w.FlipMS)
			checkIntentFiles(t, dir, name, flipReservationFile)
			if name == flipConfirmationFile {
				if CheckFlipConfirmation(t.Context(), dir, v, w) != nil || WriteFlipConfirmation(t.Context(), dir, v, w) != errFlipConfirmation {
					t.Fatal("lost reply allowed replacement or prevented inspection")
				}
				return
			}
			rejectConfirmation(t, t.Context(), dir, v, w)
			if err := os.Link(at.path, filepath.Join(dir, flipConfirmationFile)); err != nil {
				t.Fatal(err)
			}
			rejectConfirmation(t, t.Context(), dir, v, w)
			rejectAbort(t, t.Context(), dir, v, w, x, w.FlipMS)
			checkIntentFiles(t, dir, flipConfirmationPending, flipConfirmationFile, flipReservationFile)
		})
	}
}

// Hold a real writer at a filesystem boundary without timing or production hooks.
type decisionPause struct {
	context.Context
	path             string
	reached, proceed chan struct{}
	paused           bool
}

func (c *decisionPause) Err() error {
	if !c.paused {
		if _, err := os.Lstat(c.path); err == nil {
			c.paused = true
			close(c.reached)
			<-c.proceed
		}
	}
	return c.Context.Err()
}

func TestFlipConfirmationDuringPublication(t *testing.T) {
	for _, pause := range []string{abortExpectationPending, flipConfirmationPending, abortExpectationFile, flipConfirmationFile} {
		t.Run(pause, func(t *testing.T) {
			ctx := t.Context()
			dir, v, w, x := abortFixture(t)
			forward := pause == flipConfirmationPending || pause == flipConfirmationFile
			at := &decisionPause{Context: ctx, path: filepath.Join(dir, pause), reached: make(chan struct{}), proceed: make(chan struct{})}
			done := make(chan error, 1)
			go func() {
				if forward {
					done <- WriteFlipConfirmation(at, dir, v, w)
				} else {
					done <- WriteAbortExpectation(at, dir, v, w, x, w.FlipMS)
				}
			}()
			select {
			case <-done:
				t.Fatal("writer missed pause boundary")
			case <-at.reached:
			}
			func() {
				defer close(at.proceed)
				if _, err := os.Lstat(filepath.Join(dir, decisionPending)); err != nil {
					t.Error("shared decision claim missing")
				}
				if CheckFlipConfirmation(ctx, dir, v, w) != errFlipConfirmation || CheckAbortExpectation(ctx, dir, v, w, x, w.FlipMS) != errAbortExpectation ||
					WriteFlipConfirmation(ctx, dir, v, w) != errFlipConfirmation || WriteAbortExpectation(ctx, dir, v, w, x, w.FlipMS) != errAbortExpectation {
					t.Error("a competing operation passed an in-flight decision")
				}
			}()
			if err := <-done; err != nil || (CheckFlipConfirmation(ctx, dir, v, w) == nil) != forward || (CheckAbortExpectation(ctx, dir, v, w, x, w.FlipMS) == nil) == forward {
				t.Fatal("winner did not remain the only readable decision")
			}
		})
	}
}

func TestFlipConfirmationBeforeLink(t *testing.T) {
	for _, conflict := range []string{"reservation lost", "opposite final", "opposite pending", "claim swapped"} {
		t.Run(conflict, func(t *testing.T) {
			ctx := t.Context()
			dir, v, w, x := abortFixture(t)
			reserved := reservationWant(t, dir, v, w)
			staged := confirmationWant(t, v, reserved, w)
			at := &decisionPause{Context: ctx, path: filepath.Join(dir, flipConfirmationPending), reached: make(chan struct{}), proceed: make(chan struct{})}
			done := make(chan error, 1)
			go func() { done <- WriteFlipConfirmation(at, dir, v, w) }()
			select {
			case <-done:
				t.Fatal("writer missed staged readback")
			case <-at.reached:
			}
			var err error
			switch conflict {
			case "reservation lost":
				err = os.Rename(filepath.Join(dir, flipReservationFile), filepath.Join(dir, "saved"))
			case "opposite final":
				err = os.WriteFile(filepath.Join(dir, abortExpectationFile), abortWant(t, v, reserved, x, w.FlipMS), 0600)
			case "opposite pending":
				err = os.WriteFile(filepath.Join(dir, abortExpectationPending), nil, 0600)
			case "claim swapped":
				path := filepath.Join(dir, decisionPending)
				err = os.Rename(path, filepath.Join(dir, "saved"))
				if err == nil {
					err = os.WriteFile(path, nil, 0600)
				}
			}
			close(at.proceed)
			if got := <-done; err != nil || got != errFlipConfirmation {
				t.Fatal("failed to introduce or detect coordinator drift")
			}
			rejectAbort(t, ctx, dir, v, w, x, w.FlipMS)
			rejectConfirmation(t, ctx, dir, v, w)
			if _, err := os.Lstat(filepath.Join(dir, flipConfirmationFile)); !os.IsNotExist(err) || !bytes.Equal(staged, preparedBytes(t, dir, flipConfirmationPending)) {
				t.Fatal("published or repaired disputed stage")
			}
			if conflict == "claim swapped" {
				if _, err := os.Lstat(filepath.Join(dir, decisionPending)); err != nil {
					t.Fatal("removed another writer's claim")
				}
			}
		})
	}
}

func TestFlipConfirmationConcurrent(t *testing.T) {
	for _, mode := range []string{"forward only", "both branches"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			dir, v, w, x := abortFixture(t)
			type result struct {
				forward bool
				err     error
			}
			const writers = 8
			start, done := make(chan struct{}), make(chan result, writers)
			for n := range writers {
				go func() {
					<-start
					if mode == "forward only" || n%2 == 0 {
						done <- result{true, WriteFlipConfirmation(ctx, dir, v, w)}
					} else {
						done <- result{false, WriteAbortExpectation(ctx, dir, v, w, x, w.FlipMS)}
					}
				}()
			}
			close(start)
			winners, forward := 0, false
			for range writers {
				r := <-done
				if r.err == nil {
					winners++
					forward = r.forward
				} else if r.forward && r.err != errFlipConfirmation || !r.forward && r.err != errAbortExpectation {
					t.Error("unexpected competing writer failure")
				}
			}
			if winners != 1 || CheckFlipReservation(ctx, dir, v, w) != nil {
				t.Fatal("expected one winner and an intact predecessor")
			}
			if forward {
				checkIntentFiles(t, dir, flipConfirmationFile, flipReservationFile)
				if CheckFlipConfirmation(ctx, dir, v, w) != nil || CheckAbortExpectation(ctx, dir, v, w, x, w.FlipMS) != errAbortExpectation {
					t.Fatal("wrong forward winner")
				}
			} else {
				checkIntentFiles(t, dir, abortExpectationFile, flipReservationFile)
				if CheckAbortExpectation(ctx, dir, v, w, x, w.FlipMS) != nil || CheckFlipConfirmation(ctx, dir, v, w) != errFlipConfirmation {
					t.Fatal("wrong abort winner")
				}
			}
		})
	}
}
