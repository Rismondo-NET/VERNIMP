package splitrecovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
)

func TestAbortExpectationInterrupted(t *testing.T) {
	for _, name := range []string{abortExpectationPending, abortExpectationFile} {
		t.Run(name, func(t *testing.T) {
			dir, v, w, x := abortFixture(t)
			ms := w.FlipMS
			reserved := reservationWant(t, dir, v, w)
			want := abortWant(t, v, reserved, x, ms)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			at := reservationCancel{ctx, cancel, filepath.Join(dir, name)}
			if WriteAbortExpectation(at, dir, v, w, x, ms) != context.Canceled || ctx.Err() != context.Canceled {
				t.Fatal("expected cancellation at publication boundary")
			}
			checkIntentFiles(t, dir, name, flipReservationFile)
			if !bytes.Equal(want, preparedBytes(t, dir, name)) || !bytes.Equal(reserved, preparedBytes(t, dir, flipReservationFile)) {
				t.Fatal("unexpected interrupted state")
			}
			if name == abortExpectationFile {
				// A lost reply can leave a complete expectation without a commit.
				if CheckAbortExpectation(t.Context(), dir, v, w, x, ms) != nil || WriteAbortExpectation(t.Context(), dir, v, w, x, ms) != errAbortExpectation {
					t.Fatal("lost reply allowed replacement or prevented inspection")
				}
				return
			}
			rejectAbort(t, t.Context(), dir, v, w, x, ms)
			checkIntentFiles(t, dir, abortExpectationPending, flipReservationFile)
			// Model a crash between link and cleanup. Even this authentic final
			// file cannot resolve an unfinished publication on its own.
			if err := os.Link(at.path, filepath.Join(dir, abortExpectationFile)); err != nil {
				t.Fatal(err)
			}
			rejectAbort(t, t.Context(), dir, v, w, x, ms)
			checkIntentFiles(t, dir, abortExpectationPending, abortExpectationFile, flipReservationFile)
			if !bytes.Equal(want, preparedBytes(t, dir, name)) || !bytes.Equal(want, preparedBytes(t, dir, abortExpectationFile)) {
				t.Fatal("interrupted abort was repaired or overwritten")
			}
		})
	}
}

func TestAbortExpectationDisputedFiles(t *testing.T) {
	for _, mode := range []string{"reservation pending", "reservation tag", "empty stage", "directory", "tag", "different purpose", "noncanonical", "body only", "oversize"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			dir, v, w, x := abortFixture(t)
			ms := w.FlipMS
			reserved := reservationWant(t, dir, v, w)
			name := abortExpectationFile
			raw := abortWant(t, v, reserved, x, ms)
			body := bytes.Clone(raw[:len(raw)-sha256.Size])
			switch mode {
			case "reservation pending", "reservation tag":
				if mode == "reservation pending" {
					if err := os.Link(filepath.Join(dir, flipReservationFile), filepath.Join(dir, flipReservationPending)); err != nil {
						t.Fatal(err)
					}
				} else {
					reserved[len(reserved)-1] ^= 1
					if err := os.WriteFile(filepath.Join(dir, flipReservationFile), reserved, 0600); err != nil {
						t.Fatal(err)
					}
					// Even an authenticated expectation over these exact corrupted
					// bytes cannot substitute for checking the predecessor MAC.
					raw = abortWant(t, v, reserved, x, ms)
				}
				rejectAbort(t, ctx, dir, v, w, x, ms)
				if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
					t.Fatal("published without a verified reservation")
				}
			case "empty stage":
				name, raw = abortExpectationPending, nil
			case "directory":
				path := filepath.Join(dir, name)
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
				rejectAbort(t, ctx, dir, v, w, x, ms)
				checkIntentFiles(t, path)
				return
			case "tag":
				raw[len(raw)-1] ^= 1
			case "different purpose":
				raw = signedIntent(t, v, flipReservationPurpose, body)
			case "noncanonical":
				raw = signedIntent(t, v, abortExpectationPurpose, append(body, ' '))
			case "body only":
				raw = abortWant(t, v, reserved[:len(reserved)-sha256.Size], x, ms)
			case "oversize":
				raw = make([]byte, maxEvidenceSize+1)
			}
			if err := os.WriteFile(filepath.Join(dir, name), raw, 0600); err != nil {
				t.Fatal(err)
			}
			rejectAbort(t, ctx, dir, v, w, x, ms)
			if mode == "reservation pending" {
				checkIntentFiles(t, dir, flipReservationPending, name, flipReservationFile)
			} else {
				checkIntentFiles(t, dir, name, flipReservationFile)
			}
			if !bytes.Equal(raw, preparedBytes(t, dir, name)) || !bytes.Equal(reserved, preparedBytes(t, dir, flipReservationFile)) {
				t.Fatal("disputed files changed")
			}
		})
	}
}

// Move the synthetic predecessor after the stage exists, before the final
// readback. This exercises the second verification without a production hook.
type abortReservationDrift struct {
	context.Context
	dir string
}

func (c *abortReservationDrift) Err() error {
	if _, err := os.Lstat(filepath.Join(c.dir, abortExpectationPending)); err == nil {
		_ = os.Rename(filepath.Join(c.dir, flipReservationFile), filepath.Join(c.dir, "displaced"))
	}
	return c.Context.Err()
}

func TestAbortExpectationReservationDrift(t *testing.T) {
	dir, v, w, x := abortFixture(t)
	ctx := &abortReservationDrift{Context: t.Context(), dir: dir}
	if WriteAbortExpectation(ctx, dir, v, w, x, w.FlipMS) != errAbortExpectation {
		t.Fatal("writer did not detect reservation loss during publication")
	}
	rejectAbort(t, t.Context(), dir, v, w, x, w.FlipMS)
	if !bytes.Equal(preparedBytes(t, dir, "displaced"), reservationWant(t, dir, v, w)) {
		t.Fatal("displaced reservation changed")
	}
}

func TestAbortExpectationConcurrent(t *testing.T) {
	ctx := t.Context()
	dir, v, w, x := abortFixture(t)
	type result struct {
		ms  int64
		err error
	}
	start, done := make(chan struct{}), make(chan result, 2)
	for _, ms := range []int64{w.FlipMS, w.FlipMS + 1} {
		go func() {
			<-start
			done <- result{ms, WriteAbortExpectation(ctx, dir, v, w, x, ms)}
		}()
	}
	close(start)
	winner, loser := <-done, <-done
	if winner.err != nil {
		winner, loser = loser, winner
	}
	if winner.err != nil || loser.err != errAbortExpectation || CheckAbortExpectation(ctx, dir, v, w, x, winner.ms) != nil ||
		CheckAbortExpectation(ctx, dir, v, w, x, loser.ms) != errAbortExpectation {
		t.Fatal("expected one immutable abort expectation")
	}
	checkIntentFiles(t, dir, abortExpectationFile, flipReservationFile)
}
