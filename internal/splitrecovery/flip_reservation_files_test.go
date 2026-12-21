package splitrecovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
)

func TestFlipReservationDisputedFile(t *testing.T) {
	v, w := intentVault(t, 1), testFlip(t)
	for _, mode := range []string{"short", "oversize", "tag", "trailing", "duplicate", "other format", "old witness", "key version", "witness purpose", "directory"} {
		t.Run(mode, func(t *testing.T) {
			dir := reservationDir(t)
			path := filepath.Join(dir, flipReservationFile)
			if mode == "directory" {
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
				rejectReservation(t, t.Context(), dir, v, w)
				checkIntentFiles(t, path)
				return
			}
			raw := reservationWant(t, dir, v, w)
			body := bytes.Clone(raw[:len(raw)-sha256.Size])
			switch mode {
			case "short":
				raw = raw[:sha256.Size]
			case "oversize":
				raw = make([]byte, maxEvidenceSize+1)
			case "tag":
				raw[len(raw)-1] ^= 1
			case "trailing":
				raw = signedIntent(t, v, flipReservationPurpose, append(body, ' '))
			case "duplicate":
				raw = signedIntent(t, v, flipReservationPurpose, append([]byte(`{"KeyVersion":1,`), body[1:]...))
			case "other format":
				raw = signedIntent(t, v, flipReservationPurpose, bytes.ReplaceAll(body, []byte(flipReservationFormat), []byte("other")))
			case "old witness":
				raw = signedIntent(t, v, flipReservationPurpose, bytes.ReplaceAll(body, []byte(flipFormat), []byte("offline-split-flip-v1")))
			case "key version":
				raw = signedIntent(t, v, flipReservationPurpose, bytes.ReplaceAll(body, []byte(`"KeyVersion":1`), []byte(`"KeyVersion":2`)))
			case "witness purpose":
				raw = signedIntent(t, v, flipPurpose, body)
			}
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			rejectReservation(t, t.Context(), dir, v, w)
			checkIntentFiles(t, dir, flipReservationFile)
			if !bytes.Equal(raw, preparedBytes(t, dir, flipReservationFile)) {
				t.Fatal("disputed bytes changed")
			}
		})
	}
}

// Trigger cancellation by observed filesystem state, not timing or the number
// of context calls. The caller gets no successful response at either boundary.
type reservationCancel struct {
	context.Context
	cancel context.CancelFunc
	path   string
}

func (c reservationCancel) Err() error {
	if _, err := os.Lstat(c.path); err == nil {
		c.cancel()
	}
	return c.Context.Err()
}

func TestFlipReservationInterrupted(t *testing.T) {
	v, w := intentVault(t, 1), testFlip(t)
	for _, name := range []string{flipReservationPending, flipReservationFile} {
		t.Run(name, func(t *testing.T) {
			dir := reservationDir(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			at := reservationCancel{ctx, cancel, filepath.Join(dir, name)}
			if WriteFlipReservation(at, dir, v, w) != context.Canceled || ctx.Err() != context.Canceled {
				t.Fatal("missing cancellation at publication boundary")
			}
			checkIntentFiles(t, dir, name)
			raw := reservationWant(t, dir, v, w)
			if !bytes.Equal(raw, preparedBytes(t, dir, name)) {
				t.Fatal("interrupted writer did not preserve staged or published bytes")
			}
			if name == flipReservationFile {
				// A lost response can leave a completed publication. A fresh
				// inspection may confirm its bytes, not a database commit.
				if CheckFlipReservation(t.Context(), dir, v, w) != nil || WriteFlipReservation(t.Context(), dir, v, w) != errFlipReservation {
					t.Fatal("could not reconcile published record without retry")
				}
				return
			}
			rejectReservation(t, t.Context(), dir, v, w)
			checkIntentFiles(t, dir, name)
			// An interruption after link but before stage cleanup is ambiguous.
			if err := os.Link(at.path, filepath.Join(dir, flipReservationFile)); err != nil {
				t.Fatal(err)
			}
			rejectReservation(t, t.Context(), dir, v, w)
			checkIntentFiles(t, dir, flipReservationPending, flipReservationFile)
			for _, entry := range []string{flipReservationPending, flipReservationFile} {
				if !bytes.Equal(raw, preparedBytes(t, dir, entry)) {
					t.Fatal("interrupted publication was modified")
				}
			}
		})
	}
}

func TestFlipReservationEmptyStage(t *testing.T) {
	dir, v, w := reservationDir(t), intentVault(t, 1), testFlip(t)
	path := filepath.Join(dir, flipReservationPending)
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	rejectReservation(t, t.Context(), dir, v, w)
	checkIntentFiles(t, dir, flipReservationPending)
	if after, err := os.Lstat(path); err != nil || !os.SameFile(before, after) || after.Size() != 0 {
		t.Fatal("pre-existing empty stage was not preserved")
	}
}

func TestFlipReservationConcurrent(t *testing.T) {
	ctx, dir, v := t.Context(), reservationDir(t), intentVault(t, 1)
	first := testFlip(t)
	second := first
	second.CellInventoryMAC[0] ^= 1
	type result struct {
		w   FlipWitness
		err error
	}
	start, done := make(chan struct{}), make(chan result, 2)
	for _, w := range []FlipWitness{first, second} {
		go func() {
			<-start
			done <- result{w, WriteFlipReservation(ctx, dir, v, w)}
		}()
	}
	close(start)
	winner, loser := <-done, <-done
	if winner.err != nil {
		winner, loser = loser, winner
	}
	if winner.err != nil || loser.err != errFlipReservation || CheckFlipReservation(ctx, dir, v, winner.w) != nil ||
		CheckFlipReservation(ctx, dir, v, loser.w) != errFlipReservation {
		t.Fatal("expected one exclusive publication for exactly one witness")
	}
	checkIntentFiles(t, dir, flipReservationFile)
}
