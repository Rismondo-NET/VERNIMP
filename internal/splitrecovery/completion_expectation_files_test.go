package splitrecovery

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCompletionExpectationDisputed(t *testing.T) {
	t.Parallel()
	for _, fault := range []string{"tag", "domain", "noncanonical", "activation without tag", "oversize", "directory",
		"activation tag", "other activation", "pending activation", "missing receipt", "abort", "claim"} {
		t.Run(fault, func(t *testing.T) {
			ctx, f := t.Context(), readyCompletion(t)
			_, receipt := f.publishWant(t)
			activation := f.expectedBytes(t, receipt)
			raw := f.completionBytes(t, activation)
			body := raw[:len(raw)-32]
			name := completionExpectationFile
			switch fault {
			case "tag":
				raw[len(raw)-1] ^= 1
			case "domain":
				raw = signedIntent(t, f.v, activationExpectationPurpose, body)
			case "noncanonical":
				raw = signedIntent(t, f.v, completionExpectationPurpose, append(body, ' '))
			case "activation without tag":
				raw = f.completionBytes(t, activation[:len(activation)-32])
			case "oversize":
				raw = make([]byte, maxEvidenceSize+1)
			case "directory":
				if err := os.Mkdir(filepath.Join(f.dir, name), 0700); err != nil {
					t.Fatal(err)
				}
			case "activation tag", "other activation":
				name = activationExpectationFile
				if err := os.Rename(filepath.Join(f.dir, name), filepath.Join(f.dir, "saved")); err != nil {
					t.Fatal(err)
				}
				if fault == "activation tag" {
					raw = bytes.Clone(activation)
					raw[len(raw)-1] ^= 1
				} else {
					other := f
					other.mac[0] ^= 1
					raw = other.expectedBytes(t, receipt)
				}
			case "pending activation":
				name, raw = activationExpectationPending, activation
			case "missing receipt":
				if err := os.Rename(filepath.Join(f.dir, publishReceiptFile), filepath.Join(f.dir, "saved")); err != nil {
					t.Fatal(err)
				}
				f.rejectCompletion(t, ctx)
			case "abort":
				name, raw = abortExpectationFile, nil
			case "claim":
				name, raw = decisionPending, nil
			}
			if fault != "directory" {
				if err := os.WriteFile(filepath.Join(f.dir, name), raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if name != completionExpectationFile {
				f.rejectCompletion(t, ctx)
				if _, err := os.Lstat(filepath.Join(f.dir, completionExpectationFile)); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("unexpected final completion expectation")
				}
				if err := os.WriteFile(filepath.Join(f.dir, completionExpectationFile), f.completionBytes(t, activation), 0600); err != nil {
					t.Fatal(err)
				}
			}
			f.rejectCompletion(t, ctx)
			if fault != "directory" && !bytes.Equal(raw, preparedBytes(t, f.dir, name)) {
				t.Fatal("disputed evidence modified")
			}
		})
	}
}

func TestCompletionExpectationInterrupted(t *testing.T) {
	for _, name := range []string{completionExpectationPending, completionExpectationFile} {
		t.Run(name, func(t *testing.T) {
			ctx, f := t.Context(), readyCompletion(t)
			want := f.completionBytes(t, preparedBytes(t, f.dir, activationExpectationFile))
			child, cancel := context.WithCancel(ctx)
			defer cancel()
			at := reservationCancel{child, cancel, filepath.Join(f.dir, name)}
			if f.writeCompletion(at) != context.Canceled || !bytes.Equal(want, preparedBytes(t, f.dir, name)) {
				t.Fatal("interrupted completion evidence missing or changed")
			}
			if _, err := os.Lstat(filepath.Join(f.dir, decisionPending)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("claim not released on cancellation")
			}
			if name == completionExpectationFile {
				if f.checkCompletion(ctx) != nil || f.writeCompletion(ctx) != errCompletionExpectation {
					t.Fatal("lost reply prevented inspection or allowed replay")
				}
			} else {
				f.rejectCompletion(t, ctx)
				f.rejectActivation(t, ctx)
				if err := os.Link(at.path, filepath.Join(f.dir, completionExpectationFile)); err != nil {
					t.Fatal(err)
				}
				f.rejectCompletion(t, ctx)
				f.rejectActivation(t, ctx)
			}
			if err := os.Rename(filepath.Join(f.dir, activationExpectationFile), filepath.Join(f.dir, "saved")); err != nil {
				t.Fatal(err)
			}
			f.rejectActivation(t, ctx)
			f.rejectCompletion(t, ctx)
			checkNoActivation(t, f.dir)
			if !bytes.Equal(want, preparedBytes(t, f.dir, name)) {
				t.Fatal("disturbed orphan completion evidence")
			}
		})
	}
}

func TestCompletionExpectationDuringPublication(t *testing.T) {
	for _, name := range []string{completionExpectationPending, completionExpectationFile} {
		t.Run(name, func(t *testing.T) {
			ctx, f := t.Context(), readyCompletion(t)
			at := &decisionPause{Context: ctx, path: filepath.Join(f.dir, name), reached: make(chan struct{}), proceed: make(chan struct{})}
			done := make(chan error, 1)
			go func() { done <- f.writeCompletion(at) }()
			select {
			case <-done:
				t.Fatal("writer missed completion boundary")
			case <-at.reached:
			}
			// Equally well-formed A, but a different authenticated event time.
			other := f
			other.ms++
			func() {
				defer close(at.proceed)
				f.rejectCompletion(t, ctx)
				f.rejectActivation(t, ctx)
				_, receipt := f.publishWant(t)
				path := filepath.Join(f.dir, activationExpectationFile)
				if err := os.Rename(path, filepath.Join(f.dir, "saved")); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, other.expectedBytes(t, receipt), 0600); err != nil {
					t.Fatal(err)
				}
			}()
			if err := <-done; err != errCompletionExpectation {
				t.Fatal("accepted activation substitution during completion publication")
			}
			if name == completionExpectationPending {
				if _, err := os.Lstat(filepath.Join(f.dir, completionExpectationFile)); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("linked completion after predecessor changed")
				}
			}
			f.rejectCompletion(t, ctx)
			other.rejectCompletion(t, ctx)
			if name == completionExpectationFile && other.check(ctx) != nil {
				t.Fatal("replacement A was not independently valid")
			}
			if _, err := os.Lstat(at.path); err != nil {
				t.Fatal("lost interrupted completion evidence")
			}
		})
	}
}

func TestCompletionExpectationConcurrent(t *testing.T) {
	ctx, f := t.Context(), readyCompletion(t)
	const writers = 8
	type result struct {
		id  int
		err error
	}
	start, done := make(chan struct{}), make(chan result, writers)
	for i := range writers {
		candidate := f
		candidate.completedMS += int64(i / 2)
		candidate.completedMAC[0] ^= byte(i % 2) // Each pair differs only in C inventory.
		go func() {
			<-start
			done <- result{i, candidate.writeCompletion(ctx)}
		}()
	}
	close(start)
	winner := -1
	for range writers {
		switch got := <-done; got.err {
		case nil:
			if winner != -1 {
				t.Error("multiple completion writers won")
			}
			winner = got.id
		case errCompletionExpectation:
		default:
			t.Error("unexpected completion failure")
		}
	}
	if winner == -1 || f.check(ctx) != nil {
		t.Fatal("missing completion winner or changed activation")
	}
	for i := range writers {
		candidate := f
		candidate.completedMS += int64(i / 2)
		candidate.completedMAC[0] ^= byte(i % 2) // Each pair differs only in C inventory.
		if (candidate.checkCompletion(ctx) == nil) != (i == winner) || candidate.writeCompletion(ctx) != errCompletionExpectation {
			t.Fatal("completion did not uniquely match winner or allowed replay")
		}
	}
}
