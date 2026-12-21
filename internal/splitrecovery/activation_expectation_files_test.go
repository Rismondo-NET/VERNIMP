package splitrecovery

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestActivationExpectationDisputed(t *testing.T) {
	t.Parallel()
	for _, fault := range []string{"tag", "purpose", "noncanonical", "receipt without tag", "oversize", "directory", "altered publication", "different publication", "abort", "pending receipt", "claim"} {
		t.Run(fault, func(t *testing.T) {
			ctx, f := t.Context(), publishedActivation(t)
			_, receipt := f.publishWant(t)
			raw := f.expectedBytes(t, receipt)
			body := raw[:len(raw)-32]
			name := activationExpectationFile
			switch fault {
			case "tag":
				raw[len(raw)-1] ^= 1
			case "purpose":
				raw = signedIntent(t, f.v, publishReceiptPurpose, body)
			case "noncanonical":
				raw = signedIntent(t, f.v, activationExpectationPurpose, append(body, ' '))
			case "receipt without tag":
				raw = f.expectedBytes(t, receipt[:len(receipt)-32])
			case "oversize":
				raw = make([]byte, maxEvidenceSize+1)
			case "directory":
				if err := os.Mkdir(filepath.Join(f.dir, name), 0700); err != nil {
					t.Fatal(err)
				}
			case "altered publication", "different publication":
				name = publishReceiptFile
				if err := os.Rename(filepath.Join(f.dir, name), filepath.Join(f.dir, "saved")); err != nil {
					t.Fatal(err)
				}
				if fault == "altered publication" {
					raw = bytes.Clone(receipt)
					raw[len(raw)-1] ^= 1
				} else {
					other := f
					other.qMain[0] ^= 1
					_, raw = other.publishWant(t)
				}
			case "abort":
				name, raw = abortExpectationFile, nil
			case "pending receipt":
				name, raw = publishReceiptPending, receipt
			case "claim":
				name, raw = decisionPending, nil
			}
			if fault != "directory" {
				if err := os.WriteFile(filepath.Join(f.dir, name), raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			f.rejectActivation(t, ctx)
			if fault != "directory" && !bytes.Equal(raw, preparedBytes(t, f.dir, name)) {
				t.Fatal("disputed entry modified")
			}
			if name != activationExpectationFile {
				checkNoActivation(t, f.dir)
				// A matching signed target cannot make an unverified receipt valid.
				if err := os.WriteFile(filepath.Join(f.dir, activationExpectationFile), f.expectedBytes(t, receipt), 0600); err != nil {
					t.Fatal(err)
				}
				f.rejectActivation(t, ctx)
			}
		})
	}
}

func checkNoActivation(t *testing.T, dir string) {
	t.Helper()
	if _, err := os.Lstat(filepath.Join(dir, activationExpectationFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unexpected final activation expectation")
	}
}

func TestActivationExpectationInterrupted(t *testing.T) {
	for _, name := range []string{activationExpectationPending, activationExpectationFile} {
		t.Run(name, func(t *testing.T) {
			ctx, f := t.Context(), publishedActivation(t)
			_, receipt := f.publishWant(t)
			want := f.expectedBytes(t, receipt)
			child, cancel := context.WithCancel(ctx)
			defer cancel()
			at := reservationCancel{child, cancel, filepath.Join(f.dir, name)}
			if f.write(at) != context.Canceled || !bytes.Equal(want, preparedBytes(t, f.dir, name)) {
				t.Fatal("unexpected interrupted activation evidence")
			}
			if _, err := os.Lstat(filepath.Join(f.dir, decisionPending)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("claim not released after cancellation")
			}
			if name == activationExpectationFile {
				if f.check(ctx) != nil || f.write(ctx) != errActivationExpectation {
					t.Fatal("lost reply prevented inspection or allowed replay")
				}
			} else {
				checkNoActivation(t, f.dir)
				f.rejectActivation(t, ctx)
				f.rejectPublish(t, ctx)
				if err := os.Link(at.path, filepath.Join(f.dir, activationExpectationFile)); err != nil {
					t.Fatal(err)
				}
				f.rejectActivation(t, ctx)
				f.rejectPublish(t, ctx)
			}
			if err := os.Rename(filepath.Join(f.dir, publishReceiptFile), filepath.Join(f.dir, "saved")); err != nil {
				t.Fatal(err)
			}
			f.rejectActivation(t, ctx)
			f.rejectPublish(t, ctx)
			if _, err := os.Lstat(filepath.Join(f.dir, publishReceiptFile)); !errors.Is(err, os.ErrNotExist) || !bytes.Equal(want, preparedBytes(t, f.dir, name)) {
				t.Fatal("reconstructed a predecessor or disturbed interrupted evidence")
			}
		})
	}
}

func TestActivationExpectationDuringPublication(t *testing.T) {
	for _, name := range []string{activationExpectationPending, activationExpectationFile} {
		t.Run(name, func(t *testing.T) {
			ctx, f := t.Context(), publishedActivation(t)
			at := &decisionPause{Context: ctx, path: filepath.Join(f.dir, name), reached: make(chan struct{}), proceed: make(chan struct{})}
			done := make(chan error, 1)
			go func() { done <- f.write(at) }()
			select {
			case <-done:
				t.Fatal("writer missed activation publication boundary")
			case <-at.reached:
			}
			func() {
				defer close(at.proceed)
				f.rejectActivation(t, ctx)
				f.rejectPublish(t, ctx)
				// Replace with a valid MAC for a different published Q pair.
				other := f
				other.qAnchor[0] ^= 1
				_, raw := other.publishWant(t)
				path := filepath.Join(f.dir, publishReceiptFile)
				if err := os.Rename(path, filepath.Join(f.dir, "saved")); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, raw, 0600); err != nil {
					t.Fatal(err)
				}
			}()
			if err := <-done; err != errActivationExpectation {
				t.Fatal("accepted receipt substitution during publication")
			}
			if name == activationExpectationPending {
				checkNoActivation(t, f.dir)
			}
			f.rejectActivation(t, ctx)
			if _, err := os.Lstat(at.path); err != nil {
				t.Fatal("lost interrupted evidence")
			}
		})
	}
}

func TestActivationExpectationConcurrent(t *testing.T) {
	ctx, f := t.Context(), publishedActivation(t)
	const writers = 8
	type result struct {
		id  int
		err error
	}
	start, done := make(chan struct{}), make(chan result, writers)
	for i := range writers {
		candidate := f
		candidate.ms += int64(i)
		go func() {
			<-start
			done <- result{i, candidate.write(ctx)}
		}()
	}
	close(start)
	winner := -1
	for range writers {
		switch got := <-done; got.err {
		case nil:
			if winner != -1 {
				t.Error("more than one activation writer won")
			}
			winner = got.id
		case errActivationExpectation:
		default:
			t.Error("unexpected activation writer failure")
		}
	}
	if winner == -1 || f.recorded(ctx) != nil {
		t.Fatal("missing winner or changed publication")
	}
	for i := range writers {
		candidate := f
		candidate.ms += int64(i)
		if (candidate.check(ctx) == nil) != (i == winner) || candidate.write(ctx) != errActivationExpectation {
			t.Fatal("activation record does not uniquely match its winning writer")
		}
	}
}
