package splitrecovery

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCompactConcurrent(t *testing.T) {
	ctx, f := t.Context(), confirmedCompact(t)
	const writers = 8
	type result struct {
		id  int
		err error
	}
	winner := -1
	for _, receipt := range []bool{false, true} {
		start := make(chan struct{})
		done := make(chan result, writers)
		for i := range writers {
			candidate := f
			candidate.main[0] ^= byte(i)
			go func() {
				<-start
				if receipt {
					done <- result{i, candidate.finish(ctx)}
				} else {
					done <- result{i, candidate.reserve(ctx)}
				}
			}()
		}
		close(start)
		refusal := errCompactReservation
		if receipt {
			refusal = errCompactReceipt
		}
		winners := 0
		for range writers {
			switch got := <-done; got.err {
			case nil:
				winner = got.id
				winners++
			case refusal:
			default:
				t.Error("unexpected contention result")
			}
		}
		if winners != 1 || f.reserved(ctx) != nil || f.reserve(ctx) != errCompactReservation {
			t.Fatalf("expected one winner, got %d or reservation not stable", winners)
		}
	}
	for i := range writers {
		candidate := f
		candidate.main[0] ^= byte(i)
		if (candidate.finished(ctx) == nil) != (i == winner) || candidate.finish(ctx) != errCompactReceipt {
			t.Fatal("receipt does not uniquely match its winning writer")
		}
	}
	checkIntentFiles(t, f.dir, compactReceiptFile, compactReservationFile, flipConfirmationFile, flipReservationFile)
}

func TestCompactPrematureReceipt(t *testing.T) {
	for _, name := range []string{compactReservationPending, compactReservationFile} {
		t.Run(name, func(t *testing.T) {
			f := confirmedCompact(t)
			_, receipt := f.want(t)
			at := &decisionPause{Context: t.Context(), path: filepath.Join(f.dir, name), reached: make(chan struct{}), proceed: make(chan struct{})}
			done := make(chan error, 1)
			go func() { done <- f.reserve(at) }()
			select {
			case <-done:
				t.Fatal("writer missed reservation boundary")
			case <-at.reached:
			}
			err := os.WriteFile(filepath.Join(f.dir, compactReceiptFile), receipt, 0600)
			close(at.proceed)
			if result := <-done; err != nil || result != errCompactReservation || f.reserve(t.Context()) != errCompactReservation {
				t.Fatal("premature receipt did not block the effect")
			}
			if _, err := os.Lstat(filepath.Join(f.dir, compactReservationFile)); name == compactReservationPending && !errors.Is(err, os.ErrNotExist) {
				t.Fatal("recreated a reservation beneath an existing receipt")
			}
		})
	}
}

func TestCompactDuringPublication(t *testing.T) {
	for _, name := range []string{compactReservationPending, compactReceiptPending, compactReservationFile, compactReceiptFile} {
		for _, drift := range []bool{false, true} {
			t.Run(name, func(t *testing.T) {
				ctx, f := t.Context(), confirmedCompact(t)
				write, read, final, predecessor, refusal := f.reserve, f.reserved, compactReservationFile, flipConfirmationFile, errCompactReservation
				if name == compactReceiptPending || name == compactReceiptFile {
					if err := f.reserve(ctx); err != nil {
						t.Fatal(err)
					}
					write, read, final, predecessor, refusal = f.finish, f.finished, compactReceiptFile, compactReservationFile, errCompactReceipt
				}
				at := &decisionPause{Context: ctx, path: filepath.Join(f.dir, name), reached: make(chan struct{}), proceed: make(chan struct{})}
				done := make(chan error, 1)
				go func() { done <- write(at) }()
				select {
				case <-done:
					t.Fatal("writer missed publication boundary")
				case <-at.reached:
				}
				func() {
					defer close(at.proceed)
					f.reject(t, ctx)
					if drift {
						if err := os.Rename(filepath.Join(f.dir, predecessor), filepath.Join(f.dir, "saved")); err != nil {
							t.Fatal(err)
						}
					}
				}()
				err := <-done
				if !drift {
					if err != nil || read(ctx) != nil || write(ctx) != refusal {
						t.Fatal("winner not uniquely successful")
					}
					return
				}
				if err != refusal || read(ctx) != refusal {
					t.Fatal("missing predecessor did not block publication result")
				}
				if _, err := os.Lstat(at.path); err != nil {
					t.Fatal("interrupted evidence removed")
				}
				if _, err := os.Lstat(filepath.Join(f.dir, final)); name != final && !errors.Is(err, os.ErrNotExist) {
					t.Fatal("linked after predecessor loss")
				}
			})
		}
	}
}
