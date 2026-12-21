package splitrecovery

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestPublishConcurrent(t *testing.T) {
	ctx, f := t.Context(), readyPublish(t)
	const writers = 8
	type result struct {
		candidate publishFixture
		err       error
	}
	for _, receipt := range []bool{false, true} {
		start := make(chan struct{})
		done := make(chan result, writers)
		for i := range writers {
			candidate := f
			write := candidate.record
			if !receipt {
				candidate.qMain[0] ^= byte(i)
				write = candidate.claim
			}
			go func() {
				<-start
				done <- result{candidate, write(ctx)}
			}()
		}
		close(start)
		refusal := errPublishReservation
		if receipt {
			refusal = errPublishReceipt
		}
		winners := 0
		for range writers {
			switch got := <-done; got.err {
			case nil:
				winners++
				f = got.candidate
			case refusal:
			default:
				t.Error("unexpected contender error")
			}
		}
		if winners != 1 || f.claimed(ctx) != nil || f.claim(ctx) != errPublishReservation || (f.recorded(ctx) == nil) != receipt {
			t.Fatalf("expected one stable winner, got %d or mismatched chain", winners)
		}
	}
	for i := 1; i < writers; i++ {
		other := f
		other.qMain[0] ^= byte(i)
		other.rejectPublish(t, ctx)
	}
	if f.record(ctx) != errPublishReceipt || f.recorded(ctx) != nil {
		t.Fatal("published result not immutable")
	}
}

func TestPublishDuringPublication(t *testing.T) {
	t.Parallel()
	for _, name := range []string{publishReservationPending, publishReservationFile, publishReceiptPending, publishReceiptFile} {
		receipt := name == publishReceiptPending || name == publishReceiptFile
		faults := []string{"none", "predecessor lost"}
		if !receipt {
			faults = append(faults, "premature receipt")
		}
		for _, fault := range faults {
			t.Run(name+"/"+fault, func(t *testing.T) {
				ctx, f := t.Context(), readyPublish(t)
				write, read, final, predecessor, refusal := f.claim, f.claimed, publishReservationFile, compactReceiptFile, errPublishReservation
				if receipt {
					if err := f.claim(ctx); err != nil {
						t.Fatal(err)
					}
					write, read, final, predecessor, refusal = f.record, f.recorded, publishReceiptFile, publishReservationFile, errPublishReceipt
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
					f.rejectPublish(t, ctx)
					f.reject(t, ctx)
					switch fault {
					case "predecessor lost":
						if err := os.Rename(filepath.Join(f.dir, predecessor), filepath.Join(f.dir, "saved")); err != nil {
							t.Fatal(err)
						}
					case "premature receipt":
						_, raw := f.publishWant(t)
						if err := os.WriteFile(filepath.Join(f.dir, publishReceiptFile), raw, 0600); err != nil {
							t.Fatal(err)
						}
					}
				}()
				err := <-done
				if fault == "none" {
					if err != nil || read(ctx) != nil || write(ctx) != refusal {
						t.Fatal("winner not uniquely successful")
					}
					return
				}
				if err != refusal || write(ctx) != refusal {
					t.Fatal("disputed publication granted an effect")
				}
				if _, err := os.Lstat(at.path); err != nil {
					t.Fatal("interrupted evidence removed")
				}
				if _, err := os.Lstat(filepath.Join(f.dir, final)); name != final && !errors.Is(err, os.ErrNotExist) {
					t.Fatal("linked despite disputed stage")
				}
			})
		}
	}
}
