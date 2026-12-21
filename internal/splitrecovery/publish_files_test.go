package splitrecovery

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestPublishPredecessors(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := publishFixture{confirmedCompact(t), [32]byte{1}, [32]byte{2}}
	f.rejectPublish(t, ctx)
	if err := f.reserve(ctx); err != nil {
		t.Fatal(err)
	}
	f.rejectPublish(t, ctx)
	checkIntentFiles(t, f.dir, compactReservationFile, flipConfirmationFile, flipReservationFile)
	for _, name := range []string{decisionPending, abortExpectationFile, abortExpectationPending, flipReservationPending,
		flipConfirmationPending, compactReservationPending, compactReceiptPending, publishReservationPending, publishReceiptPending} {
		t.Run(name, func(t *testing.T) {
			f := readyPublish(t)
			if f.claim(ctx) != nil || f.record(ctx) != nil {
				t.Fatal("missing synthetic publication")
			}
			if err := os.WriteFile(filepath.Join(f.dir, name), nil, 0600); err != nil {
				t.Fatal(err)
			}
			f.rejectPublish(t, ctx)
			f.reject(t, ctx)
			rejectConfirmation(t, ctx, f.dir, f.v, f.w)
			if st, err := os.Lstat(filepath.Join(f.dir, name)); err != nil || st.Size() != 0 {
				t.Fatal("disputed record changed")
			}
		})
	}
}

func TestPublishNoReconstruction(t *testing.T) {
	for _, name := range []string{publishReservationPending, publishReservationFile, publishReceiptPending, publishReceiptFile} {
		t.Run(name, func(t *testing.T) {
			ctx, f := t.Context(), readyPublish(t)
			r, c := f.publishWant(t)
			raw := r
			if name == publishReceiptPending || name == publishReceiptFile {
				raw = c
			} else if err := os.Rename(filepath.Join(f.dir, compactReceiptFile), filepath.Join(f.dir, "saved-compact")); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(f.dir, name), raw, 0600); err != nil {
				t.Fatal(err)
			}
			f.rejectPublish(t, ctx)
			if name == publishReceiptPending || name == publishReceiptFile {
				if err := os.Rename(filepath.Join(f.dir, compactReceiptFile), filepath.Join(f.dir, "saved-compact")); err != nil {
					t.Fatal(err)
				}
			}
			f.reject(t, ctx)
			for _, earlier := range []string{compactReservationFile, flipConfirmationFile, flipReservationFile} {
				if err := os.Rename(filepath.Join(f.dir, earlier), filepath.Join(f.dir, "saved-"+earlier)); err != nil {
					t.Fatal(err)
				}
				f.reject(t, ctx)
				rejectConfirmation(t, ctx, f.dir, f.v, f.w)
				rejectReservation(t, ctx, f.dir, f.v, f.w)
			}
			if !bytes.Equal(raw, preparedBytes(t, f.dir, name)) {
				t.Fatal("orphan publication changed")
			}
		})
	}
}

func TestPublishDisputed(t *testing.T) {
	t.Parallel()
	for _, name := range []string{compactReceiptFile, publishReservationFile, publishReceiptFile} {
		for _, fault := range []string{"tag", "wrong purpose", "noncanonical", "other pair", "truncated", "oversized", "directory"} {
			t.Run(name+"/"+fault, func(t *testing.T) {
				ctx, f := t.Context(), readyPublish(t)
				other := f
				other.qMain[0] ^= 1
				r, c := f.publishWant(t)
				otherR, otherC := other.publishWant(t)
				path := filepath.Join(f.dir, name)
				raw, alternate, purpose := r, otherR, publishReservationPurpose
				switch name {
				case compactReceiptFile:
					if err := os.Rename(path, filepath.Join(f.dir, "saved")); err != nil {
						t.Fatal(err)
					}
					other.main[0] ^= 1
					_, raw = f.want(t)
					_, alternate = other.want(t)
					purpose = compactReceiptPurpose
				case publishReceiptFile:
					if err := f.claim(ctx); err != nil {
						t.Fatal(err)
					}
					raw, alternate, purpose = c, otherC, publishReceiptPurpose
				}
				body := raw[:len(raw)-32]
				switch fault {
				case "tag":
					raw[len(raw)-1] ^= 1
				case "wrong purpose":
					raw = signedIntent(t, f.v, flipConfirmationPurpose, body)
				case "noncanonical":
					raw = signedIntent(t, f.v, purpose, append(body, ' '))
				case "other pair":
					raw = alternate
				case "truncated":
					raw = raw[:32]
				case "oversized":
					raw = make([]byte, maxEvidenceSize+1)
				case "directory":
					if err := os.Mkdir(path, 0700); err != nil {
						t.Fatal(err)
					}
				}
				if fault != "directory" {
					if err := os.WriteFile(path, raw, 0600); err != nil {
						t.Fatal(err)
					}
				}
				if name == publishReceiptFile {
					if f.recorded(ctx) != errPublishReceipt || f.record(ctx) != errPublishReceipt || f.claim(ctx) != errPublishReservation {
						t.Fatal("disputed receipt accepted or replaced")
					}
				} else {
					f.rejectPublish(t, ctx)
				}
				if fault != "directory" && !bytes.Equal(raw, preparedBytes(t, f.dir, name)) {
					t.Fatal("disputed file changed")
				}
			})
		}
	}
}

func TestPublishInterrupted(t *testing.T) {
	for _, name := range []string{publishReservationPending, publishReservationFile, publishReceiptPending, publishReceiptFile} {
		t.Run(name, func(t *testing.T) {
			ctx, f := t.Context(), readyPublish(t)
			r, c := f.publishWant(t)
			write, read, final, want, refusal := f.claim, f.claimed, publishReservationFile, r, errPublishReservation
			if name == publishReceiptPending || name == publishReceiptFile {
				if err := f.claim(ctx); err != nil {
					t.Fatal(err)
				}
				write, read, final, want, refusal = f.record, f.recorded, publishReceiptFile, c, errPublishReceipt
			}
			child, cancel := context.WithCancel(ctx)
			defer cancel()
			at := reservationCancel{child, cancel, filepath.Join(f.dir, name)}
			if write(at) != context.Canceled || !bytes.Equal(want, preparedBytes(t, f.dir, name)) {
				t.Fatal("unexpected interruption or lost publication evidence")
			}
			if _, err := os.Lstat(filepath.Join(f.dir, decisionPending)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("claim not released after cancellation")
			}
			if name == final {
				if read(ctx) != nil || write(ctx) != refusal || f.claim(ctx) != errPublishReservation {
					t.Fatal("lost reply prevented inspection or allowed replay")
				}
				return
			}
			f.rejectPublish(t, ctx)
			if err := os.Link(at.path, filepath.Join(f.dir, final)); err != nil {
				t.Fatal(err)
			}
			f.rejectPublish(t, ctx)
			if !bytes.Equal(want, preparedBytes(t, f.dir, name)) || !bytes.Equal(want, preparedBytes(t, f.dir, final)) {
				t.Fatal("abandoned stage or linked final changed")
			}
		})
	}
}
