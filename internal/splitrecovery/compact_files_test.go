package splitrecovery

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCompactDisputed(t *testing.T) {
	t.Parallel()
	for _, name := range []string{compactReservationFile, compactReceiptFile} {
		for _, fault := range []string{"tag", "wrong purpose", "noncanonical", "different chain", "truncated", "oversized", "directory"} {
			t.Run(name+"/"+fault, func(t *testing.T) {
				ctx, f := t.Context(), confirmedCompact(t)
				other := f
				other.w.CellInventoryMAC[0] ^= 1
				r, c := f.want(t)
				otherR, otherC := other.want(t)
				raw, alternate, purpose := r, otherR, compactReservationPurpose
				if name == compactReceiptFile {
					if err := f.reserve(ctx); err != nil {
						t.Fatal(err)
					}
					raw, alternate, purpose = c, otherC, compactReceiptPurpose
				}
				path := filepath.Join(f.dir, name)
				body := raw[:len(raw)-32]
				switch fault {
				case "tag":
					raw[len(raw)-1] ^= 1
				case "wrong purpose":
					raw = signedIntent(t, f.v, flipConfirmationPurpose, body)
				case "noncanonical":
					raw = signedIntent(t, f.v, purpose, append(body, ' '))
				case "different chain":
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
				if f.finish(ctx) != errCompactReceipt || f.finished(ctx) != errCompactReceipt || f.reserve(ctx) != errCompactReservation ||
					name == compactReservationFile && f.reserved(ctx) != errCompactReservation {
					t.Fatal("disputed evidence accepted or repaired")
				}
				if fault != "directory" && !bytes.Equal(raw, preparedBytes(t, f.dir, name)) {
					t.Fatal("disputed file changed")
				}
			})
		}
	}
}

func TestCompactNoReconstruction(t *testing.T) {
	for _, name := range []string{compactReservationFile, compactReservationPending, compactReceiptFile, compactReceiptPending} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			dir, v, w, x := abortFixture(t)
			f := compactFixture{dir, v, w, [32]byte{1}, [32]byte{2}}
			r, c := f.want(t)
			raw := r
			receipt := name == compactReceiptFile || name == compactReceiptPending
			if receipt {
				raw = c
				if err := WriteFlipConfirmation(ctx, dir, v, w); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(dir, name), raw, 0600); err != nil {
				t.Fatal(err)
			}
			f.reject(t, ctx)
			if receipt {
				if err := os.Rename(filepath.Join(dir, flipConfirmationFile), filepath.Join(dir, "saved-confirmation")); err != nil {
					t.Fatal(err)
				}
			}
			rejectConfirmation(t, ctx, dir, v, w)
			rejectAbort(t, ctx, dir, v, w, x, w.FlipMS)
			if err := os.Rename(filepath.Join(dir, flipReservationFile), filepath.Join(dir, "saved-reservation")); err != nil {
				t.Fatal(err)
			}
			rejectReservation(t, ctx, dir, v, w)
			if !bytes.Equal(raw, preparedBytes(t, dir, name)) {
				t.Fatal("orphan evidence changed")
			}
		})
	}
}

func TestCompactInterrupted(t *testing.T) {
	for _, name := range []string{compactReservationPending, compactReservationFile, compactReceiptPending, compactReceiptFile} {
		t.Run(name, func(t *testing.T) {
			ctx, f := t.Context(), confirmedCompact(t)
			r, c := f.want(t)
			write, read, final, want, refusal := f.reserve, f.reserved, compactReservationFile, r, errCompactReservation
			if name == compactReceiptPending || name == compactReceiptFile {
				if err := f.reserve(ctx); err != nil {
					t.Fatal(err)
				}
				write, read, final, want, refusal = f.finish, f.finished, compactReceiptFile, c, errCompactReceipt
			}
			child, cancel := context.WithCancel(ctx)
			defer cancel()
			at := reservationCancel{child, cancel, filepath.Join(f.dir, name)}
			if write(at) != context.Canceled || !bytes.Equal(want, preparedBytes(t, f.dir, name)) {
				t.Fatal("unexpected interruption or lost evidence")
			}
			if _, err := os.Lstat(filepath.Join(f.dir, decisionPending)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("own claim not released on cancellation")
			}
			if name == final {
				if read(ctx) != nil || write(ctx) != refusal || f.reserve(ctx) != errCompactReservation {
					t.Fatal("lost reply prevented inspection or allowed replay")
				}
				return
			}
			f.reject(t, ctx)
			if err := os.Link(at.path, filepath.Join(f.dir, final)); err != nil {
				t.Fatal(err)
			}
			f.reject(t, ctx)
			if !bytes.Equal(want, preparedBytes(t, f.dir, name)) || !bytes.Equal(want, preparedBytes(t, f.dir, final)) {
				t.Fatal("abandoned stage or linked final changed")
			}
		})
	}
}
