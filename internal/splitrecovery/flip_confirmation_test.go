package splitrecovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func confirmationWant(t *testing.T, v *vault.Vault, reserved []byte, w FlipWitness) []byte {
	t.Helper()
	body, err := json.Marshal(struct {
		Format            string
		KeyVersion        uint32
		ReservationSHA256 [32]byte
		Head              audit.Head
		ChangedMS         int64
	}{"offline-split-flip-confirmation-v1", v.CurrentVersion(), sha256.Sum256(reserved), w.FlipHead, w.FlipMS})
	if err != nil {
		t.Fatal(err)
	}
	return signedIntent(t, v, "offline combined to split coordinator flip confirmation v1", body)
}

func rejectConfirmation(t *testing.T, ctx context.Context, dir string, v *vault.Vault, w FlipWitness) {
	t.Helper()
	want := error(errFlipConfirmation)
	if ctx.Err() != nil {
		want = ctx.Err()
	}
	if CheckFlipConfirmation(ctx, dir, v, w) != want || WriteFlipConfirmation(ctx, dir, v, w) != want {
		t.Fatal("unconfirmed forward decision accepted or unexpected failure")
	}
}

func TestFlipConfirmationRoundTrip(t *testing.T) {
	ctx := t.Context()
	dir, v, w, x := abortFixture(t)
	if CheckFlipConfirmation(ctx, dir, v, w) != errFlipConfirmation {
		t.Fatal("reservation alone confirmed F")
	}
	checkIntentFiles(t, dir, flipReservationFile)
	if err := WriteFlipConfirmation(ctx, dir, v, w); err != nil {
		t.Fatal(err)
	}
	reserved := reservationWant(t, dir, v, w)
	want := confirmationWant(t, v, reserved, w)
	path := filepath.Join(dir, "migration.flip-confirmed")
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Size() > maxEvidenceSize || !bytes.Equal(want, preparedBytes(t, dir, flipConfirmationFile)) {
		t.Fatal("wrong forward file, domain or canonical body")
	}
	for range 2 {
		if CheckFlipConfirmation(ctx, dir, v, w) != nil || WriteFlipConfirmation(ctx, dir, v, w) != errFlipConfirmation || CheckFlipReservation(ctx, dir, v, w) != nil {
			t.Fatal("confirmation not stable across re-entry")
		}
		rejectAbort(t, ctx, dir, v, w, x, w.FlipMS)
	}
	if after, err := os.Lstat(path); err != nil || !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) ||
		!bytes.Equal(want, preparedBytes(t, dir, flipConfirmationFile)) || !bytes.Equal(reserved, preparedBytes(t, dir, flipReservationFile)) {
		t.Fatal("forward record or reservation changed")
	}
	checkIntentFiles(t, dir, flipConfirmationFile, flipReservationFile)

	other, v, w, x := abortFixture(t)
	if err := WriteAbortExpectation(ctx, other, v, w, x, w.FlipMS); err != nil {
		t.Fatal(err)
	}
	rejectConfirmation(t, ctx, other, v, w)
	if CheckAbortExpectation(ctx, other, v, w, x, w.FlipMS) != nil {
		t.Fatal("losing forward writer disturbed abort")
	}
	checkIntentFiles(t, other, abortExpectationFile, flipReservationFile)
}

func TestFlipConfirmationBindings(t *testing.T) {
	ctx := t.Context()
	dir, v, w, _ := abortFixture(t)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	zero := intentVault(t, v.CurrentVersion())
	zero.Zero()
	wrong := intentVault(t, v.CurrentVersion())
	other := w
	other.CellInventoryMAC[0] ^= 1
	if !other.valid() {
		t.Fatal("invalid alternate witness")
	}
	for _, publish := range []bool{false, true} {
		if publish {
			if err := WriteFlipConfirmation(ctx, dir, v, w); err != nil {
				t.Fatal(err)
			}
		}
		rejectConfirmation(t, cancelled, dir, v, w)
		rejectConfirmation(t, ctx, dir+string(filepath.Separator), v, w)
		rejectConfirmation(t, ctx, dir, nil, w)
		rejectConfirmation(t, ctx, dir, zero, w)
		rejectConfirmation(t, ctx, dir, wrong, w)
		rejectConfirmation(t, ctx, dir, v, other)
		changed := w
		changed.FlipHead.Hash = strings.Repeat("6", 64)
		rejectConfirmation(t, ctx, dir, v, changed)
		changed = w
		changed.FlipMS++
		rejectConfirmation(t, ctx, dir, v, changed)
	}
	second := reservationDir(t)
	rejectConfirmation(t, ctx, second, v, w)
	checkIntentFiles(t, second)
	if err := WriteFlipReservation(ctx, second, v, w); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(dir, flipConfirmationFile), filepath.Join(second, flipConfirmationFile)); err != nil {
		t.Fatal(err)
	}
	rejectConfirmation(t, ctx, second, v, w)
	if CheckFlipConfirmation(ctx, dir, v, w) != nil {
		t.Fatal("original confirmation no longer valid")
	}
	// No rebuilding a missing reservation under an existing decision.
	if err := os.Rename(filepath.Join(dir, flipReservationFile), filepath.Join(dir, "saved")); err != nil {
		t.Fatal(err)
	}
	rejectConfirmation(t, ctx, dir, v, w)
	rejectReservation(t, ctx, dir, v, w)
	checkIntentFiles(t, dir, flipConfirmationFile, "saved")
	if err := os.WriteFile(filepath.Join(dir, flipReservationFile), reservationWant(t, dir, v, other), 0600); err != nil {
		t.Fatal(err)
	}
	rejectConfirmation(t, ctx, dir, v, w)
	rejectConfirmation(t, ctx, dir, v, other)
}

func TestFlipConfirmationDisputed(t *testing.T) {
	for _, mode := range []string{"v1", "rows", "predecessor tag", "predecessor pending", "tag", "purpose", "format", "noncanonical", "body only", "other F", "time", "short", "oversize", "directory"} {
		t.Run(mode, func(t *testing.T) {
			ctx, dir, v, w := t.Context(), reservationDir(t), intentVault(t, 3), testFlip(t)
			switch mode {
			case "v1":
				w.CellInventoryMAC = [32]byte{}
			case "rows":
				w.FlipHead.Rows--
			}
			reserved := reservationWant(t, dir, v, w)
			if mode == "predecessor tag" {
				reserved[len(reserved)-1] ^= 1
			}
			if err := os.WriteFile(filepath.Join(dir, flipReservationFile), reserved, 0600); err != nil {
				t.Fatal(err)
			}
			if mode == "predecessor pending" {
				if err := os.WriteFile(filepath.Join(dir, flipReservationPending), nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			path := filepath.Join(dir, flipConfirmationFile)
			raw := confirmationWant(t, v, reserved, w)
			body := bytes.Clone(raw[:len(raw)-sha256.Size])
			switch mode {
			case "v1", "rows", "predecessor tag", "predecessor pending":
				rejectConfirmation(t, ctx, dir, v, w)
				if _, err := os.Lstat(path); !os.IsNotExist(err) {
					t.Fatal("published without valid predecessor")
				}
			case "tag":
				raw[len(raw)-1] ^= 1
			case "purpose":
				raw = signedIntent(t, v, abortExpectationPurpose, body)
			case "format":
				raw = signedIntent(t, v, flipConfirmationPurpose, bytes.ReplaceAll(body, []byte(flipConfirmationFormat), []byte(abortExpectationFormat)))
			case "noncanonical":
				raw = signedIntent(t, v, flipConfirmationPurpose, append(body, ' '))
			case "body only":
				raw = confirmationWant(t, v, reserved[:len(reserved)-sha256.Size], w)
			case "other F", "time":
				other := w
				if mode == "other F" {
					other.FlipHead.Hash = strings.Repeat("8", 64)
				} else {
					other.FlipMS++
				}
				raw = confirmationWant(t, v, reserved, other)
			case "short":
				raw = raw[:sha256.Size]
			case "oversize":
				raw = make([]byte, maxEvidenceSize+1)
			case "directory":
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
				rejectConfirmation(t, ctx, dir, v, w)
				checkIntentFiles(t, path)
				return
			}
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			rejectConfirmation(t, ctx, dir, v, w)
			if !bytes.Equal(raw, preparedBytes(t, dir, flipConfirmationFile)) || !bytes.Equal(reserved, preparedBytes(t, dir, flipReservationFile)) {
				t.Fatal("disputed bytes changed")
			}
		})
	}
}
