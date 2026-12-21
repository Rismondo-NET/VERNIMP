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

func abortFixture(t *testing.T) (string, *vault.Vault, FlipWitness, audit.Head) {
	t.Helper()
	dir, v, w := reservationDir(t), intentVault(t, 3), testFlip(t)
	if err := WriteFlipReservation(t.Context(), dir, v, w); err != nil {
		t.Fatal(err)
	}
	return dir, v, w, audit.Head{Seq: 10, Rows: 10, Hash: strings.Repeat("7", 64)}
}

func abortWant(t *testing.T, v *vault.Vault, reservation []byte, x audit.Head, ms int64) []byte {
	t.Helper()
	body, err := json.Marshal(struct {
		Format            string
		KeyVersion        uint32
		ReservationSHA256 [32]byte
		Head              audit.Head
		ChangedMS         int64
	}{"offline-split-abort-expectation-v1", v.CurrentVersion(), sha256.Sum256(reservation), x, ms})
	if err != nil {
		t.Fatal(err)
	}
	return signedIntent(t, v, "offline combined to split coordinator abort expectation v1", body)
}

func rejectAbort(t *testing.T, ctx context.Context, dir string, v *vault.Vault, w FlipWitness, x audit.Head, ms int64) {
	t.Helper()
	want := error(errAbortExpectation)
	if ctx.Err() != nil {
		want = ctx.Err()
	}
	if CheckAbortExpectation(ctx, dir, v, w, x, ms) != want || WriteAbortExpectation(ctx, dir, v, w, x, ms) != want {
		t.Fatal("unexpected abort expectation result")
	}
}

func TestAbortExpectationRoundTrip(t *testing.T) {
	ctx := t.Context()
	for _, when := range []string{"same time", "deadline", "later"} {
		t.Run(when, func(t *testing.T) {
			dir, v, w, x := abortFixture(t)
			ms := w.FlipMS
			switch when {
			case "deadline":
				ms = w.Ref.Plan.DeadlineMS
			case "later":
				ms = w.Ref.Plan.DeadlineMS + 1
			}
			reserved := reservationWant(t, dir, v, w)
			if CheckAbortExpectation(ctx, dir, v, w, x, ms) != errAbortExpectation {
				t.Fatal("reservation alone matched abort")
			}
			checkIntentFiles(t, dir, flipReservationFile)
			if err := WriteAbortExpectation(ctx, dir, v, w, x, ms); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "migration.abort-expected")
			before, err := os.Lstat(path)
			if err != nil || !before.Mode().IsRegular() || before.Size() > maxEvidenceSize {
				t.Fatal("missing bounded abort file")
			}
			want := abortWant(t, v, reserved, x, ms)
			if !bytes.Equal(want, preparedBytes(t, dir, abortExpectationFile)) || CheckAbortExpectation(ctx, dir, v, w, x, ms) != nil ||
				WriteAbortExpectation(ctx, dir, v, w, x, ms) != errAbortExpectation {
				t.Fatal("unexpected abort encoding or re-entry")
			}
			other := x
			other.Hash = strings.Repeat("8", 64)
			rejectAbort(t, ctx, dir, v, w, other, ms)
			rejectAbort(t, ctx, dir, v, w, x, ms+1)
			rejectAbort(t, ctx, dir, v, w, w.FlipHead, ms)
			changed := w
			changed.CellInventoryMAC[0] ^= 1
			rejectAbort(t, ctx, dir, v, changed, x, ms)
			if after, err := os.Lstat(path); err != nil || !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) ||
				!bytes.Equal(want, preparedBytes(t, dir, abortExpectationFile)) || !bytes.Equal(reserved, preparedBytes(t, dir, flipReservationFile)) ||
				CheckFlipReservation(ctx, dir, v, w) != nil || CheckAbortExpectation(ctx, dir, v, w, x, ms) != nil {
				t.Fatal("original evidence changed")
			}
			checkIntentFiles(t, dir, abortExpectationFile, flipReservationFile)
		})
	}
}

func TestAbortExpectationImpossibleOutcome(t *testing.T) {
	w := testFlip(t)
	p := w.Ref.Prepared
	for name, hash := range map[string]string{
		"F": w.FlipHead.Hash, "B": p.CombinedHead.Hash, "Q": p.PlatformHead.Hash,
		"H": p.Intent.ChainHead.Hash, "H0": w.Ref.Plan.H0.Hash, "genesis": audit.GenesisHash,
		"uppercase": strings.Repeat("A", 64), "missing": "", "earlier": "", "later": "", "rows": "", "before F": "",
	} {
		t.Run(name, func(t *testing.T) {
			dir, v, w, x := abortFixture(t)
			ms := w.FlipMS
			switch name {
			case "earlier":
				x.Seq--
				x.Rows--
			case "later":
				x.Seq++
				x.Rows++
			case "rows":
				x.Rows--
			case "before F":
				ms--
			default:
				x.Hash = hash
			}
			rejectAbort(t, t.Context(), dir, v, w, x, ms)
			checkIntentFiles(t, dir, flipReservationFile)
			// Even an authentic file matching impossible caller facts must fail.
			raw := abortWant(t, v, reservationWant(t, dir, v, w), x, ms)
			if err := os.WriteFile(filepath.Join(dir, abortExpectationFile), raw, 0600); err != nil {
				t.Fatal(err)
			}
			rejectAbort(t, t.Context(), dir, v, w, x, ms)
		})
	}
}

func TestAbortExpectationIndependentReservation(t *testing.T) {
	ctx := t.Context()
	dir, v, w, x := abortFixture(t)
	ms := w.FlipMS
	other := w
	other.CellInventoryMAC[0] ^= 1
	if !other.valid() {
		t.Fatal("invalid alternate witness")
	}
	rejectAbort(t, ctx, dir, v, other, x, ms)
	rejectAbort(t, ctx, reservationDir(t), v, w, x, ms)
	rejectAbort(t, ctx, dir+string(filepath.Separator), v, w, x, ms)
	wrong := intentVault(t, v.CurrentVersion())
	rejectAbort(t, ctx, dir, wrong, w, x, ms)
	rejectAbort(t, ctx, dir, nil, w, x, ms)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	rejectAbort(t, cancelled, dir, v, w, x, ms)
	checkIntentFiles(t, dir, flipReservationFile)
	if err := WriteAbortExpectation(ctx, dir, v, w, x, ms); err != nil {
		t.Fatal(err)
	}
	rejectAbort(t, cancelled, dir, v, w, x, ms)
	rejectAbort(t, ctx, dir, wrong, w, x, ms)
	// A valid local reservation for the very same witness cannot authorize
	// use of the other coordinator's otherwise authentic expectation.
	second := reservationDir(t)
	if WriteFlipReservation(ctx, second, v, w) != nil || CheckFlipReservation(ctx, second, v, w) != nil {
		t.Fatal("missing second synthetic reservation")
	}
	if err := os.Link(filepath.Join(dir, abortExpectationFile), filepath.Join(second, abortExpectationFile)); err != nil {
		t.Fatal(err)
	}
	rejectAbort(t, ctx, second, v, w, x, ms)
	// Substitute an independently signed reservation at the same path. Neither
	// witness may now pass: one mismatches the reservation, the other the abort.
	if err := os.Rename(filepath.Join(dir, flipReservationFile), filepath.Join(dir, "saved")); err != nil {
		t.Fatal(err)
	}
	rejectAbort(t, ctx, dir, v, w, x, ms)
	if err := os.WriteFile(filepath.Join(dir, flipReservationFile), reservationWant(t, dir, v, other), 0600); err != nil {
		t.Fatal(err)
	}
	if CheckFlipReservation(ctx, dir, v, other) != nil {
		t.Fatal("synthetic substitute did not authenticate")
	}
	rejectAbort(t, ctx, dir, v, w, x, ms)
	rejectAbort(t, ctx, dir, v, other, x, ms)
}
