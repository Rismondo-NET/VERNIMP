package splitrecovery

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func historicalCompletion(t *testing.T) completionFixture {
	t.Helper()
	f := readyCompletion(t)
	if err := f.writeCompletion(t.Context()); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f completionFixture) refuseHistory(t *testing.T, ctx context.Context) {
	t.Helper()
	want := errCompletionHistory
	if ctx != nil && ctx.Err() != nil {
		want = ctx.Err()
	}
	if got, err := ReadCompletionHistory(ctx, f.dir, f.v, f.w); err != want || got != (CompletionHistory{}) {
		t.Fatal("unconfirmed history returned data or unexpected error")
	}
}

func (f completionFixture) history(t *testing.T) CompletionHistory {
	t.Helper()
	got, err := ReadCompletionHistory(t.Context(), f.dir, f.v, f.w)
	if err != nil || got.CellMain != f.main || got.CellAnchor != f.anchor || got.PlatformMain != f.qMain || got.PlatformAnchor != f.qAnchor {
		t.Fatal("missing or misordered historical F/Q pair")
	}
	return got
}

func historyNames() []string {
	return []string{activationExpectationFile, compactReceiptFile, compactReservationFile, completionExpectationFile,
		flipConfirmationFile, publishReceiptFile, publishReservationFile, flipReservationFile}
}

func TestCheckProposedHeads(t *testing.T) {
	ctx, f := t.Context(), readyCompletion(t)
	check := func(platform, cell audit.Head) error {
		return CheckProposedHeads(ctx, f.dir, f.v, f.w, platform, cell)
	}
	if check(f.head, f.completed) != errCompletionHistory {
		t.Fatal("accepted activation without a completion proposal")
	}
	if err := f.writeCompletion(ctx); err != nil {
		t.Fatal(err)
	}
	if err := check(f.head, f.completed); err != nil {
		t.Fatal(err)
	}
	wrong := f.completed
	wrong.Hash = f.head.Hash
	if check(f.head, wrong) != errCompletionHistory || check(f.completed, f.head) != errCompletionHistory {
		t.Fatal("accepted a different proposed head")
	}
	wrong = f.head
	wrong.Rows++
	if check(wrong, f.completed) != errCompletionHistory {
		t.Fatal("accepted a different platform row count")
	}
}

func TestCompletionHistoryRoundTrip(t *testing.T) {
	ctx, f := t.Context(), readyCompletion(t)
	f.refuseHistory(t, ctx) // A is not enough, even though F and Q are recorded.
	f.completedMS = f.w.Ref.Plan.DeadlineMS + 1
	if err := f.writeCompletion(ctx); err != nil {
		t.Fatal(err)
	}
	names := historyNames()
	checkIntentFiles(t, f.dir, names...)
	for _, name := range names {
		path := filepath.Join(f.dir, name)
		before, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		raw := preparedBytes(t, f.dir, name)
		t.Cleanup(func() {
			after, err := os.Lstat(path)
			if err != nil || !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) || !bytes.Equal(raw, preparedBytes(t, f.dir, name)) {
				t.Error("history inspection changed coordinator evidence")
			}
		})
	}
	for range 2 {
		h := f.history(t)
		check := func(a, c [32]byte) error {
			return CheckCompletionExpectation(ctx, f.dir, f.v, f.w, h.CellMain, h.CellAnchor, h.PlatformMain, h.PlatformAnchor,
				f.head, a, f.ms, f.completed, f.completedMS, c)
		}
		wrongA, wrongC := f.mac, f.completedMAC
		wrongA[0] ^= 1
		wrongC[0] ^= 1
		if check(f.mac, f.completedMAC) != nil || check(wrongA, f.completedMAC) == nil || check(f.mac, wrongC) == nil ||
			f.writeCompletion(ctx) != errCompletionExpectation {
			t.Fatal("historical pairs bypassed independent A/C checks or permitted replay")
		}
	}
	checkIntentFiles(t, f.dir, names...)
}

func TestCompletionHistoryInputs(t *testing.T) {
	ctx, f := t.Context(), historicalCompletion(t)
	f.refuseHistory(t, nil)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	f.refuseHistory(t, cancelled)
	zero := intentVault(t, f.v.CurrentVersion())
	zero.Zero()
	for _, v := range []*vault.Vault{nil, zero, intentVault(t, f.v.CurrentVersion()), intentVault(t, f.v.CurrentVersion()+1)} {
		other := f
		other.v = v
		other.refuseHistory(t, ctx)
	}
	for _, change := range []func(*completionFixture){
		func(g *completionFixture) { g.w.CellInventoryMAC[0] ^= 1 },
		func(g *completionFixture) { g.w.Ref.OriginalPathSHA256[1] ^= 1 },
		func(g *completionFixture) { g.w.FlipMS++ },
		func(g *completionFixture) { g.w.Ref.Prepared.PlatformHead.Rows-- },
		func(g *completionFixture) { g.dir += string(os.PathSeparator) + "." },
	} {
		other := f
		change(&other)
		other.refuseHistory(t, ctx)
	}
	copied := f
	copied.dir = reservationDir(t)
	for _, name := range historyNames() {
		if err := os.WriteFile(filepath.Join(copied.dir, name), preparedBytes(t, f.dir, name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	copied.refuseHistory(t, ctx)
	f.history(t)
}

func TestCompletionHistoryMissingOrDamaged(t *testing.T) {
	ctx, f := t.Context(), historicalCompletion(t)
	for _, name := range historyNames() {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(f.dir, name)
			saved := filepath.Join(t.TempDir(), "saved")
			if err := os.Rename(path, saved); err != nil {
				t.Fatal(err)
			}
			f.refuseHistory(t, ctx)
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("missing evidence recreated")
			}
			raw, err := os.ReadFile(saved)
			if err != nil {
				t.Fatal(err)
			}
			raw[len(raw)-1] ^= 1
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			f.refuseHistory(t, ctx)
			if !bytes.Equal(raw, preparedBytes(t, f.dir, name)) {
				t.Fatal("damaged evidence overwritten")
			}
			if err := os.Rename(path, saved+".damaged"); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(saved, path); err != nil {
				t.Fatal(err)
			}
			f.history(t)
		})
	}
}

func TestCompletionHistoryConflict(t *testing.T) {
	ctx, f := t.Context(), historicalCompletion(t)
	for _, name := range []string{flipReservationPending, flipConfirmationPending, abortExpectationFile, abortExpectationPending,
		decisionPending, compactReservationPending, compactReceiptPending, publishReservationPending, publishReceiptPending,
		activationExpectationPending, completionExpectationPending, intentFile, preparedFile, flipFile, redundantKeyFile} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(f.dir, name)
			if err := os.WriteFile(path, nil, 0600); err != nil {
				t.Fatal(err)
			}
			f.refuseHistory(t, ctx)
			if err := os.Rename(path, filepath.Join(t.TempDir(), "saved")); err != nil {
				t.Fatal(err)
			}
		})
	}
	f.history(t)
}
