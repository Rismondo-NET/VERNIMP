package splitrecovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func testFirstBinding() [32]byte { return [32]byte{1} }

func firstStartDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "first-start")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func firstStartFixture(t *testing.T) (string, *vault.Vault, FlipWitness, FirstStart) {
	t.Helper()
	w := testFlip(t)
	return firstStartDir(t), intentVault(t, 3), w, FirstStart{
		Plan: w.Ref.Digest, Platform: audit.Head{Seq: 3, Rows: 3, Hash: strings.Repeat("8", 64)},
		Cell: audit.Head{Seq: 11, Rows: 11, Hash: strings.Repeat("9", 64)},
	}
}

func rejectFirstStart(t *testing.T, dir string, v *vault.Vault, w FlipWitness, first FirstStart) {
	t.Helper()
	ctx := t.Context()
	if got, err := ReadFirstStart(ctx, dir, v, w, testFirstBinding()); err != errFirstStart || got != (FirstStart{}) ||
		ConsumeFirstStart(ctx, dir, v, w, first, testFirstBinding()) != errFirstStart || WriteFirstStart(ctx, dir, v, w, first, testFirstBinding()) != errFirstStart {
		t.Fatal("unconfirmed first start returned data, succeeded or returned an unexpected error")
	}
}

func TestFirstStartRoundTrip(t *testing.T) {
	ctx, dir, f := t.Context(), firstStartDir(t), historicalCompletion(t)
	first := FirstStart{f.w.Ref.Digest, f.head, f.completed}
	if err := CheckProposedHeads(ctx, f.dir, f.v, f.w, first.Platform, first.Cell); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadFirstStart(ctx, dir, f.v, f.w, testFirstBinding()); err != errFirstStart || got != (FirstStart{}) ||
		ConsumeFirstStart(ctx, dir, f.v, f.w, first, testFirstBinding()) != errFirstStart {
		t.Fatal("empty slot accepted")
	}
	if err := WriteFirstStart(ctx, dir, f.v, f.w, first, testFirstBinding()); err != nil {
		t.Fatal(err)
	}
	checkIntentFiles(t, dir, "migration.first-start")
	raw := preparedBytes(t, dir, firstStartEntry().name)
	got, err := ReadFirstStart(ctx, dir, f.v, f.w, testFirstBinding())
	if err != nil || got != first || WriteFirstStart(ctx, dir, f.v, f.w, first, testFirstBinding()) != errFirstStart {
		t.Fatal("missing or replaceable expectation")
	}
	if err := ConsumeFirstStart(ctx, dir, f.v, f.w, got, testFirstBinding()); err != nil {
		t.Fatal(err)
	}
	// No successful start is reported back. The slot must still be spent.
	rejectFirstStart(t, dir, f.v, f.w, first)
	checkIntentFiles(t, dir, "migration.first-start", "migration.first-start.spent")
	want := signedIntent(t, f.v, "offline combined to split first start consumption v2", bytes.Clone(raw[:len(raw)-sha256.Size]))
	if !bytes.Equal(raw, preparedBytes(t, dir, firstStartEntry().name)) || bytes.Equal(want, raw) ||
		!bytes.Equal(want, preparedBytes(t, dir, firstStartSpent().name)) {
		t.Fatal("changed expectation or incorrect consumption binding")
	}
}

func TestFirstStartBinding(t *testing.T) {
	dir, v, w, first := firstStartFixture(t)
	ctx, zero := t.Context(), [32]byte{}
	if WriteFirstStart(ctx, dir, v, w, first, zero) != errFirstStart {
		t.Fatal("accepted empty binding")
	}
	checkIntentFiles(t, dir)
	if WriteFirstStart(ctx, dir, v, w, first, testFirstBinding()) != nil {
		t.Fatal("fixture setup failed")
	}
	for _, invalid := range [][32]byte{zero, {2}} {
		if got, err := ReadFirstStart(ctx, dir, v, w, invalid); err != errFirstStart || got != (FirstStart{}) ||
			ConsumeFirstStart(ctx, dir, v, w, first, invalid) != errFirstStart {
			t.Fatal("accepted empty or mismatched binding")
		}
		checkIntentFiles(t, dir, firstStartEntry().name)
	}
	if ConsumeFirstStart(ctx, dir, v, w, first, testFirstBinding()) != nil {
		t.Fatal("invalid binding disturbed original expectation")
	}
}

func TestFirstStartRejectsUnboundV1(t *testing.T) {
	dir, v, w, first := firstStartFixture(t)
	witness, err := json.Marshal(w)
	if err != nil {
		t.Fatal("fixture witness failed")
	}
	body, err := json.Marshal(struct {
		Format, WitnessFormat          string
		KeyVersion                     uint32
		DirectorySHA256, WitnessSHA256 [sha256.Size]byte
		First                          FirstStart
	}{"offline-split-first-start-v1", flipFormat, v.CurrentVersion(), sha256.Sum256([]byte(dir)), sha256.Sum256(witness), first})
	e := firstStartEntry()
	const purpose = "offline combined to split first start expectation v1"
	if err != nil || os.WriteFile(filepath.Join(dir, e.name), signedIntent(t, v, purpose, body), 0600) != nil {
		t.Fatal("fixture expectation failed")
	}
	rejectFirstStart(t, dir, v, w, first)
	checkIntentFiles(t, dir, e.name)
}

func TestFirstStartDrift(t *testing.T) {
	dir, v, w, first := firstStartFixture(t)
	ctx := t.Context()
	if err := WriteFirstStart(ctx, dir, v, w, first, testFirstBinding()); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"installation", "attempt", "witness", "plan", "platform", "platform rows", "cell", "cell rows", "same heads", "swapped"} {
		t.Run(mode, func(t *testing.T) {
			other, candidate := w, first
			switch mode {
			case "installation", "attempt", "witness":
				if mode == "installation" {
					other.Ref.Plan.InstallationID = foreign
				} else if mode == "attempt" {
					other.Ref.Plan.AttemptID = "split_" + strings.Repeat("b", 24)
				} else {
					other.CellInventoryMAC[0] ^= 1
				}
				other.Ref.Prepared.Intent.IntentRef = other.Ref.Plan.IntentRef
				digest, err := other.Ref.Plan.Digest()
				if err != nil {
					t.Fatal(err)
				}
				other.Ref.Digest, candidate.Plan = digest, digest
				if !other.valid() || other == w {
					t.Fatal("expected a distinct valid witness")
				}
				rejectFirstStart(t, dir, v, other, candidate)
				return
			case "plan":
				candidate.Plan = strings.Repeat("1", 64)
			case "platform":
				candidate.Platform.Hash = strings.Repeat("6", 64)
			case "platform rows":
				candidate.Platform.Rows++
			case "cell":
				candidate.Cell.Hash = strings.Repeat("6", 64)
			case "cell rows":
				candidate.Cell.Rows++
			case "same heads":
				candidate.Cell.Hash = candidate.Platform.Hash
			case "swapped":
				candidate.Cell, candidate.Platform = candidate.Platform, candidate.Cell
			}
			if ConsumeFirstStart(ctx, dir, v, other, candidate, testFirstBinding()) != errFirstStart {
				t.Fatal("consumed a different expectation")
			}
			if mode != "platform" && mode != "cell" {
				empty := firstStartDir(t)
				rejectFirstStart(t, empty, v, w, candidate)
				checkIntentFiles(t, empty)
			}
		})
	}
	if got, err := ReadFirstStart(ctx, dir, v, w, testFirstBinding()); err != nil || got != first {
		t.Fatal("refusal disturbed original expectation")
	}
}

func TestFirstStartLocation(t *testing.T) {
	dir, v, w, first := firstStartFixture(t)
	ctx, e := t.Context(), firstStartEntry()
	for _, name := range []string{"", e.name, e.pending, firstStartSpent().name, firstStartSpent().pending} {
		other := w
		other.Ref.PlatformPathSHA256 = sha256.Sum256([]byte(filepath.Join(dir, name)))
		rejectFirstStart(t, dir, v, other, first)
	}
	for _, path := range []string{".", "first-start", dir + string(filepath.Separator), filepath.Join(dir, "missing")} {
		rejectFirstStart(t, path, v, w, first)
	}
	rejectFirstStart(t, dir, nil, w, first)
	if err := WriteFirstStart(ctx, dir, v, w, first, testFirstBinding()); err != nil {
		t.Fatal(err)
	}
	rejectFirstStart(t, dir, intentVault(t, 3), w, first)
	copyDir := firstStartDir(t)
	if err := os.WriteFile(filepath.Join(copyDir, e.name), preparedBytes(t, dir, e.name), 0600); err != nil {
		t.Fatal(err)
	}
	rejectFirstStart(t, copyDir, v, w, first)
	if runtime.GOOS != "windows" {
		for _, path := range []string{dir, filepath.Join(dir, e.name)} {
			st, err := os.Stat(path)
			if err != nil || os.Chmod(path, st.Mode().Perm()|0044) != nil {
				t.Fatal("cannot prepare non-private entry")
			}
			rejectFirstStart(t, dir, v, w, first)
			if err := os.Chmod(path, st.Mode().Perm()); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := ConsumeFirstStart(ctx, dir, v, w, first, testFirstBinding()); err != nil {
		t.Fatal(err)
	}
}

func TestFirstStartOccupied(t *testing.T) {
	e, spent := firstStartEntry(), firstStartSpent()
	for _, name := range []string{restartRefFile, intentFile, flipReservationFile, e.pending, spent.pending, spent.name, "unrelated"} {
		t.Run(name, func(t *testing.T) {
			dir, v, w, first := firstStartFixture(t)
			if err := os.WriteFile(filepath.Join(dir, name), nil, 0600); err != nil {
				t.Fatal(err)
			}
			rejectFirstStart(t, dir, v, w, first)
			checkIntentFiles(t, dir, name)
			// Even an authentic expectation cannot override an extra entry.
			body, err := firstStartBody(dir, v.CurrentVersion(), w, first, testFirstBinding())
			if err != nil || os.WriteFile(filepath.Join(dir, e.name), signedIntent(t, v, e.purpose, body), 0600) != nil {
				t.Fatal("could not stage synthetic expectation")
			}
			rejectFirstStart(t, dir, v, w, first)
		})
	}
}

func TestFirstStartChangedAfterRead(t *testing.T) {
	for _, mode := range []string{"tag", "noncanonical", "wrong purpose", "different proposal", "other binding"} {
		t.Run(mode, func(t *testing.T) {
			dir, v, w, first := firstStartFixture(t)
			ctx, e := t.Context(), firstStartEntry()
			if err := WriteFirstStart(ctx, dir, v, w, first, testFirstBinding()); err != nil {
				t.Fatal(err)
			}
			got, err := ReadFirstStart(ctx, dir, v, w, testFirstBinding())
			if err != nil || got != first {
				t.Fatal("expected initial read")
			}
			raw := preparedBytes(t, dir, e.name)
			body := raw[:len(raw)-sha256.Size]
			switch mode {
			case "tag":
				raw[len(raw)-1] ^= 1
			case "noncanonical":
				raw = signedIntent(t, v, e.purpose, append(body, ' '))
			case "wrong purpose":
				raw = signedIntent(t, v, firstStartSpent().purpose, body)
			case "different proposal", "other binding":
				other, binding := first, testFirstBinding()
				if mode == "other binding" {
					binding[1] ^= 1
				} else {
					other.Cell.Hash = strings.Repeat("6", 64)
				}
				changed, err := firstStartBody(dir, v.CurrentVersion(), w, other, binding)
				if err != nil {
					t.Fatal(err)
				}
				raw = signedIntent(t, v, e.purpose, changed)
			}
			if err := os.WriteFile(filepath.Join(dir, e.name), raw, 0600); err != nil {
				t.Fatal(err)
			}
			if mode == "different proposal" {
				if ConsumeFirstStart(ctx, dir, v, w, got, testFirstBinding()) != errFirstStart {
					t.Fatal("stale proposal consumed")
				}
			} else {
				rejectFirstStart(t, dir, v, w, got)
			}
			checkIntentFiles(t, dir, e.name)
		})
	}
}

func TestFirstStartBeforeLink(t *testing.T) {
	dir, v, w, first := firstStartFixture(t)
	if err := WriteFirstStart(t.Context(), dir, v, w, first, testFirstBinding()); err != nil {
		t.Fatal(err)
	}
	e, spent := firstStartEntry(), firstStartSpent()
	at := &decisionPause{Context: t.Context(), path: filepath.Join(dir, spent.pending), reached: make(chan struct{}), proceed: make(chan struct{})}
	done := make(chan error, 1)
	go func() { done <- ConsumeFirstStart(at, dir, v, w, first, testFirstBinding()) }()
	select {
	case <-done:
		t.Fatal("missed staged consumption")
	case <-at.reached:
	}
	err := os.WriteFile(filepath.Join(dir, e.name), nil, 0600)
	close(at.proceed)
	if result := <-done; err != nil || result != errFirstStart {
		t.Fatal("disputed expectation did not block publication")
	}
	checkIntentFiles(t, dir, spent.pending, e.name)
	rejectFirstStart(t, dir, v, w, first)
}

func TestFirstStartConcurrent(t *testing.T) {
	dir, v, w, first := firstStartFixture(t)
	ctx := t.Context()
	if err := WriteFirstStart(ctx, dir, v, w, first, testFirstBinding()); err != nil {
		t.Fatal(err)
	}
	start, done := make(chan struct{}), make(chan error, 2)
	for range cap(done) {
		go func() {
			<-start
			done <- ConsumeFirstStart(ctx, dir, v, w, first, testFirstBinding())
		}()
	}
	close(start)
	a, b := <-done, <-done
	if !(a == nil && b == errFirstStart || b == nil && a == errFirstStart) {
		t.Fatal("expected exactly one successful consumer")
	}
	rejectFirstStart(t, dir, v, w, first)
	checkIntentFiles(t, dir, firstStartEntry().name, firstStartSpent().name)
}

func TestFirstStartInterrupted(t *testing.T) {
	e, spent := firstStartEntry(), firstStartSpent()
	for _, name := range []string{e.pending, e.name, spent.pending, spent.name} {
		t.Run(name, func(t *testing.T) {
			dir, v, w, first := firstStartFixture(t)
			action := WriteFirstStart
			if name == spent.pending || name == spent.name {
				if err := WriteFirstStart(t.Context(), dir, v, w, first, testFirstBinding()); err != nil {
					t.Fatal(err)
				}
				action = ConsumeFirstStart
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			at := reservationCancel{ctx, cancel, filepath.Join(dir, name)}
			if action(at, dir, v, w, first, testFirstBinding()) != context.Canceled || WriteFirstStart(t.Context(), dir, v, w, first, testFirstBinding()) != errFirstStart {
				t.Fatal("lost response permitted a second write")
			}
			raw := preparedBytes(t, dir, name)
			if name == e.name {
				if got, err := ReadFirstStart(t.Context(), dir, v, w, testFirstBinding()); err != nil || got != first {
					t.Fatal("published expectation not inspectable")
				}
			} else {
				rejectFirstStart(t, dir, v, w, first)
			}
			if !bytes.Equal(raw, preparedBytes(t, dir, name)) {
				t.Fatal("interrupted evidence modified")
			}
		})
	}
}
