package app

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

func TestSplitFlipGuard(t *testing.T) {
	t.Parallel()
	directory := func(path string) string {
		t.Helper()
		splitCheck(t, os.Mkdir(path, 0700))
		return path
	}
	placeholder := func(path string) string {
		t.Helper()
		splitCheck(t, os.WriteFile(path, nil, 0600))
		return path
	}
	src := directory(filepath.Join(t.TempDir(), "source"))
	stage := directory(filepath.Join(src, splitStageDir))
	placeholder(filepath.Join(stage, "platform.db"))
	db := placeholder(filepath.Join(src, "original.db"))
	keyDir := directory(filepath.Join(t.TempDir(), "keys"))
	key := placeholder(filepath.Join(keyDir, "placeholder"))
	a := splitBackupAttempt{path: db, dir: directory(filepath.Join(t.TempDir(), "attempt"))}
	file, err := os.Lstat(db)
	splitCheck(t, err)
	slots := func(base string) string {
		state := directory(filepath.Join(base, "state"))
		directory(filepath.Join(state, "reserved"))
		directory(filepath.Join(state, "restart"))
		return state
	}
	reject := func(state string) {
		t.Helper()
		if g, err := pinFlipGuard(a, file, state, key); err != errAnchorRefused || g != nil {
			t.Fatal("invalid coordinator storage accepted")
		}
	}
	for _, base := range []string{src, keyDir, a.dir} {
		reject(slots(base))
	}
	state := slots(t.TempDir())
	if !splitrecovery.ValidEvidenceDirectoryPath(state) || splitrecovery.ValidEvidenceDirectoryPath(state+"\n") {
		t.Fatal("unexpected evidence path validation")
	}
	g, err := pinFlipGuard(a, file, state, key)
	splitCheck(t, err)
	for _, slot := range []string{"reserved", "restart"} {
		busy := slots(t.TempDir())
		placeholder(filepath.Join(busy, slot, "busy"))
		reject(busy)
	}
	for _, p := range []splitFlipPath{g.original, g.attemptDir, g.state, g.reserved, g.restart, g.key, g.stage} {
		t.Run(filepath.Base(p.path), func(t *testing.T) {
			if !g.current() {
				t.Fatal("fixture changed before test")
			}
			old := p.path + ".old"
			splitCheck(t, os.Rename(p.path, old))
			if p.file.IsDir() {
				directory(p.path)
			} else {
				placeholder(p.path)
			}
			if g.current() {
				t.Fatal("replacement accepted")
			}
			splitCheck(t, os.Rename(p.path, p.path+".other"))
			splitCheck(t, os.Rename(old, p.path))
			if p.file.IsDir() && runtime.GOOS != "windows" {
				splitCheck(t, os.Chmod(p.path, 0750))
				reject(state)
				if g.current() {
					t.Fatal("widened permissions accepted")
				}
				splitCheck(t, os.Chmod(p.path, 0500))
				reject(state)
				if g.current() {
					t.Fatal("read-only evidence directory accepted")
				}
				splitCheck(t, os.Chmod(p.path, 0700))
			}
		})
	}
	if !g.current() {
		t.Fatal("original fixture no longer recognized")
	}
}

func TestSplitFlipRefusals(t *testing.T) {
	t.Parallel()
	seed := prepareRegisterSite(t, store.NewID("test"))
	for _, reason := range []string{
		"wrongKey", "proposal", "projection", "slot", "anchor", "anchorContent",
		"expired", "backwards", "expiredReserved", "backwardsReserved",
		"afterReservation", "lostKey", "lostArchive", "lateProposal",
	} {
		t.Run(reason, func(t *testing.T) {
			t.Parallel()
			seed.test(t, "exitBefore", reason)
		})
	}
}

func checkFlipRefusal(t *testing.T, in splitExitInput, got splitPreparedObservation, reason string) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	g := got.guard
	original := got
	a := g.attempt
	clk := a.keys.Clock
	var moved bool
	var refused, replay, want error
	defer func() { a.keys.Clock = clk }()
	check := func(pin splitrecovery.FlipRef) bool {
		proposal := pin
		w, err := splitrecovery.ReadFlipWitness(ctx, a.dir, a.keys.Vault, pin)
		if err != nil || !g.predecessor(ctx, w) || !g.reserved.empty() || !g.restart.empty() {
			return false
		}
		want = tenancy.ErrUnavailable
		switch reason {
		case "proposal":
			proposal.ReceiptSHA256[0] ^= 1
		case "projection":
			for _, mutate := range []func(*splitrecovery.FlipWitness){
				func(v *splitrecovery.FlipWitness) { v.Ref.ArchiveSHA256[0] ^= 1 },
				func(v *splitrecovery.FlipWitness) { v.Ref.ReceiptSHA256[0] ^= 1 },
				func(v *splitrecovery.FlipWitness) { v.CombinedProjectionMAC[0] ^= 1 },
				func(v *splitrecovery.FlipWitness) { v.RetainedReferencesSHA256[0] ^= 1 },
				func(v *splitrecovery.FlipWitness) { v.CellUsersMAC[0] ^= 1 },
				func(v *splitrecovery.FlipWitness) { v.CellReferencesMAC[0] ^= 1 },
				func(v *splitrecovery.FlipWitness) { v.PlatformInventoryMAC[0] ^= 1 },
			} {
				drift := w
				mutate(&drift)
				if g.predecessor(ctx, drift) {
					return false
				}
			}
			got.combined[0] ^= 1
		case "expired":
			a.keys.Clock = clock.NewFake(time.UnixMilli(pin.Plan.DeadlineMS))
		case "backwards":
			a.keys.Clock = clock.NewFake(time.UnixMilli(w.FlipMS - 1))
		case "slot":
			path := g.restart.path
			if os.Rename(path, path+".old") != nil || os.Mkdir(path, 0700) != nil {
				return false
			}
		case "anchorContent":
			path := a.path + ".audit-anchor"
			data, err := os.ReadFile(path)
			if err != nil || len(data) == 0 {
				return false
			}
			data[0] ^= 1
			if os.WriteFile(path, data, 0600) != nil {
				return false
			}
		case "anchor":
			// Replace a synthetic file with byte-identical contents.
			path := a.path + ".audit-anchor"
			data, err := os.ReadFile(path)
			if err != nil || os.Rename(path, path+".old") != nil || os.WriteFile(path, data, 0600) != nil {
				return false
			}
		case "afterReservation", "lostKey", "lostArchive", "expiredReserved", "backwardsReserved":
			want = errFlipRetentionUnknown
			fake := clock.NewFake(clk.Now())
			a.keys.Clock = proofClock{fake, func() {
				if reason == "lostKey" {
					if !moved && !g.restart.empty() {
						path := filepath.Join(a.dir, "cell.key")
						moved = os.Rename(path, path+".old") == nil
					}
				} else if !g.reserved.empty() {
					switch reason {
					case "lostArchive":
						path := got.evidence.ArchivePath
						if !moved {
							moved = os.Rename(path, path+".old") == nil
						}
					case "expiredReserved":
						fake.Advance(time.Hour)
					case "backwardsReserved":
						fake.Advance(-time.Millisecond)
					default:
						cancel()
					}
				}
			}}
		default:
			return false
		}
		refused = got.retainFlip(ctx, proposal)
		a.keys.Clock = clk
		replay = original.retainFlip(t.Context(), pin)
		return refused == nil
	}
	pin := runSplitExchange(t, "TestSplitOriginalProcessExit", splitExitMarker, in, 80, false, check)
	if want == nil || !errors.Is(refused, want) || replay != tenancy.ErrUnavailable {
		t.Fatal("refusal or single-use guard did not match the injected failure")
	}
	lock, err := instancelock.AcquireOffline(in.Path+".lock", nil)
	splitCheck(t, err)
	defer func() { splitCheck(t, lock.Release()) }()
	files, err := os.ReadDir(filepath.Join(g.state.path, "restart"))
	if reason == "lostKey" || reason == "lostArchive" {
		ref, readErr := splitrecovery.ReadRestartRef(t.Context(), g.restart.path, a.keys.Vault, in.Ref.InstallationID)
		if !moved || readErr != nil || ref != pin {
			t.Fatal("late refusal lost the restart record")
		}
		if reason == "lostArchive" {
			// Restore only the disposable test archive for independent
			// inspection of the original after writer rollback.
			path := got.evidence.ArchivePath
			splitCheck(t, os.Rename(path+".old", path))
		}
	} else if err != nil || len(files) != 0 {
		t.Fatal("restart slot changed after a refusal")
	}
	if want == errFlipRetentionUnknown {
		w, err := splitrecovery.ReadFlipWitness(t.Context(), a.dir, a.keys.Vault, pin)
		splitCheck(t, err)
		splitCheck(t, splitrecovery.CheckFlipReservation(t.Context(), g.reserved.path, a.keys.Vault, w))
	} else if !g.reserved.empty() {
		t.Fatal("unexpected reservation")
	}
	splitCheck(t, a.withPrepared(t.Context(), in.Intent, func(tx *sql.Tx, _ string, p splitrecovery.Prepared, _ backup.CombinedEvidence) error {
		h, err := splitSnapshotHead(t.Context(), tx)
		if err != nil || p != original.prepared || h != p.CombinedHead {
			return errors.New("refused proposal changed the original")
		}
		return store.CheckSplitInactive(t.Context(), tx, store.DatabaseRole{Role: "combined"}, in.Ref.InstallationID, in.Ref.AttemptID, in.Ref.ApprovalID)
	}))
}
