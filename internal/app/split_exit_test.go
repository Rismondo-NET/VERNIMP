package app

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type splitExitInput struct {
	Path, Dir, KeyFile string
	Ref                approval.SplitOrderRef
	Intent             splitrecovery.Intent
	NowMS              int64
	Scenario           string
	Work               splitFlipWork
	HardExit           bool
}

const splitExitMarker = "split-original-writer"

func TestSplitOriginalProcessExit(t *testing.T) {
	if n := len(os.Args); n >= 3 && os.Args[n-2] == "--" && os.Args[n-1] == "private-writer" {
		os.Exit(serveTestFlip(t))
	}
	if n := len(os.Args); n >= 3 && os.Args[n-2] == "--" && os.Args[n-1] == splitExitMarker {
		var in splitExitInput
		input := json.NewDecoder(os.Stdin)
		splitCheck(t, input.Decode(&in))
		if in.Scenario != "exitBefore" && in.Scenario != "exitAfter" {
			t.Fatal("invalid interruption")
		}
		ring, err := vault.Load(in.KeyFile, 1)
		splitCheck(t, err)
		defer ring.Zero()
		keys := &keystore.Keystore{Vault: ring, Clock: clock.NewFake(time.UnixMilli(in.NowMS))}
		s := splitPreviewSource{path: in.Path, installation: in.Ref.InstallationID, version: in.Intent.ServerVersion, keys: keys}
		a := splitBackupAttempt{path: in.Path, dir: in.Dir, keys: keys, ref: in.Ref.IntentRef}
		refused := false
		exchange := func(pin splitrecovery.FlipRef, committed bool) bool {
			if committed {
				os.Exit(79)
			}
			// The parent must already have the reference before SQLite can commit.
			splitCheck(t, json.NewEncoder(os.Stdout).Encode(pin))
			var ack bool
			if input.Decode(&ack) != nil {
				t.Fatal("missing parent acknowledgement")
			}
			if !ack {
				refused = true
				return false
			}
			if in.Scenario == "exitBefore" {
				os.Exit(78)
			}
			return true
		}
		if in.HardExit {
			// Preserve the abrupt process exit before deferred reader and
			// writer closes, including the independent transfer controls.
			lock, err := instancelock.AcquireOffline(in.Path+".lock", nil)
			splitCheck(t, err)
			defer lock.Release()
			testSplitTransfer(t, s, a, in.Ref, in.Intent, true, exchange)
			t.Fatal("missed hard exit")
		}
		err = a.flipOriginal(t.Context(), in.Ref, in.Work, func(pin splitrecovery.FlipRef) error {
			if !exchange(pin, false) {
				return errors.New("supervisor refused")
			}
			return nil
		})
		if refused && err == errFlipUnknown {
			os.Exit(80)
		}
		if err == nil && in.Scenario == "exitAfter" {
			os.Exit(79)
		}
		t.Fatal("missed process interruption")
	}
	t.Parallel()
	seed := prepareRegisterSite(t, store.NewID("test"))
	t.Run("workerBeforeCommit", func(t *testing.T) {
		t.Parallel()
		seed.test(t, "exitBefore", "")
	})
	t.Run("keyLostDuringRetention", func(t *testing.T) {
		t.Parallel()
		seed.test(t, "exitAfter", "keyLostDuringRetention")
	})
	t.Run("lostExit", func(t *testing.T) {
		t.Parallel()
		seed.test(t, "exitAfter", "lostExit")
	})
	for _, scenario := range []string{"exitBefore", "exitAfter"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			seed.test(t, scenario, "hardExit")
		})
	}
}

// The external test parent owns this single-assignment reservation. It is
// outside both database paths but does not model whole-machine rollback.
func captureSplitExit(t *testing.T, s splitPreviewSource, ready *splitFreshPreparation, reservation, keyFile string, anchor *splitAnchorPin) splitPreparedObservation {
	ctx := t.Context()
	copyOfReady, old := *ready, *anchor
	state := filepath.Dir(reservation)
	got, err := s.anchorPrepared(ctx, ready, anchor, state, keyFile)
	splitCheck(t, err)
	if got.progress.order.Intent != ready.prepared.Intent || got.prepared.CombinedHead.Seq != anchor.seq || got.prepared.CombinedHead.Hash != anchor.hash {
		t.Fatal("unexpected prepared boundary")
	}
	if rejected, err := s.anchorPrepared(ctx, &copyOfReady, &old, state, keyFile); err != errAnchorRefused || rejected != (splitPreparedObservation{}) {
		t.Fatal("prepared boundary advanced twice")
	}
	return got
}

func checkSplitAnchorRefusals(t *testing.T, tx *sql.Tx, a splitBackupAttempt, anchor *splitAnchorPin, head audit.Head) error {
	t.Helper()
	ctx := t.Context()
	raw, err := os.ReadFile(a.path + ".audit-anchor")
	if err != nil {
		return err
	}
	for _, broken := range [][]byte{nil, raw[:len(raw)-1], append([]byte("bad\n"), raw...), append(append([]byte(nil), raw...), raw...)} {
		if _, err := readSplitAnchor(ctx, tx, bytes.NewReader(broken)); err != errAnchorRefused {
			return errors.New("damaged anchor history accepted")
		}
	}
	changed := *anchor
	changed.digest[0] ^= 1
	if changed.advance(ctx, tx, a, head) != errAnchorRefused {
		return errors.New("changed anchor prefix accepted")
	}
	other := *anchor
	other.file, err = os.Lstat(a.path)
	if err != nil || other.advance(ctx, tx, a, head) != errAnchorRefused {
		return errors.New("changed anchor identity accepted")
	}
	return nil
}

// The parent owns the fixture and holds the precommit pin in memory. This
// models loss of the writer only, not loss or rollback of a coordinator.
func runSplitExit(t *testing.T, in splitExitInput, observation splitPreparedObservation) splitrecovery.FlipRef {
	t.Helper()
	return runSplitWriter(t, in, func(ref splitrecovery.FlipRef) error {
		return observation.retainFlip(t.Context(), ref)
	})
}

func runSplitWriter(t *testing.T, in splitExitInput, propose func(splitrecovery.FlipRef) error) splitrecovery.FlipRef {
	t.Helper()
	want := 78
	if in.Scenario == "exitAfter" {
		want = 79
	}
	return runSplitChild(t, "TestSplitOriginalProcessExit", splitExitMarker, in, want, func(pin splitrecovery.FlipRef) bool {
		start := make(chan struct{})
		results := make(chan error, 2)
		for range 2 {
			go func() {
				<-start
				results <- propose(pin)
			}()
		}
		close(start)
		first, second := <-results, <-results
		return (first == nil) != (second == nil) && propose(pin) != nil
	})
}

func runSplitChild[T any](t *testing.T, test, marker string, in any, want int, check func(T) bool) T {
	t.Helper()
	return runSplitExchange(t, test, marker, in, want, true, check)
}

func runSplitExchange[T any](t *testing.T, test, marker string, in any, want int, acknowledge bool, check func(T) bool) T {
	t.Helper()
	return runSplitProcess(t, test, marker, in, want, acknowledge, check, nil)
}

func runSplitProcess[T any](t *testing.T, test, marker string, in any, want int, acknowledge bool, check func(T) bool, confirmed *[32]byte) T {
	t.Helper()
	exe, err := os.Executable()
	splitCheck(t, err)
	ctx, cancel := clock.WithTimeout(t.Context(), 10*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^"+test+"$", "--", marker)
	scratch := t.TempDir()
	cmd.Dir = scratch
	cmd.Env = []string{"TEMP=" + scratch, "TMP=" + scratch, "TMPDIR=" + scratch}
	input, err := cmd.StdinPipe()
	splitCheck(t, err)
	output, err := cmd.StdoutPipe()
	splitCheck(t, err)
	splitCheck(t, cmd.Start())
	var pin T
	enc := json.NewEncoder(input)
	dec := json.NewDecoder(io.LimitReader(output, 32768))
	ok := enc.Encode(in) == nil && dec.Decode(&pin) == nil && check != nil
	if ok {
		ack := check(pin)
		ok = ack == acknowledge && enc.Encode(ack) == nil
	}
	input.Close()
	var proposed [32]byte
	if ok && confirmed != nil {
		ok = want == 0 && dec.Decode(&proposed) == nil && proposed != [32]byte{}
	}
	if !ok {
		cancel()
	}
	_, readErr := io.Copy(io.Discard, output)
	err = cmd.Wait()
	var exit *exec.ExitError
	expected := want == 0 && err == nil || want != 0 && errors.As(err, &exit) && exit.ExitCode() == want
	if !ok || readErr != nil || ctx.Err() != nil || !expected {
		t.Fatalf("writer missed boundary: pin=%t, result=%v, context=%v", ok, err, ctx.Err())
	}
	if confirmed != nil {
		*confirmed = proposed
	}
	return pin
}

// Only this single-writer fixture excludes later effects independently.
func readSplitReservation(t *testing.T, a splitBackupAttempt, path string, w splitrecovery.FlipWitness) splitrecovery.FlipProgress {
	if splitrecovery.CheckFlipReservation(t.Context(), path, a.keys.Vault, w) != nil {
		return 0
	}
	return splitrecovery.FlipReserved
}

func testInterruptedCombined(t *testing.T, a splitBackupAttempt, pin splitrecovery.FlipRef, reservation string, anchor *splitAnchorPin) {
	ctx := t.Context()
	w, err := splitrecovery.ReadFlipWitness(ctx, a.dir, a.keys.Vault, pin)
	splitCheck(t, err)
	var observed splitrecovery.FlipEvidence
	splitCheck(t, a.withPrepared(ctx, pin.Prepared.Intent, func(tx *sql.Tx, path string, p splitrecovery.Prepared, e backup.CombinedEvidence) error {
		if p != pin.Prepared || e.ArchiveSHA256 != pin.ArchiveSHA256 || e.ReceiptSHA256 != pin.ReceiptSHA256 {
			return errors.New("prepared evidence changed")
		}
		h, err := splitSnapshotHead(ctx, tx)
		if err != nil || h != p.CombinedHead || h == w.FlipHead {
			return errors.New("unexpected audit after interruption")
		}
		mac, err := splitrecovery.CombinedProjectionMAC(ctx, tx, a.keys.Vault, p)
		if err != nil || !hmac.Equal(mac[:], w.CombinedProjectionMAC[:]) {
			return errors.New("combined state changed before commit")
		}
		i := p.Intent
		ref, err := approval.ReadSplitHandoff(ctx, a.keys.Vault, i.InstallationID, i.AttemptID, a.dir)
		if err != nil || ref.IntentRef != a.ref || ref.ChainHead != i.ChainHead || ref.Digest != pin.Digest {
			return errors.New("handoff changed")
		}
		s := splitPreviewSource{path: a.path, installation: i.InstallationID, keys: a.keys}
		row, err := s.authenticatedRegister(ctx, tx, ref, "staging_started", h)
		if err != nil {
			return err
		}
		var unique bool
		if tx.QueryRowContext(ctx, `SELECT count(*)=1 FROM main.split_attempts WHERE phase NOT IN ('aborted','completed')`).Scan(&unique) != nil || !unique {
			return errors.New("uncertain open attempt")
		}
		keyPath := filepath.Join(a.dir, "cell.key")
		box, digest, err := splitrecovery.ReadRedundantKey(ctx, a.dir, keyPath, a.keys.Vault, p)
		clear(box.WrappedDEK)
		clear(box.Ciphertext)
		if err != nil {
			return err
		}
		got, err := a.flipRef(row, p, e, keyPath, digest)
		if err != nil || got != pin {
			return errors.New("interrupted reference mismatch")
		}
		observed = splitrecovery.FlipEvidence{Ref: pin, WitnessVerified: true, HistoryVerified: true, OriginalHead: h, CombinedProjectionMAC: mac,
			Phase: row.phase.Phase, Revision: row.phase.Revision, AdmittedMS: row.phase.AdmittedMS, ChangedMS: row.phase.ChangedMS,
			PlatformPathSHA256: sha256.Sum256([]byte(path)), Evidence: splitrecovery.Evidence{InstallationID: i.InstallationID, DefaultID: i.TenantID, CellInstanceID: i.CellInstanceID, Original: inspectSplitDatabase(ctx, tx, a.path, a.keys)}}
		db, err := store.OpenReadOnly(ctx, path)
		if err != nil {
			return err
		}
		err = db.Tx(ctx, func(q *sql.Tx) error {
			observed.Platform = inspectSplitDatabase(ctx, q, path, a.keys)
			if store.CheckSplitInactive(ctx, tx, observed.Original.Role, i.InstallationID, i.AttemptID, i.ApprovalID) != nil ||
				store.CheckSplitInactive(ctx, q, observed.Platform.Role, i.InstallationID, i.AttemptID, i.ApprovalID) != nil {
				return errors.New("unexpected recovered combined or platform profile")
			}
			var readErr error
			observed.Tenants, readErr = store.ListTenants(ctx, q)
			if readErr != nil {
				return readErr
			}
			observed.PlatformHead, readErr = splitSnapshotHead(ctx, q)
			if readErr != nil {
				return readErr
			}
			observed.PlatformInventoryMAC, readErr = splitrecovery.PlatformInventoryMAC(ctx, q, a.keys.Vault, p)
			return readErr
		})
		return errors.Join(err, db.Close())
	}))
	observed.PreparationVerified = true // withPrepared and redundant key readback succeeded.
	if splitrecovery.DecideFlip(w, observed) != splitrecovery.Blocked {
		t.Fatal("accepted missing reservation")
	}
	observed.Progress = readSplitReservation(t, a, reservation, w)
	if splitrecovery.DecideFlip(w, observed) != splitrecovery.AbortPreparation {
		t.Fatal("unexpected precommit recovery decision")
	}
	testAbortSplit(t, a, w, observed, reservation, anchor)
}
