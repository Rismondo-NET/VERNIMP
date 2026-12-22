package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Exercise the real dispatch preflight with pinned placeholders. No writer
// opens a database or proposes a flip, so retention cannot consume the guard.
func splitDispatchFixture(t *testing.T) (splitPreparedObservation, *splitAnchorPin) {
	t.Helper()
	root := t.TempDir()
	for _, name := range []string{"source", "attempt", "keys", "state", "state/reserved", "state/restart", filepath.Join("source", splitStageDir)} {
		splitCheck(t, os.Mkdir(filepath.Join(root, name), 0700))
	}
	path := filepath.Join(root, "source", "original.db")
	keyFile := filepath.Join(root, "keys", "placeholder")
	for _, name := range []string{path, keyFile, filepath.Join(root, "source", splitStageDir, "platform.db")} {
		splitCheck(t, os.WriteFile(name, nil, 0600))
	}
	file, err := os.Lstat(path)
	splitCheck(t, err)
	var key [vault.KeySize]byte
	_, err = rand.Read(key[:])
	splitCheck(t, err)
	ring, err := vault.New(1, key[:])
	clear(key[:])
	splitCheck(t, err)
	t.Cleanup(ring.Zero)
	keys := &keystore.Keystore{Clock: clock.NewFake(time.UnixMilli(1500)), Vault: ring}
	a := splitBackupAttempt{path: path, dir: filepath.Join(root, "attempt"), keys: keys}
	g, err := pinFlipGuard(a, file, filepath.Join(root, "state"), keyFile)
	splitCheck(t, err)
	version, err := store.LatestSchemaVersion()
	splitCheck(t, err)
	o := splitPreparedObservation{guard: g}
	o.progress.order.Spent.Plan = splitrecovery.Plan{
		IntentRef:      splitrecovery.IntentRef{AttemptID: store.NewID("split"), InstallationID: store.NewID("inst"), ApprovalID: store.NewID("apv")},
		CellInstanceID: store.NewID("inst"), TenantID: store.NewID("tenant"), TenantName: "Example", AdminID: store.NewID("usr"),
		ServerVersion: "1.0.0", SchemaVersion: version, PreviewMS: 1000, DeadlineMS: 2000,
		H0: audit.Head{Seq: 1, Rows: 1, Hash: strings.Repeat("a", 64)}, ProjectionSHA256: strings.Repeat("b", 64),
	}
	splitCheck(t, o.progress.order.Spent.Plan.CheckWindow(keys.Clock.Now()))
	head := audit.Head{Seq: 6, Rows: 6, Hash: strings.Repeat("c", 64)}
	o.prepared.CombinedHead = head
	raw := []byte("6 " + head.Hash + " 1\n")
	splitCheck(t, os.WriteFile(path+".audit-anchor", raw, 0600))
	g.anchor, err = os.Lstat(path + ".audit-anchor")
	splitCheck(t, err)
	g.digest = sha256.Sum256(raw)
	return o, &splitAnchorPin{file: g.anchor, seq: head.Seq, hash: head.Hash, stamp: 1, size: int64(len(raw)), digest: sha256.Sum256(raw)}
}

func TestSplitWriterDispatch(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"noProposal", "cancelled"} {
		t.Run(mode, func(t *testing.T) {
			o, anchor := splitDispatchFixture(t)
			duplicate := o
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			want := 1
			if mode == "cancelled" {
				cancel()
				want = 0
			}
			calls := 0
			run := func(context.Context, splitFlipWork, splitProposal) (*splitReceipt, error) {
				calls++
				return nil, nil
			}
			retain := func(splitStartExpectation) error {
				t.Fatal("completed without a proposal")
				return errFlipUnknown
			}
			if o.superviseMigration(ctx, anchor, run, retain) != errFlipUnknown || calls != want {
				t.Fatal("unexpected initial dispatch")
			}
			if duplicate.flipWork() == (splitFlipWork{}) {
				t.Fatal("another precondition masks dispatch reuse")
			}
			if duplicate.superviseMigration(t.Context(), anchor, run, retain) != errFlipUnknown || calls != want {
				t.Fatal("redispatched a copied observation")
			}
		})
	}
}

func TestSplitWriterExchange(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"success", "noProposal", "refused", "failedExit", "cancelled", "missingReceipt", "copiedReceipt"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			stop := errors.New("interrupted")
			var late splitProposal
			var ref splitrecovery.FlipRef
			calls := 0
			accept := func(context.Context, splitrecovery.FlipRef) error {
				calls++
				if mode == "refused" {
					return stop
				}
				return nil
			}
			run := splitWriterRun(func(_ context.Context, _ splitFlipWork, propose splitProposal) (*splitReceipt, error) {
				late = propose
				if mode == "noProposal" {
					return nil, nil
				}
				got, err := propose(ref)
				other, second := propose(ref)
				if (err == nil) != (mode != "refused") || (got != nil) != (err == nil) || second == nil || other != nil {
					t.Fatal("wrong or repeated acknowledgement")
				}
				switch mode {
				case "failedExit":
					return got, stop
				case "cancelled":
					cancel()
				case "missingReceipt":
					return nil, nil
				case "copiedReceipt":
					copy := *got
					return &copy, nil
				}
				return got, nil
			})
			if run.exchange(ctx, splitFlipWork{}, accept) != (mode == "success") {
				t.Fatal("incorrect completion decision")
			}
			want := 1
			if mode == "noProposal" {
				want = 0
			}
			if got, err := late(ref); got != nil || err == nil || calls != want {
				t.Fatal("retained outside the live exchange")
			}
		})
	}
	for _, mode := range []string{"inFlight", "panic", "goexit"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				checkSplitWriterDrain(t, mode)
			})
		})
	}
}

func TestSplitExchangeDeadline(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"retention", "exit"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var transport context.Context
				run := splitWriterRun(func(ctx context.Context, _ splitFlipWork, propose splitProposal) (*splitReceipt, error) {
					transport = ctx
					if _, ok := ctx.Deadline(); !ok {
						t.Fatal("unbounded writer")
					}
					got, err := propose(splitrecovery.FlipRef{})
					if mode == "retention" {
						if got != nil || err != errFlipUnknown {
							t.Fatal("acknowledged expired retention")
						}
					} else if err != nil || got == nil {
						t.Fatal("missing initial receipt")
					}
					<-ctx.Done()
					return got, nil
				})
				if run.exchange(t.Context(), splitFlipWork{}, func(ctx context.Context, _ splitrecovery.FlipRef) error {
					if ctx != transport {
						t.Fatal("retention escaped the writer deadline")
					}
					if mode == "retention" {
						<-ctx.Done()
					}
					return nil
				}) || transport.Err() != context.DeadlineExceeded {
					t.Fatal("writer timeout did not prevent completion")
				}
			})
		})
	}
}

func checkSplitWriterDrain(t *testing.T, mode string) {
	t.Helper()
	started := make(chan struct{})
	release := make(chan struct{})
	stop := errors.New("interrupted")
	var late splitProposal
	var ref splitrecovery.FlipRef
	var cancelled, rejected, exited, returned bool
	accept := func(scope context.Context, _ splitrecovery.FlipRef) error {
		close(started)
		<-scope.Done()
		cancelled = true
		<-release
		return nil
	}
	run := splitWriterRun(func(_ context.Context, _ splitFlipWork, propose splitProposal) (*splitReceipt, error) {
		late = propose
		go func() {
			got, err := propose(ref)
			rejected = got == nil && err != nil
		}()
		<-started
		switch mode {
		case "panic":
			panic(stop)
		case "goexit":
			runtime.Goexit()
		}
		return nil, nil
	})
	go func() {
		defer func() {
			exited = true
			if got := recover(); (mode == "panic" && got != stop) || (mode != "panic" && got != nil) {
				t.Error("unexpected transport failure")
			}
		}()
		if run.exchange(t.Context(), splitFlipWork{}, accept) {
			t.Error("completed with retention still pending")
		}
		returned = true
	}()
	// No goroutine can progress until the test releases the callback.
	synctest.Wait()
	if !cancelled || exited {
		t.Error("exchange must cancel and wait for pending retention")
	}
	close(release)
	synctest.Wait()
	if !exited || returned != (mode == "inFlight") || !rejected {
		t.Fatal("incorrect exchange outcome after draining retention")
	}
	if got, err := late(ref); got != nil || err == nil {
		t.Fatal("acknowledged a late proposal")
	}
}
