package app

import (
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type splitCrashPoint struct{ Point, KeyFile string }
type terminalInput struct {
	Crash                   splitCrashPoint
	Original, Platform, Dir string
	Ref                     splitrecovery.FlipRef
	Active                  audit.Head
	NowMS                   int64
}
type terminalPin struct {
	Head audit.Head
	MAC  [32]byte
	MS   int64
}

const terminalMarker = "split-terminal-writer"

// The coordinator retains both locks, publishes the expectation and acknowledges
// it before the child may commit. No writer result is used as commit evidence.
func (pub splitPublishedTest) interrupt(t *testing.T, a splitBackupAttempt, w splitrecovery.FlipWitness, active audit.Head, publish func(audit.Head, [32]byte, int64) error) {
	t.Helper()
	in := terminalInput{pub.crash, a.path, pub.path, a.dir, w.Ref, active, a.keys.Clock.Now().UnixMilli()}
	want := 84
	if in.Crash.Point == "afterA" || in.Crash.Point == "afterC" {
		want = 85
	}
	runSplitChild(t, "TestSplitTerminalProcessExit", terminalMarker, in, want, func(pin terminalPin) bool {
		return pin.MS == in.NowMS && publish(pin.Head, pin.MAC, pin.MS) == nil
	})
}

// No historical F/Q hashes, anchor pins, writer result or expected decision
// cross into this reader. The parent still retains the offline locks and ref.
func (pub splitPublishedTest) freshReader(t *testing.T, a splitBackupAttempt, ref splitrecovery.FlipRef, want splitrecovery.Decision) {
	in := terminalInput{splitCrashPoint{"read", pub.crash.KeyFile}, a.path, pub.path, a.dir, ref, audit.Head{}, a.keys.Clock.Now().UnixMilli()}
	runSplitChild(t, "TestSplitTerminalProcessExit", terminalMarker, struct {
		terminalInput
		Coordinator string
	}{in, pub.dir}, 86, func(got splitrecovery.Decision) bool { return got == want })
}

func TestSplitTerminalProcessExit(t *testing.T) {
	if n := len(os.Args); n >= 3 && os.Args[n-2] == "--" && os.Args[n-1] == terminalMarker {
		var in struct {
			terminalInput
			Coordinator string
		}
		dec := json.NewDecoder(os.Stdin)
		splitCheck(t, dec.Decode(&in))
		ring, err := vault.Load(in.Crash.KeyFile, 1)
		splitCheck(t, err)
		defer ring.Zero()
		w, err := splitrecovery.ReadFlipWitness(t.Context(), in.Dir, ring, in.Ref)
		splitCheck(t, err)
		keys := &keystore.Keystore{Vault: ring, Clock: clock.NewFake(time.UnixMilli(in.NowMS))}
		a := splitBackupAttempt{path: in.Original, dir: in.Dir, keys: keys, ref: w.Ref.Prepared.Intent.IntentRef}
		publish := func(h audit.Head, mac [32]byte, ms int64) error {
			if json.NewEncoder(os.Stdout).Encode(terminalPin{h, mac, ms}) != nil {
				return errors.New("terminal observation failed")
			}
			var ack bool
			if dec.Decode(&ack) != nil || !ack {
				return errors.New("terminal expectation not acknowledged")
			}
			if in.Crash.Point == "beforeA" || in.Crash.Point == "beforeC" {
				os.Exit(84)
			}
			return nil
		}
		committed := func() { os.Exit(85) }
		switch in.Crash.Point {
		case "read":
			got := a.readPair(t.Context(), in.Coordinator, in.Ref, nil)
			ring.Zero()
			splitCheck(t, json.NewEncoder(os.Stdout).Encode(got))
			var ack bool
			if dec.Decode(&ack) == nil && ack {
				os.Exit(86)
			}
		case "beforeA", "afterA":
			splitCheck(t, runPlatformWriter(t, a, in.Platform, w, committed, publish))
		case "beforeC", "afterC":
			splitCheck(t, runSplitCompletion(t.Context(), a, w, in.Active, committed, publish))
		}
		t.Fatal("missed terminal interruption")
	}
	t.Parallel()
	seed := prepareRegisterSite(t, store.NewID("test"))
	for _, point := range []string{"beforeA", "afterA", "beforeC", "afterC", "lostAck"} {
		t.Run(point, func(t *testing.T) {
			t.Parallel()
			seed.test(t, "exitAfter", point)
		})
	}
}
