package approval

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	handoffProcessMarker   = "split-handoff-file-child"
	handoffInterruptedExit = 75
)

func TestSplitHandoffFileProcessChange(t *testing.T) {
	if n := len(os.Args); n >= 4 && os.Args[n-3] == "--" && os.Args[n-2] == handoffProcessMarker {
		handoffFileChild(t, os.Args[n-1])
		return
	}
	for _, scenario := range []string{"before-link", "after-link", "complete"} {
		t.Run(scenario, func(t *testing.T) {
			// The parent supplies all pins before the writer exists. Neither its
			// return value nor the on-disk bytes establish the reader's inputs.
			dir := newHandoffDirectory(t)
			_, ref := orderFixture(t)
			key := make([]byte, vault.KeySize)
			defer clear(key)
			if _, err := rand.Read(key); err != nil {
				t.Fatal("test key generation failed")
			}
			runHandoffChild(t, dir, key, ref, "write-"+scenario)
			name := splitHandoffFile
			if scenario == "before-link" {
				name = splitHandoffPending
			}
			unchanged := checkHandoffOnly(t, dir, name)
			runHandoffChild(t, dir, key, ref, "read-"+scenario)
			unchanged()
		})
	}
}

func runHandoffChild(t *testing.T, dir string, key []byte, ref SplitOrderRef, phase string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal("test executable unavailable")
	}
	pins, err := json.Marshal(ref)
	if err != nil {
		t.Fatal("test reference encoding failed")
	}
	ctx, cancel := clock.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestSplitHandoffFileProcessChange$", "--", handoffProcessMarker, phase)
	cmd.Dir = dir
	scratch := t.TempDir()
	cmd.Env = []string{"TEMP=" + scratch, "TMP=" + scratch, "TMPDIR=" + scratch, "GOMAXPROCS=2"}
	cmd.Stdin = io.MultiReader(bytes.NewReader(key), bytes.NewReader(pins))
	var out bytes.Buffer
	cmd.Stdout = &out
	err = cmd.Run() // wait for writer termination before starting the reader
	if ctx.Err() != nil {
		t.Fatalf("%s child exceeded deadline", phase)
	}
	if phase == "write-before-link" || phase == "write-after-link" {
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != handoffInterruptedExit {
			t.Fatalf("%s did not interrupt publication", phase)
		}
	} else if err != nil {
		t.Fatalf("%s child failed", phase)
	}
	if !bytes.Contains(out.Bytes(), []byte(handoffProcessMarker+":"+phase+"\n")) {
		t.Fatalf("%s child did not confirm the publication boundary", phase)
	}
}

func handoffFileChild(t *testing.T, phase string) {
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal("test directory unavailable")
	}
	key := make([]byte, vault.KeySize)
	if _, err := io.ReadFull(os.Stdin, key); err != nil {
		clear(key)
		t.Fatal("missing test key")
	}
	v, err := vault.New(1, key)
	clear(key)
	if err != nil {
		t.Fatal("test vault unavailable")
	}
	defer v.Zero()
	var ref SplitOrderRef
	if json.NewDecoder(os.Stdin).Decode(&ref) != nil {
		t.Fatal("missing independent reference")
	}
	confirm := func() {
		if _, err := io.WriteString(os.Stdout, handoffProcessMarker+":"+phase+"\n"); err != nil {
			t.Fatal("could not confirm phase")
		}
	}
	switch phase {
	case "write-before-link", "write-after-link":
		name := splitHandoffPending
		if phase == "write-after-link" {
			name = splitHandoffFile
		}
		// Exit inside WriteSplitHandoff, before link or before final readback.
		// No normal return, deferred cleanup or retry in the writer process.
		ctx := handoffBoundary{t.Context(), filepath.Join(dir, name), func() {
			v.Zero()
			confirm()
			os.Exit(handoffInterruptedExit)
		}}
		_ = WriteSplitHandoff(ctx, v, ref, dir)
		t.Fatal("writer returned before the interruption")
	case "write-complete":
		if WriteSplitHandoff(t.Context(), v, ref, dir) != nil {
			t.Fatal("handoff not confirmed")
		}
	case "read-before-link":
		rejectHandoffRead(t, v, ref, dir)
	case "read-after-link", "read-complete":
		got, err := ReadSplitHandoff(t.Context(), v, ref.InstallationID, ref.AttemptID, dir)
		if err != nil || got != ref {
			t.Fatal("fresh reader did not recover original handoff")
		}
	default:
		t.Fatal("unknown handoff phase")
	}
	confirm()
}
