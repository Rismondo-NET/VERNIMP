package splitrecovery

import (
	"bytes"
	"crypto/rand"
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
	processMarker   = "split-recovery-test-child"
	interruptedExit = 73
)

func TestEvidenceProcessChange(t *testing.T) {
	if len(os.Args) >= 4 && os.Args[len(os.Args)-3] == "--" && os.Args[len(os.Args)-2] == processMarker {
		evidenceChild(t, os.Args[len(os.Args)-1])
		return
	}
	for _, scenario := range []string{"interrupted", "complete"} {
		t.Run(scenario, func(t *testing.T) {
			dir := intentDir(t)
			key := make([]byte, vault.KeySize)
			defer clear(key)
			if _, err := rand.Read(key); err != nil {
				t.Fatal("could not generate test key")
			}
			// Run waits for the writer to exit. No vault or return value from
			// that process is available to the reader.
			runEvidenceChild(t, dir, key, "write-"+scenario)
			names := []string{intentFile}
			if scenario == "complete" {
				names = append(names, preparedFile)
			}
			checkIntentFiles(t, dir, names...)
			type snapshot struct {
				info os.FileInfo
				data []byte
			}
			before := make(map[string]snapshot)
			for _, name := range names {
				info, err := os.Lstat(filepath.Join(dir, name))
				if err != nil || !info.Mode().IsRegular() {
					t.Fatal("missing regular evidence file after writer exit")
				}
				before[name] = snapshot{info, preparedBytes(t, dir, name)}
			}
			runEvidenceChild(t, dir, key, "read-"+scenario)
			checkIntentFiles(t, dir, names...)
			for name, old := range before {
				info, err := os.Lstat(filepath.Join(dir, name))
				if err != nil || !os.SameFile(old.info, info) || !old.info.ModTime().Equal(info.ModTime()) ||
					!bytes.Equal(old.data, preparedBytes(t, dir, name)) {
					t.Fatal("reader changed existing migration evidence")
				}
			}
		})
	}
}

func runEvidenceChild(t *testing.T, dir string, key []byte, phase string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal("could not locate the test executable")
	}
	ctx, cancel := clock.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestEvidenceProcessChange$", "--", processMarker, phase)
	cmd.Dir = dir
	// Coverage teardown needs writable scratch space. Keep it outside the
	// evidence directory and never inherit the parent's environment.
	scratch := t.TempDir()
	cmd.Env = []string{"TEMP=" + scratch, "TMP=" + scratch, "TMPDIR=" + scratch}
	cmd.Stdin = bytes.NewReader(key)
	var out bytes.Buffer
	cmd.Stdout = &out
	err = cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("%s child did not finish in time", phase)
	}
	if phase == "write-interrupted" {
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != interruptedExit {
			t.Fatal("writer did not stop at the intended interruption point")
		}
	} else if err != nil {
		t.Fatalf("%s child failed", phase)
	}
	// A successful test binary with no matching test must never count as proof.
	if !bytes.Contains(out.Bytes(), []byte(processMarker+":"+phase+"\n")) {
		t.Fatalf("%s child did not confirm the expected boundary", phase)
	}
}

func evidenceChild(t *testing.T, phase string) {
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal("missing attempt directory")
	}
	key := make([]byte, vault.KeySize)
	_, err = io.ReadFull(os.Stdin, key)
	if err != nil {
		clear(key)
		t.Fatal("missing test key input")
	}
	v, err := vault.New(1, key)
	clear(key)
	if err != nil {
		t.Fatal("could not initialize test vault")
	}
	defer v.Zero()
	// Each process reconstructs its own synthetic expectations, never from disk.
	p := testPrepared()
	ctx := t.Context()
	switch phase {
	case "write-interrupted", "write-complete":
		if err := WriteIntent(ctx, dir, v, p.Intent); err != nil {
			t.Fatal("intent not confirmed")
		}
		if phase == "write-complete" {
			if err := WritePrepared(ctx, dir, v, p); err != nil {
				t.Fatal("preparation not confirmed")
			}
		}
	case "read-interrupted", "read-complete":
		i, err := ReadIntent(ctx, dir, v, p.Intent.IntentRef)
		if err != nil || i != p.Intent {
			t.Fatal("original intent not recovered in fresh process")
		}
		err = CheckPrepared(ctx, dir, v, p)
		if phase == "read-interrupted" && err != errPrepared {
			t.Fatal("missing completion did not block recovery")
		}
		if phase == "read-complete" && err != nil {
			t.Fatal("completed preparation not recovered in fresh process")
		}
	default:
		t.Fatal("unknown test phase")
	}
	if _, err := io.WriteString(os.Stdout, processMarker+":"+phase+"\n"); err != nil {
		t.Fatal("could not confirm test phase")
	}
	if phase == "write-interrupted" {
		v.Zero()
		os.Exit(interruptedExit) // no deferred cleanup or second publication
	}
}
