package splitrecovery

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestFlipProcessExitBeforeCommit(t *testing.T) {
	const marker = "split-flip-test-writer"
	const interrupted = 76
	key := make([]byte, vault.KeySize)
	defer clear(key)
	if len(os.Args) >= 3 && os.Args[len(os.Args)-2] == "--" && os.Args[len(os.Args)-1] == marker {
		dir, err := os.Getwd()
		if err != nil {
			t.Fatal("missing private attempt directory")
		}
		if _, err := io.ReadFull(os.Stdin, key); err != nil {
			t.Fatal("missing synthetic key input")
		}
		v, err := vault.New(1, key)
		clear(key)
		if err != nil {
			t.Fatal("could not initialize writer")
		}
		w := testFlip(t)
		ctx := t.Context()
		if WriteIntent(ctx, dir, v, w.Ref.Prepared.Intent) != nil || WritePrepared(ctx, dir, v, w.Ref.Prepared) != nil ||
			WriteFlipWitness(ctx, dir, v, w) != nil {
			t.Fatal("could not publish synthetic precommit evidence")
		}
		v.Zero()
		os.Exit(interrupted) // no database commit or response to the caller
	}

	dir, scratch := intentDir(t), t.TempDir()
	if _, err := rand.Read(key); err != nil {
		t.Fatal("could not generate test key")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal("could not locate test executable")
	}
	ctx, cancel := clock.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestFlipProcessExitBeforeCommit$", "--", marker)
	cmd.Dir = dir
	cmd.Env = []string{"TEMP=" + scratch, "TMP=" + scratch, "TMPDIR=" + scratch}
	cmd.Stdin = bytes.NewReader(key)
	var exit *exec.ExitError
	if err := cmd.Run(); ctx.Err() != nil || !errors.As(err, &exit) || exit.ExitCode() != interrupted {
		t.Fatal("writer did not reach the precommit interruption")
	}

	// The reader has no map, writer vault or successful commit result.
	v, err := vault.New(1, key)
	if err != nil {
		t.Fatal("could not initialize reader")
	}
	defer v.Zero()
	w := testFlip(t)
	before := preparedBytes(t, dir, flipFile)
	if got, err := ReadFlipWitness(ctx, dir, v, w.Ref); err != nil || got != w {
		t.Fatal("precommit expectation not recovered across process exit")
	}
	if !bytes.Equal(before, preparedBytes(t, dir, flipFile)) {
		t.Fatal("reader modified precommit evidence")
	}
	checkIntentFiles(t, dir, flipFile, intentFile, preparedFile)
}
