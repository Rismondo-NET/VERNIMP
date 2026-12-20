package instancelock

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

const offlineExitChild = "synthetic-offline-set-holder"
const offlineExitCode = 81

func offlineExitPaths(dir string) (string, []string) {
	return filepath.Join(dir, "platform.db.lock"), []string{filepath.Join(dir, "b.db.lock"), filepath.Join(dir, "c.db.lock")}
}

func TestAcquireOfflineSetProcessExit(t *testing.T) {
	if n := len(os.Args); n >= 3 && os.Args[n-2] == "--" && os.Args[n-1] == offlineExitChild {
		// Create our own synthetic files, never accept lock paths as arguments.
		dir := t.TempDir()
		platform, cells := offlineExitPaths(dir)
		held, err := AcquireOfflineSet(platform, cells, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer held.Release() // keep handles live; os.Exit deliberately bypasses this
		var ack bool
		if json.NewEncoder(os.Stdout).Encode(dir) != nil || json.NewDecoder(os.Stdin).Decode(&ack) != nil || !ack {
			t.Fatal("missing parent acknowledgement")
		}
		os.Exit(offlineExitCode)
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	scratch := t.TempDir()
	ctx, cancel := clock.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestAcquireOfflineSetProcessExit$", "--", offlineExitChild)
	cmd.Dir = scratch
	cmd.Env = []string{"TEMP=" + scratch, "TMP=" + scratch, "TMPDIR=" + scratch}
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			cancel()
			_ = cmd.Wait()
		}
	}()

	var dir string
	if json.NewDecoder(io.LimitReader(output, 32768)).Decode(&dir) != nil {
		t.Fatal("child did not confirm acquisition")
	}
	rel, err := filepath.Rel(scratch, dir)
	if err != nil || rel == "." || !filepath.IsLocal(rel) {
		t.Fatal("child fixture outside scratch directory")
	}
	platform, cells := offlineExitPaths(dir)
	all := append([]string{platform}, cells...)
	if set, err := AcquireOfflineSet(platform, cells, nil); set != nil || !errors.Is(err, ErrHeld) {
		_ = set.Release()
		t.Fatal("expected contention on the child's platform")
	}

	// An identical set stops on the platform. Force a late conflict too, and
	// demonstrate rollback of both earlier locks before the child can exit.
	other := filepath.Join(dir, "other.db.lock")
	free := filepath.Join(dir, "a.db.lock")
	var created []string
	partial, err := AcquireOfflineSet(other, []string{cells[0], free}, func(f *os.File) error {
		created = append(created, f.Name())
		return nil
	})
	if partial != nil || !errors.Is(err, ErrHeld) || !slices.Equal(created, []string{other, free}) {
		_ = partial.Release()
		t.Fatal("expected two successful acquisitions before the child's busy cell")
	}
	checkOfflineFree(t, other, free)
	for _, path := range all {
		checkOfflineHeld(t, path)
	}

	if json.NewEncoder(input).Encode(true) != nil || input.Close() != nil {
		t.Fatal("could not signal child exit")
	}
	_, readErr := io.Copy(io.Discard, output)
	err = cmd.Wait()
	var exit *exec.ExitError
	if ctx.Err() != nil || readErr != nil || !errors.As(err, &exit) || exit.ExitCode() != offlineExitCode {
		t.Fatalf("child missed abrupt exit: %v", err)
	}
	// No deletion, retry or delay: acquire the same existing files at once.
	set, err := AcquireOfflineSet(platform, cells, func(*os.File) error { return errors.New("missing child lock file") })
	if err != nil {
		t.Fatal(err)
	}
	defer set.Release()
	for _, path := range all {
		checkOfflineHeld(t, path)
	}
	if err := set.Release(); err != nil {
		t.Fatal(err)
	}
	checkOfflineFree(t, all...)
}
