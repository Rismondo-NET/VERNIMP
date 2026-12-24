package backup

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
)

// Root hands the restored files to the service, never a file elsewhere.
func TestAFileElsewhereIsNotHandedOver(t *testing.T) {
	t.Parallel()
	outside, path := filepath.Join(t.TempDir(), "passwd"), filepath.Join(t.TempDir(), "vernimp.db")
	if err := errors.Join(os.WriteFile(outside, []byte("root's own file"), 0o600), os.Link(outside, path)); err != nil {
		t.Fatal(err)
	}
	given := 0
	own := func(*os.File) error { given++; return nil }
	if err := finishFile(path, own); !errors.Is(err, instancelock.ErrNotPlain) || given != 0 {
		t.Errorf("handed over %d times, %v", given, err)
	}
	if err := errors.Join(os.Remove(outside), finishFile(path, own)); err != nil || given != 1 {
		t.Errorf("the restored file: handed over %d times, %v", given, err)
	}
}
