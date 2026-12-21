package cellpath

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestCellPathRejectsDirectoryAlias(t *testing.T) {
	row := store.Tenant{ID: "cell-001", Generation: 1}
	for _, alias := range []string{"tenants", filepath.Join("tenants", row.ID), filepath.Join("tenants", row.ID, "1")} {
		name := filepath.Base(alias)
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "tenants", row.ID, "1")
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			base := filepath.Join(root, "original.db")
			if path, err := CellPath(base, row); err != nil || path != filepath.Join(dir, "cell.db") {
				t.Fatal("ordinary directory refused")
			}
			dir = filepath.Join(root, alias)
			parent := filepath.Dir(dir)
			if err := os.Rename(dir, filepath.Join(parent, "real")); err != nil {
				t.Fatal(err)
			}
			if runtime.GOOS == "windows" {
				cmd := exec.Command("cmd", "/d", "/c", "mklink", "/J", name, "real")
				cmd.Dir = parent
				if err := cmd.Run(); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Symlink("real", dir); err != nil {
				t.Fatal(err)
			}
			if path, err := CellPath(base, row); path != "" || !errors.Is(err, ErrUnavailable) {
				t.Fatal("accepted directory alias")
			}
		})
	}
}
