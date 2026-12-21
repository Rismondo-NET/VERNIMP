package cellpath

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestCellPath(t *testing.T) {
	data := t.TempDir()
	base := filepath.Join(data, "original.db")
	check := func(row store.Tenant, want string) {
		t.Helper()
		got, err := CellPath(base, row)
		if got != want || (want == "" && !errors.Is(err, ErrUnavailable)) || (want != "" && err != nil) {
			t.Fatalf("%+v: path %q, error %v, want %q", row, got, err, want)
		}
	}
	row := store.Tenant{ID: "cell-000", Default: true, Generation: 1}
	check(row, base)
	for _, id := range []string{"", "combined", "..", "x/y", `x\y`, "X", "-x", strings.Repeat("a", 129)} {
		check(store.Tenant{ID: id, Default: true, Generation: 1}, "")
	}
	check(store.Tenant{ID: row.ID, Default: true, Generation: 0}, "")
	row.Generation = 2
	check(row, "")
	for _, gen := range []string{"1", "2"} {
		if err := os.MkdirAll(filepath.Join(data, "tenants", row.ID, gen), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	check(row, filepath.Join(data, "tenants", row.ID, "2", "cell.db"))
	row.Default, row.Generation = false, 1
	check(row, filepath.Join(data, "tenants", row.ID, "1", "cell.db"))
}

func TestCellPathRejectsLinkedDirectories(t *testing.T) {
	row := store.Tenant{ID: "cell-000", Default: true, Generation: 2}
	for _, component := range []string{"tenants", filepath.Join("tenants", row.ID), filepath.Join("tenants", row.ID, "2")} {
		data := t.TempDir()
		if err := os.MkdirAll(filepath.Join(data, "tenants", row.ID, "2"), 0o700); err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(data, component)
		if err := os.Rename(dir, dir+"-real"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(dir+"-real", dir); err != nil {
			t.Fatal(err)
		}
		if got, err := CellPath(filepath.Join(data, "original.db"), row); got != "" || !errors.Is(err, ErrUnavailable) {
			t.Fatalf("linked %s: %q, %v", component, got, err)
		}
	}
}
