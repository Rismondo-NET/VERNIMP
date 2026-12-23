package app

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The temporary directory can be a small volume of its own. Running out of
// space there after the admission would leave the service stopped.
func TestSplitSpaceShort(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	database := filepath.Join(dir, "vernimp.db")
	for _, suffix := range []string{"", ".audit-anchor", "-wal"} {
		splitCheck(t, os.WriteFile(database+suffix, make([]byte, 1<<20), 0600))
	}
	const data, scratch = 12<<20 + splitSpaceMargin, 6<<20 + splitSpaceMargin
	for name, c := range map[string]struct {
		data, scratch uint64
		want          []string
	}{
		"enough":            {data, scratch, nil},
		"data directory":    {data - 1, scratch, []string{dir}},
		"temporary":         {data, scratch - 1, []string{splitScratch()}},
		"scratch not known": {data, 0, []string{splitScratch()}},
	} {
		short, err := splitSpaceShort(database, func(at string) (uint64, error) {
			if at == dir {
				return c.data, nil
			}
			if c.scratch == 0 {
				return 1 << 60, errors.New("not readable")
			}
			return c.scratch, nil
		})
		splitCheck(t, err)
		if got := slices.Sorted(maps.Keys(short)); !slices.Equal(got, c.want) {
			t.Errorf("%s: short in %v", name, got)
		}
	}
	if _, err := splitSpaceShort(filepath.Join(dir, "missing.db"), freeBytes); err == nil {
		t.Error("a missing database needs no space")
	}
}
