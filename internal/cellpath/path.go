package cellpath

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

var ErrUnavailable = errors.New("cell path unavailable")
var cellComponent = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,127}$`)

// ValidID checks one local tenant component, not the presence of its files.
func ValidID(id string) bool {
	return cellComponent.MatchString(id) && filepath.IsLocal(id) && id != "combined"
}

// CellPath resolves a registry generation below the configured database's
// directory. Only the original default uses the configured file itself.
// Check each derived directory without following links. Callers check the
// database separately: a rollback may find it temporarily absent.
func CellPath(base string, row store.Tenant) (string, error) {
	if !ValidID(row.ID) || row.Generation < 1 {
		return "", ErrUnavailable
	}
	if row.Default && row.Generation == 1 {
		return base, nil
	}
	dir := filepath.Dir(base)
	for _, component := range []string{"tenants", row.ID, strconv.Itoa(row.Generation)} {
		dir = filepath.Join(dir, component)
		if info, err := os.Lstat(dir); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return "", ErrUnavailable
		}
	}
	return filepath.Join(dir, "cell.db"), nil
}
