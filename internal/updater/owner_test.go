package updater

import (
	"os"
	"testing"
)

// asRoot lets the temporary tree of the unprivileged test user stand in for the
// root-owned host directories.
func asRoot(t *testing.T) {
	t.Helper()
	old := trustedOwner
	trustedOwner = uint32(os.Getuid())
	t.Cleanup(func() { trustedOwner = old })
}
