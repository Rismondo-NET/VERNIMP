package updater

import (
	"errors"
	"os"
)

// trustedOwner exists so that the shared tests compile; Windows has no owner check.
var trustedOwner uint32

const openNoFollow = 0

// Windows has no root owner; the managed update never runs here. The test
// workstation exercises the parsing and range rules only.
func ownedByRoot(os.FileInfo) bool { return true }

func trustedDir(name string) error {
	if st, err := os.Lstat(name); err != nil || !st.IsDir() {
		return errors.New("untrusted host directory")
	}
	return nil
}
