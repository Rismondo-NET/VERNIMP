package updates

import "os"

// EnsureRuntime creates the directory. The managed update never runs on
// Windows; the tests of the protocol use a temporary directory.
func EnsureRuntime(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return nil
}
