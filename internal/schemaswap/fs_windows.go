package schemaswap

// Without an atomic exchange there is no safe way to replace the set, so every
// effect is refused.
func platform() fileSystem { return unsupportedFS{} }

type unsupportedFS struct{}

func (unsupportedFS) supported() error                      { return ErrUnsupported }
func (unsupportedFS) checkDir(string) error                 { return ErrUnsupported }
func (unsupportedFS) stat(string) (fileInfo, bool, error)   { return fileInfo{}, false, ErrUnsupported }
func (unsupportedFS) exchange(string, string, string) error { return ErrUnsupported }
func (unsupportedFS) hash(string, bool) ([32]byte, fileInfo, error) {
	return [32]byte{}, fileInfo{}, ErrUnsupported
}
func (unsupportedFS) copyNew(string, string, uint32) ([32]byte, error) {
	return [32]byte{}, ErrUnsupported
}
