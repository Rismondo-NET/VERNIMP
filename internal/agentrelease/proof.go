package agentrelease

import (
	"errors"
	"os"
)

// signatureLimit matches updates.SignatureLimit, the size bound of every
// detached release signature.
const signatureLimit = 4096

// ErrNoSignature applies only when the installed release is readable but
// the corresponding detached signature is absent.
var ErrNoSignature = errors.New("installed release has no recorded publisher signature")

// SignatureFile is the name of the root-written copy of a release's verified
// detached publisher signature. It sits beside the release directory, because
// the release tree holds exactly the files its manifest lists.
func SignatureFile(release string) string { return release + ".sig.json" }

// Proof returns the exact manifest bytes of an installed release and the
// detached signature that root recorded when it verified that release. It
// authenticates nothing: agents verify both with their own publisher pins.
func (c Catalog) Proof(want Artifact) ([]byte, []byte, error) {
	root, err := c.open(want.Release)
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()
	have, err := metadata(root, want.Release, want.Platform)
	if err != nil || have != want {
		return nil, nil, errors.New("installed agent metadata changed")
	}
	manifest, err := read(root, "release-manifest.json", 1<<20)
	if err != nil {
		return nil, nil, err
	}
	dir, err := os.OpenRoot(c.Directory)
	if err != nil {
		return nil, nil, err
	}
	defer dir.Close()
	signature, err := read(dir, SignatureFile(want.Release), signatureLimit)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, ErrNoSignature
	}
	if err != nil {
		return nil, nil, err
	}
	return manifest, signature, nil
}
