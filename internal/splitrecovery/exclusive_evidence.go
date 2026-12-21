package splitrecovery

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"runtime"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// A fixed pending name reserves the slot during staging. Unlike evidenceFile,
// an interrupted stage blocks a new write. All names and purposes are constants.
type exclusiveEvidence struct {
	name, pending, purpose string
}

func privateEvidenceEntry(st os.FileInfo) bool {
	return runtime.GOOS == "windows" || st.Mode().Perm()&0077 == 0
}

func openEvidenceRoot(dir string, installation *vault.Vault) (*os.Root, error) {
	if installation == nil || installation.CurrentVersion() == 0 || !validRedundantKeyDir(dir) {
		return nil, errEvidence
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || !privateEvidenceEntry(st) {
		return nil, errEvidence
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, errEvidence
	}
	if got, err := root.Stat("."); err != nil || !os.SameFile(st, got) || !privateEvidenceEntry(got) {
		root.Close()
		return nil, errEvidence
	}
	return root, nil
}

func (e exclusiveEvidence) publish(ctx context.Context, root *os.Root, installation *vault.Vault, body []byte) error {
	return e.publishGuarded(ctx, root, installation, body, nil)
}

// A coordinator decision rechecks its shared claim and predecessor after the
// staged readback. A failed check leaves the interrupted stage untouched.
func (e exclusiveEvidence) publishGuarded(ctx context.Context, root *os.Root, installation *vault.Vault, body []byte, beforeLink func() bool) error {
	if _, err := root.Lstat(e.name); !errors.Is(err, os.ErrNotExist) || len(body) == 0 || len(body) > maxEvidenceSize-sha256.Size {
		return errEvidence
	}
	tag, err := installation.MAC(e.purpose, body)
	defer clear(tag)
	if err != nil || len(tag) != sha256.Size || ctx.Err() != nil {
		return errEvidence
	}
	// Never adopt or clean up another writer's stage, even if it authenticates.
	f, err := root.OpenFile(e.pending, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return errEvidence
	}
	if _, err := root.Lstat(e.name); !errors.Is(err, os.ErrNotExist) {
		// A slower contender may have missed the winning link and opened
		// its own empty stage after the winner cleaned up. Only discard
		// that never-written entry, not an interrupted publication.
		created, statErr := f.Stat()
		if closeErr := f.Close(); err == nil && statErr == nil && closeErr == nil {
			current, lookupErr := root.Lstat(e.pending)
			if lookupErr == nil && current.Size() == 0 && os.SameFile(created, current) && root.Remove(e.pending) == nil {
				_ = syncEvidenceDir(root)
			}
		}
		return errEvidence
	}
	_, err = f.Write(body)
	if err == nil {
		_, err = f.Write(tag)
	}
	if errors.Join(err, f.Sync(), f.Close(), syncEvidenceDir(root)) != nil {
		return errEvidence
	}
	staged, _, err := e.read(root, e.pending, installation)
	if err != nil || !bytes.Equal(staged, body) || ctx.Err() != nil || beforeLink != nil && !beforeLink() {
		return errEvidence
	}
	// The link, not the absence checks, decides exclusive publication. Never
	// remove the final name, including on sync or cleanup errors.
	if root.Link(e.pending, e.name) != nil || syncEvidenceDir(root) != nil ||
		root.Remove(e.pending) != nil || syncEvidenceDir(root) != nil {
		return errEvidence
	}
	return nil
}

func syncEvidenceDir(root *os.Root) error {
	if runtime.GOOS == "windows" {
		return nil // payload Sync only; no directory flush on this platform
	}
	d, err := root.Open(".")
	if err != nil {
		return errEvidence
	}
	return errors.Join(d.Sync(), d.Close())
}

// Authenticate and hash the same bounded read, including the raw tag in the
// file digest. The caller compares the body to its canonical expectation.
func (e exclusiveEvidence) read(root *os.Root, name string, installation *vault.Vault) ([]byte, [32]byte, error) {
	st, err := root.Lstat(name)
	if err != nil || !st.Mode().IsRegular() || !privateEvidenceEntry(st) || st.Size() <= sha256.Size || st.Size() > maxEvidenceSize {
		return nil, [32]byte{}, errEvidence
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, [32]byte{}, errEvidence
	}
	if opened, err := f.Stat(); err != nil || !os.SameFile(st, opened) || !privateEvidenceEntry(opened) || opened.Size() != st.Size() {
		f.Close()
		return nil, [32]byte{}, errEvidence
	}
	raw, err := io.ReadAll(io.LimitReader(f, st.Size()+1))
	if closeErr := f.Close(); err != nil || closeErr != nil || int64(len(raw)) != st.Size() {
		return nil, [32]byte{}, errEvidence
	}
	if after, err := root.Lstat(name); err != nil || !os.SameFile(st, after) || !privateEvidenceEntry(after) ||
		after.Size() != st.Size() || !after.ModTime().Equal(st.ModTime()) {
		return nil, [32]byte{}, errEvidence
	}
	body := raw[:len(raw)-sha256.Size]
	tag, err := installation.MAC(e.purpose, body)
	defer clear(tag)
	if err != nil || !hmac.Equal(tag, raw[len(body):]) {
		return nil, [32]byte{}, errEvidence
	}
	return body, sha256.Sum256(raw), nil
}
