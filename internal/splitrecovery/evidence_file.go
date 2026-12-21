package splitrecovery

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const maxEvidenceSize = 16 << 10 // including raw MAC

var errEvidence = errors.New("unconfirmed offline migration evidence")

// Both fields are package constants at the call site, never file inputs.
type evidenceFile struct {
	name, purpose string
}

func evidenceLocation(dir string, installation *vault.Vault) bool {
	if installation == nil || installation.CurrentVersion() == 0 || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return false
	}
	st, err := os.Lstat(dir)
	return err == nil && st.IsDir() && (runtime.GOOS == "windows" || st.Mode().Perm()&0077 == 0)
}

// write accepts only a validated canonical body. The caller must recheck the
// published evidence and all its bindings before reporting success.
func (e evidenceFile) write(ctx context.Context, dir string, installation *vault.Vault, body []byte) error {
	if !evidenceLocation(dir, installation) || len(body) == 0 || len(body) > maxEvidenceSize-sha256.Size {
		return errEvidence
	}
	if _, err := os.Lstat(filepath.Join(dir, e.name)); !errors.Is(err, os.ErrNotExist) {
		return errEvidence
	}
	tag, err := installation.MAC(e.purpose, body)
	if err != nil {
		return errEvidence
	}
	return e.publish(ctx, dir, installation, body, append(body, tag...))
}

func (e evidenceFile) publish(ctx context.Context, dir string, installation *vault.Vault, expected, raw []byte) (result error) {
	f, err := os.CreateTemp(dir, "."+e.name+"-*")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, os.Remove(f.Name())) }()
	_, err = f.Write(raw)
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	if staged, err := e.read(f.Name(), installation); err != nil || !bytes.Equal(staged, expected) {
		return errEvidence
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// The link, not the earlier absence check, decides concurrent creation.
	if err := os.Link(f.Name(), filepath.Join(dir, e.name)); err != nil {
		return err
	}
	// Windows can flush the payload but not the directory handle.
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// read authenticates before any decoding. The caller checks canonical encoding.
func (e evidenceFile) read(path string, installation *vault.Vault) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() <= sha256.Size || st.Size() > maxEvidenceSize ||
		(runtime.GOOS != "windows" && st.Mode().Perm()&0077 != 0) {
		return nil, errEvidence
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errEvidence
	}
	defer f.Close()
	if opened, err := f.Stat(); err != nil || !os.SameFile(st, opened) {
		return nil, errEvidence
	}
	raw, err := io.ReadAll(io.LimitReader(f, st.Size()+1))
	if err != nil || int64(len(raw)) != st.Size() {
		return nil, errEvidence
	}
	if after, err := os.Lstat(path); err != nil || !os.SameFile(st, after) || st.Size() != after.Size() {
		return nil, errEvidence
	}
	body := raw[:len(raw)-sha256.Size]
	tag, err := installation.MAC(e.purpose, body)
	if err != nil || !hmac.Equal(tag, raw[len(body):]) {
		return nil, errEvidence
	}
	return body, nil
}
