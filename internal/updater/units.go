package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"

	"github.com/Rismondo-NET/VERNIMP/internal/installer"
)

// managedUnits are the units an update refreshes, in the order the installer
// writes them. The three after the daemon's own are optional in a release (an
// older release has no updater units); a unit that the release does not ship is
// left as it is.
var managedUnits = []string{
	"vernimpd.service", "vernimpd-backup.service", "vernimpd-backup.timer",
	installer.UpdaterService, installer.UpdaterPath, installer.UpdateBackup, installer.UpdateRestore,
}

const maxUnit = 64 << 10

// installUnits makes the installed systemd units those of release version. The
// release tree is verified against the manifest digest that the journal
// recorded; each unit file is read through the verified tree and compared with
// its manifest hash. Only a unit whose content differs is replaced, by a
// temporary file and a rename in the unit directory, and systemd reloads once
// if any changed. Calling it again with the same release changes nothing. A
// rollback calls it for the previous release, which restores the old units.
func (h managedHost) installUnits(ctx context.Context, version, manifest string) error {
	if !validVersionName(version) {
		return errors.New("invalid release version for unit refresh")
	}
	if err := trustedDir(h.paths.units); err != nil {
		return err
	}
	dir := filepath.Join(h.paths.releases, version)
	b, err := installer.VerifyRelease(dir, h.arch)
	if err != nil {
		return err
	}
	defer b.Close()
	if b.Version != version || b.Digest() != manifest {
		return errors.New("release does not match the recorded manifest; units not refreshed")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	dataDir := filepath.Dir(h.cfg.Database)
	type change struct {
		name string
		data []byte
	}
	var changes []change
	for _, name := range managedUnits {
		entry := path.Join("deploy", name)
		want, ok := b.Files[entry]
		if !ok {
			continue
		}
		raw, err := readTreeFile(root, entry, maxUnit)
		if err != nil {
			return err
		}
		if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != want {
			return fmt.Errorf("unit %s differs from the release manifest", name)
		}
		data, err := installer.RenderUnit(name, raw, dataDir)
		if err != nil {
			return err
		}
		have, err := os.ReadFile(filepath.Join(h.paths.units, name))
		if err == nil && string(have) == string(data) {
			continue
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		changes = append(changes, change{name, data})
	}
	for _, c := range changes {
		if err := writeRootFile(h.paths.units, c.name, c.data, 0o644); err != nil {
			return err
		}
	}
	if len(changes) == 0 {
		return nil
	}
	return h.sys.ReloadUnits(ctx)
}

func readTreeFile(root *os.Root, name string, limit int64) ([]byte, error) {
	st, err := root.Lstat(name)
	if err != nil || !st.Mode().IsRegular() || st.Size() > limit {
		return nil, fmt.Errorf("release entry %q is not a bounded regular file", name)
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, fmt.Errorf("could not read bounded release file %q", name)
	}
	return b, nil
}

// writeRootFile replaces dir/name atomically with a root-written file.
func writeRootFile(dir, name string, data []byte, mode fs.FileMode) error {
	f, err := os.CreateTemp(dir, ".vernimp-unit-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		return err
	}
	return syncDir(dir)
}
