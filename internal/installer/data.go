package installer

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"strconv"
	"strings"
)

const dataMarker = ".vernimp-data-id"

var (
	markerPattern   = regexp.MustCompile(`^[0-9a-f]{32}$`)
	errDataIdentity = errors.New("the recorded data directory cannot be identified (restored or moved storage, a replaced directory or a lost marker). If it holds this instance's own data, stop the service and run `vernimp-installer repair --rebind-data`; otherwise inspect the installation before continuing")
)

func dataIdentity(raw string) (ino uint64, marker string, ok bool) {
	if rest, marked := strings.CutPrefix(raw, "marker:"); marked {
		n, token, found := strings.Cut(rest, ":")
		ino, err := strconv.ParseUint(n, 10, 64)
		return ino, token, found && err == nil && ino != 0 && markerPattern.MatchString(token)
	}
	dev, n, found := strings.Cut(raw, ":")
	_, devErr := strconv.ParseUint(dev, 10, 64)
	ino, inoErr := strconv.ParseUint(n, 10, 64)
	return ino, "", found && devErr == nil && inoErr == nil && ino != 0
}

func legacyID(st fileState) string { return fmt.Sprintf("%d:%d", st.dev, st.ino) }

func (c *command) checkDataIdentity(name string, s *installState) error {
	_, err := c.identifiedData(name, s)
	return err
}

func (c *command) identifiedData(name string, s *installState) (fileState, error) {
	ino, marker, valid := dataIdentity(s.DataIdentity)
	if !valid || c.host.trustedParent(name) != nil {
		return fileState{}, errDataIdentity
	}
	st, err := c.host.inspect(name)
	if err != nil || !st.mode.IsDir() || st.ino != ino {
		return fileState{}, errDataIdentity
	}
	if marker == "" {
		if legacyID(st) != s.DataIdentity {
			return fileState{}, errDataIdentity
		}
	} else if token, err := c.host.readDataMarker(name, st); err != nil || token != marker {
		return fileState{}, errDataIdentity
	}
	return st, nil
}

// Record a marker on a new or positively identified legacy directory. Never
// recreate a missing marker for a state that's already bound to one.
func (c *command) markData(dir string, st fileState, s *installState) error {
	if st.ino == 0 || !st.mode.IsDir() {
		return errDataIdentity
	}
	marker, err := c.host.readDataMarker(dir, st)
	if errors.Is(err, fs.ErrNotExist) {
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			return err
		}
		marker = hex.EncodeToString(b[:])
		if err := c.host.writeDataMarker(dir, st, marker); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	s.DataIdentity = fmt.Sprintf("marker:%d:%s", st.ino, marker)
	return c.checkDataIdentity(dir, s)
}

func (c *command) upgradeDataIdentity(s *installState) error {
	st, err := c.identifiedData(s.Answers.DataDir, s)
	if err != nil || strings.HasPrefix(s.DataIdentity, "marker:") {
		return err
	}
	return c.markData(s.Answers.DataDir, st, s)
}

// A crash before the first identity save may leave our mkdir or marker, but
// cannot yet leave any instance data. Never claim ambiguous content here.
func (c *command) checkUnrecordedData(dir string) error {
	st, err := c.host.inspect(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil || !st.mode.IsDir() || st.owner != rootOwner || chmodBits(st.mode) != 0o700 {
		return errDataIdentity
	}
	names, err := c.host.entries(dir)
	if err != nil {
		return err
	}
	for _, name := range names {
		if name != dataMarker && name != path.Base(writeTemp(path.Join(dir, dataMarker))) {
			return errDataIdentity
		}
	}
	return nil
}

// rootPrivate accepts one of the installer's own records: a regular 0600 file of
// root with one name.
func rootPrivate(refusal string) func(fileState) error {
	return func(st fileState) error {
		if st.owner != rootOwner || !st.mode.IsRegular() || chmodBits(st.mode) != 0o600 || st.links != 1 {
			return errors.New(refusal)
		}
		return nil
	}
}

func chmodBits(mode fs.FileMode) fs.FileMode {
	return mode & (fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky)
}

// After the durable data-cleared checkpoint only an empty directory or the
// marker itself can remain. If removing the marker succeeded but the rmdir
// didn't, the inode and the locked-down empty quarantine are the evidence.
func (c *command) finishDataPurge(dir string, s *installState) error {
	ino, _, valid := dataIdentity(s.DataIdentity)
	st, err := c.host.inspect(dir)
	if err != nil || !valid || st.ino != ino || !st.mode.IsDir() || st.owner != rootOwner || chmodBits(st.mode) != 0o700 {
		return errDataIdentity
	}
	if err := c.host.checkMounts(dir); err != nil {
		return err
	}
	names, err := c.host.entries(dir)
	if err != nil {
		return err
	}
	if len(names) != 0 {
		if len(names) != 1 || names[0] != dataMarker {
			return errors.New("unexpected contents in the cleared purge directory; inspect before continuing")
		}
		if err := c.checkDataIdentity(dir, s); err != nil {
			return err
		}
		if err := c.host.remove(path.Join(dir, dataMarker), false); err != nil {
			return err
		}
	}
	return c.host.removeEmptyDir(dir)
}

// usableMarker is the only definition of a trustworthy marker file: a regular,
// single-link file with exactly mode 0600 owned by the trusted uid.
func usableMarker(st fileState, uid int) bool {
	return st.mode.IsRegular() && chmodBits(st.mode) == 0o600 && st.owner.uid == uid && st.links == 1
}
