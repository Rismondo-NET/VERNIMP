package installer

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"syscall"
)

// 0.1.50 rejects unknown fields in .install-state.json. Keep the extra
// inventory alongside it, under the same lock and root-only file policy.
// Neither the updater journal nor files inside a release confer ownership.
const historyPath = configDir + "/.release-history.json"

type releasePin struct {
	// A published signature alone never proves the contents of the tree.
	Manifest  string `json:"manifest_sha256,omitempty"`
	Signature string `json:"signature_sha256,omitempty"`
}

type releaseHistory map[string]releasePin

// The atomic writer may leave its private scratch file behind on a crash.
// Never adopt its contents or replace anything else at the reserved name.
func (c *command) historyScratch() (bool, error) {
	st, err := c.host.inspect(writeTemp(historyPath))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, rootPrivate("unexpected temporary release history")(st)
}

func (c *command) releaseHistory() (releaseHistory, error) {
	if err := c.host.trustedParent(historyPath); err != nil {
		return nil, err
	}
	invalid := fmt.Errorf("cannot verify %s. Check its contents, ownership and permissions", historyPath)
	raw, err := c.host.readTrusted(historyPath, maxManifest, rootPrivate(invalid.Error()))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var pins releaseHistory
	// Accept only the exact encoding we write, including unique keys.
	if err != nil || decode(raw, &pins) != nil || len(pins) == 0 || !bytes.Equal(raw, jsonFile(pins)) {
		return nil, invalid
	}
	for version, p := range pins {
		if !versionPattern.MatchString(version) || p == (releasePin{}) ||
			p.Manifest != "" && !hashPattern.MatchString(p.Manifest) ||
			p.Signature != "" && !hashPattern.MatchString(p.Signature) {
			return nil, invalid
		}
	}
	return pins, nil
}

// The extra inventory is only for cleanup. Never turn its failure into a
// failed install or update. The updater's journal gets only fixed text.
func (c *command) warnHistory() {
	if !c.historyFailed {
		c.historyFailed = true
		c.say("Could not read or update %s. Continuing. Later updates and removals will keep older releases they cannot verify. Inspect them with sudo ls -la -- %s\n", historyPath, releases)
	}
}

// Supply only digests from verified media or the existing installation
// record. In particular, never adopt a signature found beside an old tree.
func (c *command) rememberReleases(added releaseHistory, fresh bool) {
	if c.historyFailed {
		return
	}
	pins, err := c.releaseHistory()
	if err != nil {
		c.warnHistory()
		return
	}
	// Fresh-install preflight proved that no program was present. A valid
	// history left by another installation must not be merged into this one.
	if pins == nil || fresh {
		pins = make(releaseHistory)
	}
	changed := false
	for version, add := range added {
		p := pins[version]
		if add.Manifest != "" {
			p.Manifest = add.Manifest
		}
		if add.Signature != "" {
			p.Signature = add.Signature
		}
		if p != pins[version] {
			pins[version] = p
			changed = true
		}
	}
	if !changed {
		return
	}
	raw := jsonFile(pins)
	if _, err := c.historyScratch(); err != nil || len(raw) > maxManifest || c.host.write(historyPath, raw, 0600, rootOwner) != nil {
		c.warnHistory()
	}
}

// On the first switch after an older installer, the old state is the only
// independent evidence we have. Never reconstruct earlier entries from disk.
func (c *command) rememberSwitch(from, previous, to, next string) {
	c.rememberReleases(releaseHistory{from: {Manifest: previous}, to: {Manifest: next}}, false)
}

// An interrupted removal may have unlinked any subset of the files. Check
// the whole remainder before deleting anything. Never use a partial tree
// for installation, startup or an update.
func checkedRelease(h Host, dir, version, pin string, own owner) ([]string, error) {
	if err := h.trustedParent(dir); err != nil {
		return nil, err
	}
	if err := h.checkMounts(dir); err != nil {
		return nil, err
	}
	st, err := h.inspect(dir)
	if err != nil {
		return nil, err
	}
	if !st.mode.IsDir() || st.owner != own || chmodBits(st.mode) != 0755 {
		return nil, fmt.Errorf("cannot confirm the owner or permissions of %q", dir)
	}
	raw, err := readReleaseFile(h, dir, manifestName, own, maxManifest)
	if errors.Is(err, fs.ErrNotExist) {
		// The manifest goes after all nested directories. At this point
		// only rmdir on an empty, recorded release directory is safe.
		if names, listErr := h.entries(dir); listErr != nil {
			return nil, listErr
		} else if len(names) == 0 {
			return nil, nil
		}
	}
	if err != nil {
		return nil, err
	}
	var m manifest
	if digest(raw) != pin || decodeManifest(raw, &m) != nil || m.Version != version || len(m.Files) == 0 {
		return nil, errors.New("the release differs from the installation record")
	}
	files := slices.Sorted(maps.Keys(m.Files))
	// Only a parent of a listed file is a managed subdirectory.
	for _, file := range files {
		if !releasePath(file) || !hashPattern.MatchString(m.Files[file]) {
			return nil, errors.New("invalid release file path or digest")
		}
		for parent := path.Dir(file); parent != "."; parent = path.Dir(parent) {
			m.Files[parent] = ""
		}
	}
	return files, checkReleaseTree(h, dir, "", own, m.Files)
}

func readReleaseFile(h Host, dir, name string, own owner, limit int64) ([]byte, error) {
	p := path.Join(dir, name)
	accept := func(st fileState) error {
		if !st.mode.IsRegular() || st.owner != own || st.links != 1 || chmodBits(st.mode) != executable(name) {
			return fmt.Errorf("cannot confirm the type, owner or permissions of %q", p)
		}
		return nil
	}
	// Refuse special files before opening and check the opened file too.
	st, err := h.inspect(p)
	if err != nil {
		return nil, err
	}
	if err := accept(st); err != nil {
		return nil, err
	}
	return h.readTrusted(p, limit, accept)
}

func checkReleaseTree(h Host, base, relative string, own owner, expected map[string]string) error {
	dir := path.Join(base, relative)
	names, err := h.entries(dir)
	if err != nil {
		return err
	}
	for _, name := range names {
		rel := path.Join(relative, name)
		if rel == manifestName {
			continue // Already checked against the independent pin.
		}
		p := path.Join(base, rel)
		hash, ok := expected[rel]
		if !ok {
			return fmt.Errorf("unexpected release entry %q", p)
		}
		if hash == "" {
			entry, err := h.inspect(p)
			if err != nil {
				return err
			}
			if !entry.mode.IsDir() || entry.owner != own || chmodBits(entry.mode) != 0755 {
				return fmt.Errorf("cannot confirm the owner or permissions of %q", p)
			}
			if err := checkReleaseTree(h, base, rel, own, expected); err != nil {
				return err
			}
			continue
		}
		data, err := readReleaseFile(h, base, rel, own, maxFile)
		if err != nil {
			return err
		}
		if digest(data) != hash {
			return fmt.Errorf("%q differs from the recorded release", p)
		}
	}
	return nil
}

var errReleaseInterrupted = errors.New("release removal was interrupted")

// Remove the signature last so a retry can finish after the tree is gone.
func (c *command) retireRelease(version string, pin releasePin) error {
	dir := path.Join(releases, version)
	if !versionPattern.MatchString(version) || pin.Manifest == "" {
		return errors.New("no recorded manifest for this release")
	}
	if err := c.host.trustedParent(dir); err != nil {
		return err
	}
	if there, err := c.present(dir); err != nil {
		return err
	} else if there {
		files, err := checkedRelease(c.host, dir, version, pin.Manifest, rootOwner)
		if err != nil {
			return err
		}
		if err := c.removeReleaseFiles(dir, files, false); err != nil {
			return fmt.Errorf("%w at %q: %w", errReleaseInterrupted, dir, err)
		}
	}
	err := c.removeReleaseSignature(version, pin.Signature)
	if errors.Is(err, errNotRemoved) {
		return fmt.Errorf("%w: %w", errReleaseInterrupted, err)
	}
	return err
}

func (c *command) purgeReleases(s *installState, pins releaseHistory) (retry error) {
	if _, err := c.host.inspect(releases); errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err := c.host.trustedParent(releases + "/" + s.Version); err != nil {
		c.say("Left %q. Check that the folder belongs to root and is not a link.\n", releases)
		return
	}
	// The current release is independently recorded even on older servers.
	if pins == nil {
		pins = make(releaseHistory)
	}
	pins[s.Version] = releasePin{Manifest: s.Manifest, Signature: pins[s.Version].Signature}
	for _, version := range slices.Sorted(maps.Keys(pins)) {
		if err := c.retireRelease(version, pins[version]); err != nil {
			c.say("Could not remove all of release %s. %s.\n", version, quietControls(err.Error()))
			if errors.Is(err, errReleaseInterrupted) || errors.Is(err, syscall.EIO) {
				retry = errReleaseInterrupted
			}
		}
	}
	if err := c.retireDirectory(releases); err != nil {
		c.say("Could not remove %q. %v.\n", releases, err)
		retry = errReleaseInterrupted
	}
	if _, err := c.host.inspect(releases); err == nil {
		c.say("Unrecorded, changed or busy files stay. Inspect them before reinstalling with sudo ls -la -- %s\n", releases)
	}
	return retry
}
