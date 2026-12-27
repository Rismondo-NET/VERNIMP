package installer

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"

	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

// releaseSignaturePath is the root-written copy of a release's verified
// detached signature, beside the release tree because that tree holds exactly
// the files its manifest lists. The server relays it with the manifest to
// agents, which verify both against their own publisher pins. The record is
// public data and never part of the server's own release trust.
func releaseSignaturePath(version string) string {
	return path.Join(releases, agentrelease.SignatureFile(version))
}

// Call only after verifying the publisher signature and placing the tree.
// The signed manifest proves the tree even if the update is cancelled before
// the switch. The separate signature file needs its own successful write.
func (c *command) recordReleaseSignature(version string, proof *updates.Signature) error {
	if proof == nil {
		return nil
	}
	if !versionPattern.MatchString(version) || proof.Version != version {
		return errors.New("the verified signature names a different release")
	}
	raw, err := json.Marshal(proof)
	if err != nil {
		return err
	}
	// A release signed again, for example after a publisher rotation,
	// replaces the earlier record; an identical record is left in place.
	pin := releasePin{Manifest: proof.Manifest}
	err = c.ensureFile(releaseSignaturePath(version), raw, 0o644, rootOwner, true)
	if err == nil {
		pin.Signature = digest(raw)
	}
	c.rememberReleases(releaseHistory{version: pin}, false)
	return err
}

// The file is ours and could not be deleted now. A retry can.
var errNotRemoved = errors.New("could not remove")

// A signature is outside the manifest. Its name and ownership alone do
// not prove that the installer wrote the bytes now at that path.
func (c *command) removeReleaseSignature(version, pin string) error {
	name := releaseSignaturePath(version)
	raw, err := c.host.readTrusted(name, maxManifest, func(st fileState) error {
		if !st.mode.IsRegular() || st.owner != rootOwner || st.links != 1 || chmodBits(st.mode) != 0644 {
			return errors.New("unexpected release signature file")
		}
		return nil
	})
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil || pin == "" || digest(raw) != pin {
		return fmt.Errorf("cannot match %q to a recorded signature", name)
	}
	if err := c.host.remove(name, false); err != nil {
		return fmt.Errorf("%w %q: %w", errNotRemoved, name, err)
	}
	return nil
}

// ArchiveManifest returns the exact release-manifest.json bytes of the
// release archive whose SHA-256 is expected. Producers use it to check a
// detached signature offline against what agents will be shown.
func ArchiveManifest(name, expected string) ([]byte, error) {
	raw, _, _, _, err := archiveMedia(name, expected)
	if err != nil {
		return nil, err
	}
	_, doc, err := archiveManifest(raw)
	return doc, err
}
