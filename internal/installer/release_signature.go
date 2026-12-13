package installer

import (
	"encoding/json"
	"errors"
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

// recordReleaseSignature keeps the signature that root verified for this
// release. Call it only after the publisher policy accepted proof.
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
	return c.ensureFile(releaseSignaturePath(version), raw, 0o644, rootOwner, true)
}

// removeReleaseSignature deletes only a root-owned, single-link regular file.
func (c *command) removeReleaseSignature(version string) error {
	name := releaseSignaturePath(version)
	st, err := c.host.inspect(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !st.mode.IsRegular() || st.owner != rootOwner || st.links != 1 {
		c.say("Left %q: not a root-controlled release signature.\n", name)
		return nil
	}
	return c.host.remove(name, false)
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
