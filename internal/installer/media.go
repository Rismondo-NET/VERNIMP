package installer

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

// Keep the exact bytes that were hashed: another writer to the archive must
// not be able to substitute a different manifest between hash and parse.
func readArchive(name string) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Dir(name))
	if err != nil {
		return nil, errors.New("could not open the release archive directory")
	}
	defer root.Close()
	base := filepath.Base(name)
	st, err := root.Lstat(base)
	if err != nil || !st.Mode().IsRegular() {
		return nil, errors.New("the release archive must be a regular file")
	}
	f, err := openReleaseFile(root, base)
	if err != nil {
		return nil, errors.New("could not open the release archive")
	}
	defer f.Close()
	const limit = maxBundle + 8<<20
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) || !singleLink(f) || opened.Size() > limit {
		return nil, errors.New("the release archive changed, has links or exceeds its size limit")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(b) > limit {
		return nil, errors.New("could not read the bounded release archive")
	}
	return b, nil
}

func archiveManifestDigest(b []byte) (string, error) {
	sum, _, err := archiveManifest(b)
	return sum, err
}

// archiveManifest returns the digest and the exact bytes of the one manifest.
func archiveManifest(b []byte) (string, []byte, error) {
	z, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return "", nil, errors.New("release archive is not gzip")
	}
	defer z.Close()
	r := tar.NewReader(io.LimitReader(z, maxBundle+8<<20))
	var sum string
	var found []byte
	for {
		h, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", nil, errors.New("could not read release archive headers")
		}
		if h.Name == archiveRoot+"/"+manifestName || h.Name == manifestName {
			if sum != "" || h.Typeflag != tar.TypeReg || h.Size > maxManifest {
				return "", nil, errors.New("invalid or repeated manifest in release archive")
			}
			raw, err := io.ReadAll(r)
			if err != nil {
				return "", nil, errors.New("could not read manifest from release archive")
			}
			sum, found = digest(raw), raw
		}
	}
	if sum == "" {
		return "", nil, errors.New("release archive has no manifest")
	}
	return sum, found, nil
}

func archiveMedia(name, expected string) ([]byte, updates.ReleaseIdentity, string, *manifest, error) {
	var id updates.ReleaseIdentity
	if name == "" {
		return nil, id, "", nil, errors.New("supply the original release archive with --archive")
	}
	expected = strings.ToLower(expected)
	if expected == "" {
		return nil, id, "", nil, errors.New("supply --expect-sha256 from the build machine or GitHub")
	}
	if !hashPattern.MatchString(expected) {
		return nil, id, "", nil, errors.New("--expect-sha256 must be a 64-character archive SHA-256")
	}
	raw, err := readArchive(name)
	if err != nil {
		return nil, id, "", nil, err
	}
	if digest(raw) != expected {
		return nil, id, "", nil, errors.New("release archive SHA-256 does not match --expect-sha256; do not use this package")
	}
	sum, doc, err := archiveManifest(raw)
	if err != nil {
		return nil, id, "", nil, err
	}
	var m manifest
	if err := decodeManifest(doc, &m); err != nil {
		return nil, id, "", nil, err
	}
	id = updates.ReleaseIdentity{Version: m.Version, Commit: m.Commit, Archive: expected, Size: int64(len(raw))}
	return raw, id, sum, &m, nil
}

// InspectSigningArchive verifies the archive digest and every packaged file
// using the same extractor as the root updater. The signing tool calls this
// before requesting the publisher passphrase.
func InspectSigningArchive(name, expected, version, commit string) (updates.ReleaseIdentity, string, error) {
	raw, id, sum, m, err := archiveMedia(name, expected)
	if err != nil {
		return id, "", err
	}
	if m == nil || !updates.ValidSigningVersion(version, commit) || m.Version != version || m.Commit != commit ||
		m.Files["vernimp-updater"] == "" || id.Size > updates.MaxAssetSize {
		return id, "", errors.New("archive is not an update-capable release of the expected version and commit")
	}
	dir, err := os.MkdirTemp("", "vernimp-release-inspect-")
	if err != nil {
		return id, "", err
	}
	defer os.RemoveAll(dir)
	b, err := ExtractRelease(bytes.NewReader(raw), dir, m.Arch)
	if err != nil {
		return id, "", err
	}
	defer b.Close()
	if b.Digest() != sum {
		return id, "", updates.ErrSignature
	}
	return id, sum, nil
}

type signedMedia struct {
	identity updates.ReleaseIdentity
	manifest string
	proof    *updates.Signature
	dev      bool
	cleanDev bool // Used only to explain a refusal.
}

const unsignedDevelopmentHint = "Only on a disposable lab host without release pins, rerun with --allow-unsigned-development."

func (m signedMedia) verify(t updates.Trust) error {
	if m.dev && m.proof == nil && !t.Available() {
		return nil
	}
	err := t.Verify(m.identity, m.manifest, m.proof)
	if errors.Is(err, updates.ErrUnsigned) && m.cleanDev && !m.dev && m.proof == nil && !t.Available() {
		return fmt.Errorf("%w. %s", err, unsignedDevelopmentHint)
	}
	return err
}

func (c *command) releaseTrust() (updates.Trust, error) {
	if c.loadTrust != nil {
		return c.loadTrust()
	}
	return updates.LoadTrust()
}

func (c *command) installTrust(state *installState) (updates.Trust, error) {
	trust, err := c.releaseTrust()
	if err != nil {
		return updates.Trust{}, err
	}
	if trust.Development() && (state == nil || !state.AllowDirty) {
		return updates.Trust{}, errors.New("development pins require a recorded lab installation")
	}
	return trust, nil
}

// Explicit offline records work on Windows and Linux. With host pins, apply
// the statement to the recorded generation so a stale statement cannot reset it.
func (c *command) offlineTrust(pins, rotation string) (updates.Trust, error) {
	var rawRotation []byte
	if rotation != "" {
		var err error
		rawRotation, err = ReadReleaseMetadata(rotation)
		if err != nil {
			return updates.Trust{}, err
		}
	}
	if pins != "" {
		rawPins, err := ReadReleaseMetadata(pins)
		if err != nil {
			return updates.Trust{}, err
		}
		return updates.TrustFromRecords(rawPins, rawRotation)
	}
	trust, err := c.releaseTrust()
	if err != nil || rawRotation == nil {
		return trust, err
	}
	statement, err := updates.ParseRotation(rawRotation)
	if err != nil {
		return updates.Trust{}, err
	}
	return trust.WithRotation(statement)
}

func readMedia(archive, expected, signature string, allowDev bool) (signedMedia, *manifest, error) {
	var media signedMedia
	_, identity, sum, m, err := archiveMedia(archive, expected)
	if err != nil {
		return media, nil, err
	}
	media.identity, media.manifest = identity, sum
	if m == nil || !versionPattern.MatchString(m.Version) || !commitPattern.MatchString(m.Commit) {
		return media, nil, errors.New("invalid archive manifest identity")
	}
	base, rev, dev := strings.Cut(m.Version, "-dev.")
	isDev := dev && updates.ValidVersion(base) && strings.TrimSuffix(rev, "+dirty") == m.Commit
	media.dev = allowDev && isDev
	media.cleanDev = isDev && rev == m.Commit && !m.Dirty
	if signature != "" {
		raw, err := ReadReleaseMetadata(signature)
		if err != nil {
			return media, nil, err
		}
		media.proof, err = updates.ParseSignature(raw)
		if err != nil {
			return media, nil, err
		}
	}
	return media, m, nil
}

// ReadReleaseMetadata limits public input supplied to an offline command.
func ReadReleaseMetadata(name string) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Dir(name))
	if err != nil {
		return nil, errors.New("could not open release metadata directory")
	}
	defer root.Close()
	base := filepath.Base(name)
	st, err := root.Lstat(base)
	if err != nil || !st.Mode().IsRegular() {
		return nil, errors.New("release metadata must be a readable regular file")
	}
	f, err := openReleaseFile(root, base)
	if err != nil {
		return nil, errors.New("could not open release metadata")
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(st, actual) || actual.Size() > updates.SignatureLimit {
		return nil, errors.New("release metadata changed or exceeds its size limit")
	}
	raw, err := io.ReadAll(io.LimitReader(f, updates.SignatureLimit+1))
	if err != nil || len(raw) > updates.SignatureLimit {
		return nil, errors.New("could not read bounded release metadata")
	}
	return raw, nil
}

// The shell and installer have already started. This is defense in depth,
// not a substitute for authenticating media and securing the unpack path first.
func protectedEntrypoint(h Host, name string) error {
	st, err := h.inspect(name)
	if err != nil || !st.mode.IsRegular() || st.links != 1 || st.owner.uid != rootOwner.uid || st.mode.Perm()&0o022 != 0 || h.trustedParent(name) != nil {
		return fmt.Errorf("%q is not a root-controlled executable path; compare the archive digest and unpack as root in a directory writable only by root", name)
	}
	return nil
}
