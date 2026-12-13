package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/agentproof"
	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"github.com/Rismondo-NET/VERNIMP/internal/installer"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

// verifyAgent shows, offline and without any private key, which agent
// executables a detached release signature authorizes on hosts that hold the
// given pins: the same check an agent makes before it downloads an update.
func verifyAgent(f *flag.FlagSet, args []string, out io.Writer) error {
	pinFile := f.String("pins", "", "")
	rotationFile := f.String("rotation", "", "")
	signatureFile := f.String("signature", "", "")
	archive := f.String("archive", "", "")
	archiveSHA := f.String("archive-sha256", "", "")
	manifestFile := f.String("manifest", "", "")
	agentFile := f.String("agent", "", "")
	platform := f.String("platform", "", "")
	if err := parse(f, args, pinFile, signatureFile); err != nil {
		return err
	}
	if (*archive == "") == (*manifestFile == "") || (*archive == "") != (*archiveSHA == "") || (*agentFile == "") != (*platform == "") {
		return errors.New("give --archive with --archive-sha256, or --manifest; --agent needs --platform; see --help")
	}
	pins, err := installer.ReadReleaseMetadata(*pinFile)
	if err != nil {
		return err
	}
	var rotation []byte
	if *rotationFile != "" {
		if rotation, err = installer.ReadReleaseMetadata(*rotationFile); err != nil {
			return err
		}
	}
	trust, err := updates.TrustFromRecords(pins, rotation)
	if err != nil {
		return err
	}
	signature, err := installer.ReadReleaseMetadata(*signatureFile)
	if err != nil {
		return err
	}
	var manifest []byte
	if *archive != "" {
		manifest, err = installer.ArchiveManifest(*archive, strings.TrimPrefix(*archiveSHA, "sha256:"))
	} else {
		manifest, err = readBounded(*manifestFile, agentproof.MaxManifest)
	}
	if err != nil {
		return err
	}
	proof := agentproof.Proof{Manifest: manifest, Signature: bytes.TrimSpace(signature)}
	covered, err := agentproof.Coverage(trust, proof)
	if err != nil {
		return fmt.Errorf("agents holding these pins refuse this signature: %w", err)
	}
	for _, a := range covered {
		fmt.Fprintf(out, "%s %s sha256:%s\n", platformName(a.Platform), a.Version, a.SHA256)
	}
	if *agentFile == "" {
		return nil
	}
	goos, goarch, _ := strings.Cut(*platform, "/")
	name, ok := agentproof.Platform(goos, goarch)
	if !ok {
		return errors.New("--platform must be windows/amd64, linux/amd64 or linux/arm64")
	}
	image, err := readBounded(*agentFile, agentrelease.MaxBinary)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(image)
	if _, err := agentproof.Verify(trust, proof, name, covered[0].Version, hex.EncodeToString(sum[:])); err != nil {
		return fmt.Errorf("the agent executable is not the one this signature authorizes for %s: %w", *platform, err)
	}
	_, err = fmt.Fprintf(out, "%s matches the signed %s agent.\n", filepath.Base(*agentFile), *platform)
	return err
}

func platformName(platform string) string {
	if platform == "" {
		return "windows/amd64"
	}
	return strings.Replace(platform, "-", "/", 1)
}

// readBounded reads one regular file without following a final symlink.
func readBounded(name string, limit int64) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Dir(name))
	if err != nil {
		return nil, errors.New("could not open the file's directory")
	}
	defer root.Close()
	base := filepath.Base(name)
	st, err := root.Lstat(base)
	if err != nil || !st.Mode().IsRegular() || st.Size() > limit {
		return nil, fmt.Errorf("%s must be a regular file of at most %d bytes", base, limit)
	}
	f, err := root.Open(base)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return nil, fmt.Errorf("%s exceeds %d bytes", base, limit)
	}
	return raw, nil
}
