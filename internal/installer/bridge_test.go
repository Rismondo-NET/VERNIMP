package installer

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

func TestV0117BridgeManifest(t *testing.T) {
	t.Parallel()
	dir, m := testRelease(t, "amd64")
	pe := make([]byte, 128)
	copy(pe, "MZ")
	binary.LittleEndian.PutUint32(pe[60:], 64)
	copy(pe[64:], "PE\x00\x00")
	binary.LittleEndian.PutUint16(pe[68:], 0x8664)
	m.AgentVersion, m.GoVersion = m.Version, "go1.27.5"
	m.Files[AgentBinary] = digest(pe)
	writeTestFile(t, dir, AgentBinary, pe)
	writeTestFile(t, dir, manifestName, jsonFile(m))
	media, sum := testArchive(t, dir, "amd64")
	archive, err := readArchive(media)
	require(t, err)
	_, raw, err := archiveManifest(archive)
	require(t, err)
	legacy := func(raw []byte) error {
		var got manifestV0117
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&got); err != nil {
			return err
		}
		if err := decoder.Decode(new(any)); err != io.EOF {
			return errors.New("unexpected content after JSON object")
		}
		return nil
	}
	require(t, legacy(raw))
	bridge, err := VerifyRelease(dir, "amd64")
	require(t, err)
	require(t, bridge.CheckV0117Bridge())
	require(t, bridge.Close())
	identity, manifestDigest, err := InspectSigningArchive(media, sum, m.Version, m.Commit)
	require(t, err)
	publisher, key, err := ed25519.GenerateKey(nil)
	require(t, err)
	defer clear(key)
	recovery, recoveryKey, err := ed25519.GenerateKey(nil)
	require(t, err)
	clear(recoveryKey)
	trust, err := updates.NewTrust(publisher, recovery)
	require(t, err)
	signature, err := updates.SignRelease(identity, manifestDigest, key, nil)
	require(t, err)
	detached, err := updates.ParseSignature(jsonFile(signature))
	require(t, err)
	require(t, trust.Verify(identity, manifestDigest, detached))
	explicit := bytes.Replace(raw, []byte("{"), []byte("{\"schema\":1,"), 1)
	if err := legacy(explicit); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("v0.1.17 unexpectedly decoded the explicit schema: %v", err)
	}
	var decoded manifest
	require(t, decodeManifest(explicit, &decoded))
}

func TestV0117BridgeRequiresLegacyFiles(t *testing.T) {
	t.Parallel()
	dir, _ := testRelease(t, "amd64")
	b, err := VerifyRelease(dir, "amd64")
	require(t, err)
	defer b.Close()
	delete(b.Files, "deploy/vernimp-updater.service")
	if err := b.CheckV0117Bridge(); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("bridge validation accepted an inventory missing a legacy unit: %v", err)
	}
}

func TestPackagerBridgeFlagEnforcesLegacyGate(t *testing.T) {
	t.Parallel()
	dir, m := testRelease(t, "amd64")
	const extra = "deploy/backup-hook.sh"
	data := []byte("#!/bin/sh\n")
	writeTestFile(t, dir, extra, data)
	m.Files[extra] = digest(data)
	writeTestFile(t, dir, manifestName, jsonFile(m))
	// go test puts its own toolchain first in PATH. runtime.GOROOT is empty with -trimpath.
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "release.tar.gz")
	cmd := exec.CommandContext(t.Context(), goTool, "run", "./packaging", dir, "amd64", out, "--bridge")
	output, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(output), `v0.1.17 bridge does not accept "deploy/backup-hook.sh"`) {
		t.Fatalf("packager did not enforce bridge mode: %v\n%s", err, output)
	}
	if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rejected bridge left an archive: %v", err)
	}
}

func TestV0117BridgeInventoryUsesTaggedAllowlist(t *testing.T) {
	t.Parallel()
	dir, m := testRelease(t, "amd64")
	const legal = "web/static/legal/THIRD-PARTY-NOTICES"
	const extra = "deploy/backup-hook.sh"
	for _, file := range []string{legal, extra} {
		data := []byte("fixture\n")
		writeTestFile(t, dir, file, data)
		m.Files[file] = digest(data)
		writeTestFile(t, dir, manifestName, jsonFile(m))
		b, err := VerifyRelease(dir, "amd64")
		require(t, err)
		if err := b.CheckV0117Bridge(); file == legal {
			require(t, err)
			var data bytes.Buffer
			require(t, b.Archive(&data))
			z, err := gzip.NewReader(&data)
			require(t, err)
			tarball := tar.NewReader(z)
			count := 0
			for {
				entry, err := tarball.Next()
				if err == io.EOF {
					break
				}
				require(t, err)
				if entry.Typeflag == tar.TypeDir {
					continue
				}
				name, prefixed := strings.CutPrefix(entry.Name, archiveRoot+"/")
				if !prefixed || (name != manifestName && !v0117ReleasePath(name)) {
					t.Errorf("v0.1.17 would reject archived path %q", entry.Name)
				}
				count++
			}
			require(t, z.Close())
			if count != len(m.Files)+1 {
				t.Fatalf("archive contains %d files, want %d", count, len(m.Files)+1)
			}
		} else if err == nil || !strings.Contains(err.Error(), extra) {
			t.Fatalf("bridge accepted %s: %v", extra, err)
		}
		require(t, b.Close())
	}
	for _, file := range []string{"vernimp-agent-linux-amd64", "deploy/vernimp-agent.service", "web/brand/_review/a", "web/static/../bad", "web/static/.vernimp-write-a", "LICENSE"} {
		if v0117ReleasePath(file) {
			t.Errorf("legacy releasePath accepts an extra file %q", file)
		}
	}
}

func TestManifestSchemaSeparatesInertExtensionsFromInstallRules(t *testing.T) {
	t.Parallel()
	dir, m := testRelease(t, "amd64")
	raw := jsonFile(m)
	v1 := bytes.Replace(raw, []byte("{"), []byte(`{"schema":1,"extra":{"install":"outside","files":{"unexpected":"untrusted"}},`), 1)
	writeTestFile(t, dir, manifestName, v1)
	b, err := VerifyRelease(dir, "amd64")
	require(t, err)
	defer b.Close()
	if b.Version != m.Version || len(b.Files) != len(m.Files) || b.Files["unexpected"] != "" {
		t.Fatal("extension changed installed inventory")
	}
	writeTestFile(t, dir, "unexpected", []byte("added by extension"))
	if _, err := VerifyRelease(dir, "amd64"); err == nil {
		t.Fatal("unknown metadata authorised an extra file")
	}
	for _, invalid := range []string{`{"schema":2,"extra":true}`, `{"schema":2147483648,"extra":true}`} {
		if err := decodeManifest([]byte(invalid), &m); !errors.Is(err, updates.ErrManifestSchema) {
			t.Fatalf("unsupported manifest schema: %v", err)
		}
	}
	if err := decodeManifest([]byte(`{"schema":1,"fileſ":{"unexpected":"untrusted"}}`), &m); !errors.Is(err, updates.ErrManifestUnreadable) {
		t.Fatalf("a case-folded alias could override the signed inventory: %v", err)
	}
}
