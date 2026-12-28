package installer

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/releaseproof"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

var testMediaKeys = sync.OnceValues(func() (ed25519.PrivateKey, updates.Trust) {
	publisher, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		panic(err)
	}
	recovery, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		panic(err)
	}
	trust, err := updates.NewTrust(publisher, recovery)
	if err != nil {
		panic(err)
	}
	return key, trust
})

func testArchive(t *testing.T, dir, arch string) (string, string) {
	t.Helper()
	b, err := VerifyRelease(dir, arch)
	require(t, err)
	defer b.Close()
	var data bytes.Buffer
	require(t, b.Archive(&data))
	name := filepath.Join(t.TempDir(), "test archive.tar.gz")
	require(t, os.WriteFile(name, data.Bytes(), 0o600))
	sum := digest(data.Bytes())
	if updates.ValidVersion(b.Version) {
		key, _ := testMediaKeys()
		proof, err := updates.SignRelease(updates.ReleaseIdentity{
			Version: b.Version, Commit: b.Commit, Archive: sum, Size: int64(data.Len()),
		}, b.Digest(), key, nil)
		require(t, err)
		raw, err := json.Marshal(proof)
		require(t, err)
		require(t, os.WriteFile(name+".sig.json", raw, 0600))
	}
	return name, sum
}

func TestInstallWithDevelopmentPinsRequiresRecordedLab(t *testing.T) {
	t.Parallel()
	version := "2.0.0-dev." + dirtyCommit
	dir := releaseVersion(t, version, dirtyCommit)
	archive, sum := testArchive(t, dir, "amd64")
	id, manifest, err := InspectSigningArchive(archive, sum, version, dirtyCommit)
	require(t, err)
	publisher, key, err := ed25519.GenerateKey(nil)
	require(t, err)
	recovery, _, err := ed25519.GenerateKey(nil)
	require(t, err)
	pins := updates.Pins{Schema: 1, Publisher: hex.EncodeToString(publisher), Recovery: hex.EncodeToString(recovery), Development: true}
	proof, err := updates.SignRelease(id, manifest, key, nil)
	require(t, err)
	sig := filepath.Join(t.TempDir(), "development.sig.json")
	require(t, os.WriteFile(sig, jsonFile(proof), 0o600))
	args := []string{"install", "--release", dir, "--archive", archive, "--expect-sha256", sum, "--signature", sig}
	for _, name := range []string{"fresh", "production", "lab", "lab declaration revoked at lock"} {
		t.Run(name, func(t *testing.T) {
			h := fresh(t)
			switch name {
			case "production":
				installHost(t, h, releaseVersion(t, "1.2.3", ""))
			case "lab", "lab declaration revoked at lock":
				_, err := runHost(h, "\n\n\n", "install", "--release", dirtyRelease(t, "1.2.3"), "--allow-dirty")
				require(t, err)
			}
			if name != "fresh" {
				_, err := runHost(h, "", "uninstall")
				require(t, err)
			}
			locked := false
			if name == "lab declaration revoked at lock" {
				h.atLock = func() {
					locked = true
					state := recordedState(t, h)
					state.AllowDirty = false
					entry := h.files[statePath]
					entry.data = jsonFile(state)
					h.files[statePath] = entry
				}
			}
			before := len(h.writes)
			c := command{host: h, out: io.Discard, clk: fakeClock(), loadTrust: pins.Trust,
				in: bufio.NewScanner(strings.NewReader("\n\n\ny\n"))}
			err := c.run(t.Context(), append(append([]string(nil), args...), "--allow-dirty"))
			if name == "lab declaration revoked at lock" && !locked {
				t.Fatal("installation stopped before the locked trust recheck")
			}
			if name == "lab" {
				require(t, err)
				if s := recordedState(t, h); s.Version != version || !s.AllowDirty {
					t.Fatalf("signed lab reinstall did not retain the declaration: %+v", s)
				}
			} else if err == nil || !strings.Contains(err.Error(), "recorded lab installation") || len(h.writes) != before {
				t.Fatalf("development install was not refused before writes: %v %+v", err, h.writes[before:])
			}
		})
	}
}

func TestOfflineVerifyReleaseRejectsWrongRecoverySignerAndGeneration(t *testing.T) {
	t.Parallel()
	dir, m := testRelease(t, "amd64")
	archive, sum := testArchive(t, dir, "amd64")
	id, manifest, err := InspectSigningArchive(archive, sum, m.Version, m.Commit)
	require(t, err)
	r := releaseproof.NewRotations(t)
	meta := t.TempDir()
	writeTestFile(t, meta, "pins", jsonFile(r.Pins))
	currentPath, proofPath := filepath.Join(meta, "current"), filepath.Join(meta, "proof")
	writeTestFile(t, meta, "current", jsonFile(r.Active))
	writeTestFile(t, meta, "wrong-signer", jsonFile(r.WrongSigner))
	writeTestFile(t, meta, "previous", jsonFile(r.Previous))
	write := func(rot *updates.Rotation) {
		t.Helper()
		proof := r.Sign(t, id, manifest, rot)
		proof.Rotation = nil
		writeTestFile(t, meta, "proof", jsonFile(proof))
	}
	var out bytes.Buffer
	c := command{host: fresh(t), out: &out, clk: fakeClock()}
	args := []string{"verify-release", "--archive", archive, "--expect-sha256", sum, "--signature", proofPath}
	explicit := append(append([]string{}, args...), "--trust", filepath.Join(meta, "pins"))
	write(r.Active)
	require(t, c.run(t.Context(), append(explicit, "--rotation", currentPath)))
	if err := c.run(t.Context(), append(explicit, "--rotation", filepath.Join(meta, "wrong-signer"))); !errors.Is(err, updates.ErrSignature) {
		t.Fatalf("offline verifier accepted a rotation signed by the initial publisher: %v", err)
	}
	for _, generation := range []*updates.Rotation{r.Previous, r.Future} {
		write(generation)
		if err := c.run(t.Context(), append(explicit, "--rotation", currentPath)); !errors.Is(err, updates.ErrSignature) {
			t.Fatalf("offline verifier accepted proof generation %d under policy %d: %v", generation.Generation, r.Active.Generation, err)
		}
	}
	base, err := r.Pins.Trust()
	require(t, err)
	current, err := base.WithRotation(r.Active)
	require(t, err)
	c.loadTrust = func() (updates.Trust, error) { return current, nil }
	write(r.Active)
	require(t, c.run(t.Context(), args))
	if err := c.run(t.Context(), append(args, "--rotation", filepath.Join(meta, "previous"))); !errors.Is(err, updates.ErrSignature) {
		t.Fatalf("older statement was silently ignored: %v", err)
	}
	write(r.Previous)
	if err := c.run(t.Context(), append(args, "--rotation", filepath.Join(meta, "previous"))); !errors.Is(err, updates.ErrSignature) {
		t.Fatalf("older statement reset the host's recorded trust generation: %v", err)
	}
}

func TestOfflineVerifyReleaseUsesRotation(t *testing.T) {
	t.Parallel()
	dir, m := testRelease(t, "amd64")
	archive, sum := testArchive(t, dir, "amd64")
	identity, manifest, err := InspectSigningArchive(archive, sum, m.Version, m.Commit)
	require(t, err)
	publisher, _ := testMediaKeys()
	recovery, recoverKey, err := ed25519.GenerateKey(nil)
	require(t, err)
	replacement, replacementKey, err := ed25519.GenerateKey(nil)
	require(t, err)
	pins := updates.Pins{Schema: 1, Publisher: hex.EncodeToString(publisher.Public().(ed25519.PublicKey)), Recovery: hex.EncodeToString(recovery)}
	statement, err := updates.SignRotation(1, replacement, recoverKey)
	require(t, err)
	meta := t.TempDir()
	writeTestFile(t, meta, "pins", jsonFile(pins))
	writeTestFile(t, meta, "rotation", jsonFile(statement))
	var out bytes.Buffer
	c := command{host: fresh(t), out: &out, clk: fakeClock()}
	args := []string{"verify-release", "--archive", archive, "--expect-sha256", sum, "--signature", archive + ".sig.json", "--trust", filepath.Join(meta, "pins")}
	require(t, c.run(t.Context(), args))
	args = append(args, "--rotation", filepath.Join(meta, "rotation"))
	if err := c.run(t.Context(), args); !errors.Is(err, updates.ErrSignature) {
		t.Fatalf("offline verifier accepted a revoked publisher: %v", err)
	}
	proof, err := updates.SignRelease(identity, manifest, replacementKey, statement)
	require(t, err)
	writeTestFile(t, meta, "new-signature", jsonFile(proof))
	args[6] = filepath.Join(meta, "new-signature")
	require(t, c.run(t.Context(), args))
}

func TestInstallerSignatureAndTransition(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	a, sum := testArchive(t, d, "amd64")
	h := fresh(t)
	var out bytes.Buffer
	_, pins := testMediaKeys()
	trust := updates.Trust{}
	c := command{host: h, out: &out, clk: fakeClock(), loadTrust: func() (updates.Trust, error) { return trust, nil }}
	args := []string{"verify-release", "--archive", a, "--expect-sha256", sum}
	require(t, c.run(t.Context(), args))
	if !strings.Contains(out.String(), "No release signing keys are configured") || strings.Contains(out.String(), "Publisher signature accepted") {
		t.Fatal(out.String())
	}
	trust = pins
	if err := c.run(t.Context(), args); !errors.Is(err, updates.ErrUnsigned) {
		t.Fatalf("pinned verifier accepted stable unsigned media: %v", err)
	}
	trust = updates.Trust{}
	args = append(args, "--signature", a+".sig.json")
	if err := c.run(t.Context(), args); !errors.Is(err, updates.ErrTrust) {
		t.Fatalf("first signed release bootstrapped its own keys: %v", err)
	}
	trust = pins
	require(t, c.run(t.Context(), args))
	archive, err := os.ReadFile(a)
	require(t, err)
	tampered := append(archive, 0)
	require(t, os.WriteFile(a, tampered, 0600))
	args[4] = digest(tampered)
	if err := c.run(t.Context(), args); !errors.Is(err, updates.ErrSignature) {
		t.Fatalf("publisher proof authenticated changed archive bytes: %v", err)
	}
	dev := dirtyRelease(t, "2.0.0")
	devArchive, devSum := testArchive(t, dev, "amd64")
	args = []string{"verify-release", "--archive", devArchive, "--expect-sha256", devSum, "--allow-unsigned-development"}
	if err := c.run(t.Context(), args); !errors.Is(err, updates.ErrUnsigned) {
		t.Fatalf("pinned host accepted unsigned development media: %v", err)
	}
	trust = updates.Trust{}
	out.Reset()
	require(t, c.run(t.Context(), args))
	if !strings.Contains(out.String(), "Unsigned development media accepted by explicit request") {
		t.Fatal(out.String())
	}
}

// Only clean, unsigned development media on an unpinned host names the lab
// switch; the refusal itself and its sentinel stay as they were.
func TestUnsignedDevelopmentRefusalNamesTheLabSwitchOnlyWhereItApplies(t *testing.T) {
	t.Parallel()
	stableDir, _ := testRelease(t, "amd64")
	stable, stableSum := testArchive(t, stableDir, "amd64")
	cleanCommit := strings.Repeat("e", 40)
	cleanVersion := "2.0.0-dev." + cleanCommit
	cleanDir := releaseVersion(t, cleanVersion, cleanCommit)
	clean, cleanSum := testArchive(t, cleanDir, "amd64")
	dirty, dirtySum := testArchive(t, dirtyRelease(t, "2.0.0"), "amd64")
	_, pinned := testMediaKeys()
	foreignSig := []string{"--signature", stable + ".sig.json"}
	for _, tc := range []struct {
		name  string
		trust updates.Trust
		args  []string
		want  error
		hint  bool
	}{
		{"clean development, unpinned, unsigned", updates.Trust{}, []string{"--archive", clean, "--expect-sha256", cleanSum}, updates.ErrUnsigned, true},
		{"clean development, pinned", pinned, []string{"--archive", clean, "--expect-sha256", cleanSum}, updates.ErrUnsigned, false},
		{"dirty development", updates.Trust{}, []string{"--archive", dirty, "--expect-sha256", dirtySum}, updates.ErrUnsigned, false},
		{"stable, pinned, unsigned", pinned, []string{"--archive", stable, "--expect-sha256", stableSum}, updates.ErrUnsigned, false},
		{"clean development, wrong signature, pinned", pinned, append([]string{"--archive", clean, "--expect-sha256", cleanSum}, foreignSig...), updates.ErrSignature, false},
		{"clean development, signature, unpinned", updates.Trust{}, append([]string{"--archive", clean, "--expect-sha256", cleanSum}, foreignSig...), updates.ErrSignature, false},
		{"clean development, wrong digest", updates.Trust{}, []string{"--archive", clean, "--expect-sha256", stableSum}, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := command{host: fresh(t), out: io.Discard, clk: fakeClock(), loadTrust: func() (updates.Trust, error) { return tc.trust, nil }}
			err := c.run(t.Context(), append([]string{"verify-release"}, tc.args...))
			if err == nil || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("want %v: %v", tc.want, err)
			}
			if got := strings.Contains(err.Error(), "--allow-unsigned-development"); got != tc.hint {
				t.Fatalf("hint shown = %v, want %v: %v", got, tc.hint, err)
			}
		})
	}
	c := command{host: fresh(t), out: io.Discard, clk: fakeClock(), loadTrust: func() (updates.Trust, error) { return updates.Trust{}, nil }}
	require(t, c.run(t.Context(), []string{"verify-release", "--archive", clean, "--expect-sha256", cleanSum, "--allow-unsigned-development"}))

	install := []string{"install", "--release", cleanDir, "--archive", clean, "--expect-sha256", cleanSum}
	h := fresh(t)
	c = command{host: h, clk: fakeClock(), out: io.Discard, in: bufio.NewScanner(strings.NewReader("\n\n\ny\n")),
		loadTrust: func() (updates.Trust, error) { return updates.Trust{}, nil }}
	err := c.run(t.Context(), install)
	if !errors.Is(err, updates.ErrUnsigned) || !strings.Contains(err.Error(), "--allow-unsigned-development") || len(h.writes) != 0 {
		t.Fatalf("install of unsigned development media without the switch: %v, writes: %v", err, h.writes)
	}
	require(t, c.run(t.Context(), append(install, "--allow-unsigned-development")))
	if state := recordedState(t, h); state.Version != cleanVersion || state.Phase != "installed" {
		t.Fatalf("unsigned development media did not finish installing with the switch: %+v", state)
	}
}

func TestInstallStableUnsignedMediaRequiresNoTrust(t *testing.T) {
	t.Parallel()
	d, m := testRelease(t, "amd64")
	a, sum := testArchive(t, d, "amd64")
	args := []string{"install", "--release", d, "--archive", a, "--expect-sha256", sum}
	h := fresh(t)
	_, pinned := testMediaKeys()
	trust := pinned
	c := command{host: h, clk: fakeClock(), out: io.Discard, in: bufio.NewScanner(strings.NewReader("\n\n\ny\n")),
		loadTrust: func() (updates.Trust, error) { return trust, nil }}
	if err := c.run(t.Context(), args); !errors.Is(err, updates.ErrUnsigned) || len(h.writes) != 0 {
		t.Fatalf("pinned host accepted stable unsigned media: %v, writes: %v", err, h.writes)
	}
	trust = updates.Trust{}
	require(t, c.run(t.Context(), args))
	if state := recordedState(t, h); state.Version != m.Version || state.Phase != "installed" {
		t.Fatalf("unsigned media did not finish installing: %+v", state)
	}
}

func TestSigningArchiveChecksEveryFileAndSourceIdentity(t *testing.T) {
	t.Parallel()
	d, m := testRelease(t, "amd64")
	// Tests for the signing tool use the production extractor with archive
	// bytes made by the production packager.
	a, sum := testArchive(t, d, "amd64")
	media, pin, err := InspectSigningArchive(a, sum, m.Version, m.Commit)
	require(t, err)
	if pin == "" || media.Version != m.Version || media.Archive != sum {
		t.Fatal("signing inspection lost the archive identity")
	}
	if _, _, err := InspectSigningArchive(a, sum, media.Version, strings.Repeat("f", 40)); err == nil {
		t.Fatal("signed an archive for a different tag commit")
	}
	raw, err := os.ReadFile(a)
	require(t, err)
	z, err := gzip.NewReader(bytes.NewReader(raw))
	require(t, err)
	defer z.Close()
	src := tar.NewReader(z)
	var changed bytes.Buffer
	compressed := gzip.NewWriter(&changed)
	dst := tar.NewWriter(compressed)
	for {
		header, err := src.Next()
		if err == io.EOF {
			break
		}
		require(t, err)
		require(t, dst.WriteHeader(header))
		if header.Name == archiveRoot+"/web/static/index.html" {
			_, err = dst.Write(bytes.Repeat([]byte{'x'}, int(header.Size)))
		} else {
			_, err = io.Copy(dst, src)
		}
		require(t, err)
	}
	require(t, dst.Close())
	require(t, compressed.Close())
	require(t, os.WriteFile(a, changed.Bytes(), 0600))
	if _, _, err := InspectSigningArchive(a, digest(changed.Bytes()), m.Version, m.Commit); err == nil ||
		!strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("signed an archive with a different packaged file: %v", err)
	}
}

func TestOfflineVerifyReleaseAcceptsSignedDevelopmentMedia(t *testing.T) {
	t.Parallel()
	dev := dirtyRelease(t, "2.0.0")
	b, err := VerifyRelease(dev, "amd64")
	require(t, err)
	version, commit := b.Version, b.Commit
	require(t, b.Close())
	archive, sum := testArchive(t, dev, "amd64")
	identity, manifest, err := InspectSigningArchive(archive, sum, version, commit)
	require(t, err)
	publisher, key, err := ed25519.GenerateKey(nil)
	require(t, err)
	recovery, _, err := ed25519.GenerateKey(nil)
	require(t, err)
	pins := updates.Pins{Schema: 1, Publisher: hex.EncodeToString(publisher), Recovery: hex.EncodeToString(recovery)}
	proof, err := updates.SignRelease(identity, manifest, key, nil)
	require(t, err)
	meta := t.TempDir()
	writeTestFile(t, meta, "signature", jsonFile(proof))
	writeTestFile(t, meta, "pins", jsonFile(pins))
	var out bytes.Buffer
	c := command{host: fresh(t), out: &out, clk: fakeClock()}
	args := []string{"verify-release", "--archive", archive, "--expect-sha256", sum, "--signature", filepath.Join(meta, "signature"), "--trust", filepath.Join(meta, "pins")}
	if err := c.run(t.Context(), args); !errors.Is(err, updates.ErrSignature) {
		t.Fatalf("production pins accepted development media: %v", err)
	}
	pins.Development = true
	writeTestFile(t, meta, "pins", jsonFile(pins))
	require(t, c.run(t.Context(), args))
}

func TestManifestRejectsAmbiguousIdentityAndInventory(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{
		`{"version":"1.0.0","version":"2.0.0"}`,
		`{"Version":"1.0.0"}`,
		`{"files":{"VERSION":"one","VERSION":"two"}}`,
	} {
		var m manifest
		if err := decodeManifest([]byte(raw), &m); err == nil {
			t.Fatalf("ambiguous manifest accepted: %s", raw)
		}
	}
}

func TestArchiveDigestGatePrecedesDecodingAndHostWrites(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := fresh(t)
	archive := filepath.Join(t.TempDir(), "not gzip")
	bad := []byte("not gzip or a tar, intentionally")
	require(t, os.WriteFile(archive, bad, 0o600))
	for _, name := range []string{"verify-release", "install"} {
		args := []string{name, "--release", d, "--archive", archive}
		if name == "install" {
			args = append(args, "--force-unsupported")
		}
		_, err := runHost(h, "", append(args, "--expect-sha256", strings.Repeat("0", 64))...)
		if err == nil || !strings.Contains(err.Error(), "does not match --expect-sha256") || len(h.writes) != 0 {
			t.Fatalf("%s processed the archive before comparing its digest: %v", name, err)
		}
		_, err = runHost(h, "", append(args, "--expect-sha256", digest(bad))...)
		if err == nil || !strings.Contains(err.Error(), "not gzip") {
			t.Fatalf("%s did not reach archive parsing on a match: %v", name, err)
		}
		_, err = runHost(h, "", args...)
		if err == nil || !strings.Contains(err.Error(), "supply --expect-sha256 from the build machine") || len(h.writes) != 0 {
			t.Fatalf("%s accepted missing digest: %v", name, err)
		}
	}
}

func TestArchiveBindsUnpackedManifestBeforeJSON(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	a, sum := testArchive(t, d, "amd64")
	h := fresh(t)
	args := []string{"verify-release", "--release", d, "--archive", a, "--expect-sha256", strings.ToUpper(sum)}
	out, err := runHost(h, "", args...)
	require(t, err)
	if !strings.Contains(out, "match its manifest") || !strings.Contains(out, "Publisher signature accepted") {
		t.Fatal(out)
	}
	archiveOnly, err := runHost(h, "", "verify-release", "--archive", a, "--expect-sha256", sum)
	require(t, err)
	if !strings.Contains(archiveOnly, "Publisher signature accepted") {
		t.Fatal(archiveOnly)
	}
	writeTestFile(t, d, manifestName, []byte("not JSON"))
	if _, err := runHost(h, "", args...); err == nil || !strings.Contains(err.Error(), "unpacked manifest SHA-256") {
		t.Fatalf("manifest not pinned before decoding: %v", err)
	}
}

func TestVerifyRequiresArchiveFirstAndFullDigest(t *testing.T) {
	t.Parallel()
	h := fresh(t)
	if _, err := runHost(h, "", "verify-release"); err == nil || !strings.Contains(err.Error(), "original release archive with --archive") {
		t.Fatal("missing archive not diagnosed first", err)
	}
	d, _ := testRelease(t, "amd64")
	a, sum := testArchive(t, d, "amd64")
	if _, err := runHost(h, "", "verify-release", "--archive", a, "--expect-sha256", sum[56:]); err == nil || !strings.Contains(err.Error(), "64-character") {
		t.Fatal("partial digest accepted", err)
	}
}

func TestPrivilegedCommandRejectsUnsafeEntrypoints(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	a, sum := testArchive(t, d, "amd64")
	for _, tc := range []struct {
		name      string
		entry     fakeEntry
		untrusted bool
	}{
		{"group writable executable", fakeEntry{fileState: fileState{mode: 0o775, links: 1}}, false},
		{"other writable script", fakeEntry{fileState: fileState{mode: 0o757, links: 1}}, false},
		{"non-root owner", fakeEntry{fileState: fileState{mode: 0o755, owner: serviceOwner, links: 1}}, false},
		{"parent", fakeEntry{fileState: fileState{mode: 0o755, links: 1}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := fresh(t)
			h.checkMedia = true
			h.untrusted = tc.untrusted
			h.files["/media/vernimp-installer"] = fakeEntry{fileState: fileState{mode: 0o755, links: 1}}
			h.files["/media/deploy/install.sh"] = fakeEntry{fileState: fileState{mode: 0o755, links: 1}}
			if strings.Contains(tc.name, "script") {
				h.files["/media/deploy/install.sh"] = tc.entry
			} else {
				h.files["/media/vernimp-installer"] = tc.entry
			}
			var out bytes.Buffer
			in := bytes.NewBufferString("\n\n\ny\n")
			c := command{host: h, stdin: in, in: bufio.NewScanner(in), out: &out, clk: fakeClock()}
			err := c.run(context.Background(), []string{"install", "--release", d, "--archive", a, "--expect-sha256", sum})
			if err == nil || !strings.Contains(err.Error(), "unpack as root") || len(h.writes) != 0 {
				t.Fatalf("unsafe entrypoint not refused: %v, %s", err, &out)
			}
		})
	}
}

// Root keeps the signature it verified beside the release so the server can
// relay it to agents, and ordinary uninstall removes it with the release.
func TestInstallRecordsTheVerifiedReleaseSignatureForAgents(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := fresh(t)
	installHost(t, h, d)
	name := releaseSignaturePath(testVersion)
	entry, ok := h.files[name]
	if !ok || entry.owner != rootOwner || entry.mode.Perm() != 0o644 || entry.links != 1 {
		t.Fatalf("no root-owned signature record at %s: %+v", name, entry.fileState)
	}
	proof, err := updates.ParseSignature(entry.data)
	require(t, err)
	_, trust := testMediaKeys()
	b, err := VerifyRelease(d, "amd64")
	require(t, err)
	defer b.Close()
	if proof.Version != testVersion || proof.Manifest != b.Digest() {
		t.Fatalf("recorded signature names another release: %+v", proof)
	}
	if err := trust.Verify(proof.ReleaseIdentity, b.Digest(), proof); err != nil {
		t.Fatalf("recorded signature does not verify: %v", err)
	}
	before := len(h.writes)
	require(t, (&command{host: h, out: io.Discard, clk: fakeClock()}).recordReleaseSignature(testVersion, proof))
	if len(h.writes) != before {
		t.Fatalf("rewrote an identical signature record: %v", h.writes[before:])
	}
	if err := (&command{host: h, out: io.Discard, clk: fakeClock()}).recordReleaseSignature("9.9.9", proof); err == nil {
		t.Fatal("recorded a signature under another release's name")
	}
	_, err = runHost(h, "", "uninstall")
	require(t, err)
	if _, ok := h.files[name]; ok {
		t.Fatal("uninstall left the release signature")
	}
}

func TestLegacyRemovalKeepsSignatureWithUntrackedRelease(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := fresh(t)
	installHost(t, h, d)
	c := command{host: h, out: io.Discard, clk: fakeClock()}
	require(t, c.removeRelease(&installState{Version: testVersion}))
	if _, ok := h.files[releaseSignaturePath(testVersion)]; !ok {
		t.Fatal("removed the signature despite retaining the legacy release")
	}
}

// Producers check a signature against the exact manifest bytes agents will
// be shown, read from the archive only after its digest matched.
func TestArchiveManifestReturnsTheSignedManifestBytes(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	name, sum := testArchive(t, d, "amd64")
	doc, err := ArchiveManifest(name, sum)
	require(t, err)
	b, err := VerifyRelease(d, "amd64")
	require(t, err)
	defer b.Close()
	if digest(doc) != b.Digest() {
		t.Fatal("archive manifest bytes differ from the release manifest")
	}
	if _, err := ArchiveManifest(name, digest([]byte("other"))); err == nil {
		t.Fatal("read the manifest of an archive with another digest")
	}
}
