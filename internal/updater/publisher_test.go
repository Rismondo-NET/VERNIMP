package updater

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/releaseproof"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

func TestRootUpdaterPreparesUnsignedReleaseOnlyWithoutTrust(t *testing.T) {
	h, _, _ := testHost(t)
	archive, manifest, c := releaseArchive(t, "2.0.0", nil)
	c.Proof = nil
	withSource(&h, &fakeSource{candidate: c, archive: archive})
	h.stageRelease = func(tree, version, _ string) error {
		return os.Rename(tree, filepath.Join(h.paths.releases, version))
	}
	request := updates.Request{ID: "update_unsigned", Action: "prepare", Version: c.Version, ReleaseID: c.ReleaseID}
	if _, _, err := h.Prepare(t.Context(), request); !errors.Is(err, updates.ErrUnsigned) {
		t.Fatalf("pinned updater prepared unsigned media: %v", err)
	}
	pinned := h.trust
	h.trust = func() (updates.Trust, error) { return updates.Trust{}, nil }
	staged, hash, err := h.Prepare(t.Context(), request)
	must(t, err)
	if staged != c || hash != manifest {
		t.Fatalf("wrong staged archive: %+v, manifest %s", staged, hash)
	}
	must(t, h.verifyPrepared(State{Status: updates.Status{Candidate: &staged}, Manifest: hash}))
	h.trust = pinned
	if err := h.verifyPrepared(State{Status: updates.Status{Candidate: &staged}, Manifest: hash}); !errors.Is(err, updates.ErrUnsigned) {
		t.Fatalf("updater kept accepting unsigned staging after trust was configured: %v", err)
	}
}

// Without signing pins the archive digest and size are the only integrity gate, so a tampered or
// truncated download must stop before anything is extracted or staged.
func TestUnpinnedPrepareRejectsTamperedArchive(t *testing.T) {
	archive, _, c := releaseArchive(t, "2.0.0", nil)
	c.Proof = nil
	flipped := bytes.Clone(archive)
	flipped[len(flipped)/2] ^= 0xff
	for name, served := range map[string][]byte{
		"changed byte": flipped,
		"truncated":    archive[:len(archive)-1],
		"extended":     append(bytes.Clone(archive), 0),
	} {
		t.Run(name, func(t *testing.T) {
			h, _, _ := testHost(t)
			h.trust = func() (updates.Trust, error) { return updates.Trust{}, nil }
			withSource(&h, &fakeSource{candidate: c, archive: served})
			staged := false
			h.stageRelease = func(string, string, string) error { staged = true; return nil }
			r := updates.Request{ID: "update_tampered", Action: "prepare", Version: c.Version, ReleaseID: c.ReleaseID}
			if _, _, err := h.Prepare(t.Context(), r); !errors.Is(err, updates.ErrAsset) {
				t.Fatalf("unpinned updater prepared an archive that does not match its digest: %v", err)
			}
			if staged {
				t.Fatal("tampered archive reached staging")
			}
			if _, err := os.Lstat(filepath.Join(h.paths.releases, c.Version)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("tampered release is in the releases directory: %v", err)
			}
		})
	}
}

func TestPrepareRejectsSignatureForDifferentManifest(t *testing.T) {
	h, _, _ := testHost(t)
	archive, _, c := releaseArchive(t, "2.0.0", nil)
	c.Proof = signCandidate(c, strings.Repeat("f", 64))
	withSource(&h, &fakeSource{candidate: c, archive: archive})
	r := updates.Request{ID: "update_other_manifest", Action: "prepare", Version: c.Version, ReleaseID: c.ReleaseID}
	if _, _, err := h.Prepare(t.Context(), r); !errors.Is(err, updates.ErrSignature) {
		t.Fatalf("preparation accepted a proof for another manifest: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(h.paths.releases, c.Version)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rejected release remained in the releases directory: %v", err)
	}
}

func TestRootVerifierRejectsWrongRecoverySignerAndGeneration(t *testing.T) {
	h, _, _ := testHost(t)
	r := releaseproof.NewRotations(t)
	s := stepState(PhaseHold)
	h.trust = r.Pins.Trust
	s.PublisherProof = r.Sign(t, s.Candidate.Identity(), s.Manifest, r.WrongSigner)
	if err := h.verifyPrepared(s); !errors.Is(err, updates.ErrSignature) {
		t.Fatalf("root accepted a rotation signed by the initial publisher: %v", err)
	}

	trust, err := r.Pins.Trust()
	must(t, err)
	current, err := trust.WithRotation(r.Active)
	must(t, err)
	h.trust = func() (updates.Trust, error) { return current, nil }
	s.PublisherProof = r.Sign(t, s.Candidate.Identity(), s.Manifest, r.Active)
	must(t, h.verifyPrepared(s))
	for _, generation := range []*updates.Rotation{r.Previous, r.Future} {
		s.PublisherProof = r.Sign(t, s.Candidate.Identity(), s.Manifest, generation)
		// Sign with the trusted publisher but omit the rotation so its
		// recorded generation cannot reconcile this proof.
		s.PublisherProof.Rotation = nil
		if err := h.verifyPrepared(s); !errors.Is(err, updates.ErrSignature) {
			t.Fatalf("root accepted proof generation %d under policy %d: %v", generation.Generation, current.Generation(), err)
		}
	}
}

func TestRootUpdaterRefusesDevelopmentPinsOnProduction(t *testing.T) {
	h, installed, _ := testHost(t)
	r := releaseproof.NewRotations(t)
	r.Pins.Development = true
	h.trust = r.Pins.Trust
	archive, _, c := releaseArchive(t, "2.0.0", nil)
	source := &fakeSource{candidate: c, archive: archive}
	withSource(&h, source)
	request := updates.Request{ID: "update_lab_policy", Action: "prepare", Version: c.Version, ReleaseID: c.ReleaseID}
	if _, _, err := h.Prepare(t.Context(), request); !errors.Is(err, updates.ErrTrust) || source.releases != 0 {
		t.Fatalf("production accepted development trust: %v, releases read: %d", err, source.releases)
	}
	if err := h.verifyPrepared(stepState(PhaseHold)); !errors.Is(err, updates.ErrTrust) {
		t.Fatalf("production recheck accepted development pins: %v", err)
	}
	installed.lab = true
	if _, _, err := h.Prepare(t.Context(), request); !errors.Is(err, updates.ErrSignature) || source.releases != 1 {
		t.Fatalf("lab trust policy did not reject stable managed media: %v, releases read: %d", err, source.releases)
	}
}

func TestPreparePersistsAcceptedRecoveryRotation(t *testing.T) {
	h, _, _ := testHost(t)
	archive, manifest, c := releaseArchive(t, "2.0.0", nil)
	pub, old, err := ed25519.GenerateKey(nil)
	must(t, err)
	recovery, recoverKey, err := ed25519.GenerateKey(nil)
	must(t, err)
	replacement, replacementKey, err := ed25519.GenerateKey(nil)
	must(t, err)
	pins, err := json.Marshal(updates.Pins{Schema: 1, Publisher: hex.EncodeToString(pub), Recovery: hex.EncodeToString(recovery)})
	must(t, err)
	path := filepath.Join(t.TempDir(), "rotation.json")
	h.trust = func() (updates.Trust, error) {
		raw, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return updates.Trust{}, err
		}
		return updates.TrustFromRecords(pins, raw)
	}
	h.saveRotation = func(r *updates.Rotation) error {
		raw, err := json.Marshal(r)
		if err != nil {
			return err
		}
		return os.WriteFile(path, raw, 0600)
	}
	rotation, err := updates.SignRotation(7, replacement, recoverKey)
	must(t, err)
	c.Proof, err = updates.SignRelease(c.Identity(), manifest, replacementKey, rotation)
	must(t, err)
	withSource(&h, &fakeSource{candidate: c, archive: archive})
	request := updates.Request{ID: "update_rotate", Action: "prepare", Version: c.Version, ReleaseID: c.ReleaseID}
	h.stageRelease = func(string, string, string) error { return errors.New("staging failed") }
	if _, _, err := h.Prepare(t.Context(), request); !errors.Is(err, updates.ErrPrepareStaging) {
		t.Fatalf("expected staging failure: %v", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("recorded rotation before staging completed: %v", err)
	}
	// Windows cannot sync a directory handle opened by os.Open. The real
	// archive extraction and preparation still run on both platforms.
	h.stageRelease = func(tree, version, _ string) error {
		return os.Rename(tree, filepath.Join(h.paths.releases, version))
	}
	_, _, err = h.Prepare(t.Context(), request)
	must(t, err)
	trust, err := h.trust()
	must(t, err)
	if trust.Generation() != rotation.Generation {
		t.Fatalf("accepted generation was not persisted: got %d", trust.Generation())
	}
	revoked, err := updates.SignRelease(c.Identity(), manifest, old, nil)
	must(t, err)
	if err := trust.Verify(c.Identity(), manifest, revoked); !errors.Is(err, updates.ErrSignature) {
		t.Fatalf("persisted policy accepted the revoked publisher: %v", err)
	}
}

// Root keeps the signature it verified beside the staged release for the
// server to relay to agents. Unsigned media leaves no record, and a record that
// cannot be written stops the preparation instead of staging silently without it.
func TestPrepareRecordsTheVerifiedSignatureForAgents(t *testing.T) {
	h, _, _ := testHost(t)
	archive, _, c := releaseArchive(t, "2.0.0", nil)
	withSource(&h, &fakeSource{candidate: c, archive: archive})
	h.stageRelease = func(tree, version, _ string) error {
		return os.Rename(tree, filepath.Join(h.paths.releases, version))
	}
	var recorded []*updates.Signature
	var failure error
	h.saveSignature = func(version string, proof *updates.Signature) error {
		if version != proof.Version {
			t.Errorf("signature for %s recorded as %s", proof.Version, version)
		}
		recorded = append(recorded, proof)
		return failure
	}
	request := updates.Request{ID: "update_signed", Action: "prepare", Version: c.Version, ReleaseID: c.ReleaseID}
	if _, _, err := h.Prepare(t.Context(), request); err != nil {
		t.Fatal(err)
	}
	if len(recorded) != 1 || recorded[0] != c.Proof {
		t.Fatalf("verified signature was not recorded: %v", recorded)
	}
	failure = errors.New("read-only")
	must(t, os.RemoveAll(filepath.Join(h.paths.releases, c.Version)))
	if _, _, err := h.Prepare(t.Context(), request); !errors.Is(err, updates.ErrPrepareStaging) {
		t.Fatalf("preparation succeeded without the signature record: %v", err)
	}
	failure, recorded = nil, nil
	c.Proof = nil
	withSource(&h, &fakeSource{candidate: c, archive: archive})
	h.trust = func() (updates.Trust, error) { return updates.Trust{}, nil }
	must(t, os.RemoveAll(filepath.Join(h.paths.releases, c.Version)))
	if _, _, err := h.Prepare(t.Context(), request); err != nil {
		t.Fatal(err)
	}
	if len(recorded) != 0 {
		t.Fatalf("recorded a signature for unsigned media: %v", recorded)
	}
}
