package updates

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestUnpinnedVerificationRequiresACompleteStableIdentity(t *testing.T) {
	t.Parallel()
	stable := ReleaseIdentity{Version: "2.0.0", Commit: strings.Repeat("a", 40), Archive: strings.Repeat("b", 64), Size: 100}
	manifest := strings.Repeat("c", 64)
	if err := (Trust{}).Verify(stable, manifest, nil); err != nil {
		t.Fatal(err)
	}
	invalid := stable
	invalid.Size = MaxAssetSize + 1
	if err := (Trust{}).Verify(invalid, manifest, nil); !errors.Is(err, ErrSignature) {
		t.Fatalf("accepted oversized archive: %v", err)
	}
	if err := (Trust{}).Verify(stable, "", nil); !errors.Is(err, ErrSignature) {
		t.Fatalf("accepted unverified manifest: %v", err)
	}
	development := stable
	development.Version += "-dev." + stable.Commit
	if err := (Trust{}).Verify(development, manifest, nil); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("accepted unsigned development media without opt-in: %v", err)
	}
}

func TestPublisherProofAndRecovery(t *testing.T) {
	t.Parallel()
	initial, old, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	recovery, recoverKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	replacement, next, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pins, err := NewTrust(initial, recovery)
	if err != nil {
		t.Fatal(err)
	}
	data := ReleaseIdentity{"2.0.0", strings.Repeat("a", 40), strings.Repeat("b", 64), 100}
	manifest := strings.Repeat("c", 64)
	proof, err := SignRelease(data, manifest, old, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := pins.Verify(data, manifest, proof); err != nil {
		t.Fatal(err)
	}
	if err := pins.Verify(data, manifest, nil); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("unsigned release: %v", err)
	}
	if err := pins.Verify(data, strings.Repeat("d", 64), proof); !errors.Is(err, ErrSignature) {
		t.Fatalf("different manifest: %v", err)
	}
	tampered := data
	tampered.Archive = strings.Repeat("d", 64)
	if err := pins.Verify(tampered, manifest, proof); !errors.Is(err, ErrSignature) {
		t.Fatalf("different archive: %v", err)
	}
	rotation, err := SignRotation(3, replacement, recoverKey)
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := SignRelease(data, manifest, next, rotation)
	if err != nil {
		t.Fatal(err)
	}
	if err := pins.Verify(data, manifest, rotated); err != nil {
		t.Fatal(err)
	}
	persisted, err := pins.WithRotation(rotation)
	if err != nil {
		t.Fatal(err)
	}
	if err := persisted.Verify(data, manifest, proof); !errors.Is(err, ErrSignature) {
		t.Fatalf("revoked publisher: %v", err)
	}
	bogus, err := SignRotation(4, replacement, old)
	if err != nil {
		t.Fatal(err)
	}
	bad := *rotated
	bad.Rotation = bogus
	if err := pins.Verify(data, manifest, &bad); !errors.Is(err, ErrSignature) {
		t.Fatalf("rotation signed by publisher: %v", err)
	}
	wrong, err := SignRelease(data, manifest, next, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := pins.Verify(data, manifest, wrong); !errors.Is(err, ErrSignature) {
		t.Fatalf("untrusted publisher: %v", err)
	}
	if err := (Trust{}).Verify(data, manifest, proof); !errors.Is(err, ErrTrust) {
		t.Fatalf("release supplied its own bootstrap trust: %v", err)
	}
}

func TestRotationRejectsOlderAndConflictingGenerations(t *testing.T) {
	t.Parallel()
	publisher, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	recovery, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := NewTrust(publisher, recovery)
	if err != nil {
		t.Fatal(err)
	}
	record, err := SignRotation(3, publisher, key)
	if err != nil {
		t.Fatal(err)
	}
	trust, err = trust.WithRotation(record)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := trust.WithRotation(record); err != nil {
		t.Fatalf("identical rotation did not replay safely: %v", err)
	}
	for _, generation := range []uint32{2, 3} {
		statement, err := SignRotation(generation, other, key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := trust.WithRotation(statement); !errors.Is(err, ErrSignature) {
			t.Fatalf("accepted replacement at generation %d: %v", generation, err)
		}
	}
}

func TestSignatureRequiresCanonicalJSONAndObservedManifest(t *testing.T) {
	t.Parallel()
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	recovery, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := NewTrust(public, recovery)
	if err != nil {
		t.Fatal(err)
	}
	id := ReleaseIdentity{"2.0.0", strings.Repeat("a", 40), strings.Repeat("b", 64), 100}
	proof, err := SignRelease(id, strings.Repeat("c", 64), key, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	duplicate := append([]byte(`{"schema":1,`), raw[1:]...)
	if _, err := ParseSignature(duplicate); !errors.Is(err, ErrSignature) {
		t.Fatalf("accepted a duplicate field: %v", err)
	}
	if err := trust.Verify(id, "", proof); !errors.Is(err, ErrSignature) {
		t.Fatalf("verified an archive without an observed manifest digest: %v", err)
	}
}

func TestDevelopmentSignatureRequiresSeparateDevelopmentPins(t *testing.T) {
	t.Parallel()
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	recovery, recoverKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	prod, prodKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	commit := strings.Repeat("a", 40)
	manifest := strings.Repeat("b", 64)
	id := ReleaseIdentity{"2.0.0-dev." + commit, commit, strings.Repeat("c", 64), 100}
	pins := Pins{Schema: 1, Publisher: hex.EncodeToString(public), Recovery: hex.EncodeToString(recovery)}
	proof, err := SignRelease(id, manifest, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	stable, err := pins.trust(prod)
	if err != nil {
		t.Fatal(err)
	}
	if err := stable.Verify(id, manifest, proof); !errors.Is(err, ErrSignature) {
		t.Fatalf("production trust accepted development release: %v", err)
	}
	pins.Development = true
	lab, err := pins.trust(prod)
	if err != nil {
		t.Fatal(err)
	}
	if err := lab.Verify(id, manifest, proof); err != nil {
		t.Fatal(err)
	}
	if err := lab.VerifyMetadata(id, proof); !errors.Is(err, ErrSignature) {
		t.Fatalf("managed catalog accepted development metadata: %v", err)
	}
	stableID := id
	stableID.Version = "2.0.0"
	stableProof, err := SignRelease(stableID, manifest, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := stable.Verify(stableID, manifest, stableProof); err != nil {
		t.Fatal(err)
	}
	if err := lab.Verify(stableID, manifest, stableProof); !errors.Is(err, ErrSignature) {
		t.Fatalf("lab trust accepted a stable release: %v", err)
	}
	if err := lab.VerifyMetadata(stableID, stableProof); !errors.Is(err, ErrSignature) {
		t.Fatalf("lab trust accepted stable catalog metadata: %v", err)
	}
	s, _, _ := holdService(t)
	trust := stable
	s.Source = &GitHub{trust: func() (Trust, error) { return trust, nil }}
	if v, err := s.View(t.Context()); err != nil || v.DevelopmentTrust {
		t.Fatalf("ordinary pins reported development trust: %+v %v", v, err)
	}
	trust = lab
	if v, err := s.View(t.Context()); err != nil || !v.DevelopmentTrust {
		t.Fatalf("active development pins were not reported: %+v %v", v, err)
	}
	rotation, err := SignRotation(1, prod, recoverKey)
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := SignRelease(id, manifest, prodKey, rotation)
	if err != nil {
		t.Fatal(err)
	}
	if err := lab.Verify(id, manifest, wrong); !errors.Is(err, ErrSignature) {
		t.Fatalf("development trust accepted the production publisher after rotation: %v", err)
	}
	pins.Publisher = hex.EncodeToString(prod)
	if _, err := pins.trust(prod); !errors.Is(err, ErrTrust) {
		t.Fatalf("accepted production publisher as development pin: %v", err)
	}
}
