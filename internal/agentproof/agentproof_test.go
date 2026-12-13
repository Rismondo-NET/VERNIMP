package agentproof_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/agentproof"
	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

// Every key in these tests is generated at test time.
type publisher struct {
	pins      []byte
	public    ed25519.PublicKey
	private   ed25519.PrivateKey
	recovery  ed25519.PrivateKey
	trust     updates.Trust
	agentHash map[string]string
}

func newPublisher(t *testing.T, development bool) publisher {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	recoveryPublic, recovery, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pins, err := json.Marshal(updates.Pins{Schema: 1, Publisher: hex.EncodeToString(public), Recovery: hex.EncodeToString(recoveryPublic), Development: development})
	if err != nil {
		t.Fatal(err)
	}
	trust, err := updates.TrustFromRecords(pins, nil)
	if err != nil || !trust.Available() {
		t.Fatalf("ephemeral pins: %v", err)
	}
	return publisher{pins: pins, public: public, private: private, recovery: recovery, trust: trust, agentHash: map[string]string{
		"":            sum("windows agent"),
		"linux-amd64": sum("linux amd64 agent"),
		"linux-arm64": sum("linux arm64 agent"),
	}}
}

func sum(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

const commit = "0123456789abcdef0123456789abcdef01234567"

func (p publisher) manifest(version, agentVersion string) []byte {
	return fmt.Appendf(nil, `{"schema":1,"version":%q,"agent_version":%q,"commit":%q,"go_version":"go1.27.5","os":"linux","arch":"amd64","files":{%q:%q,%q:%q,%q:%q,"vernimpd":%q}}`,
		version, agentVersion, commit,
		agentrelease.Binary, p.agentHash[""], agentrelease.LinuxAMD64, p.agentHash["linux-amd64"], agentrelease.LinuxARM64, p.agentHash["linux-arm64"], sum("daemon"))
}

func (p publisher) sign(t *testing.T, key ed25519.PrivateKey, version string, manifest []byte, rotation *updates.Rotation) []byte {
	t.Helper()
	id := updates.ReleaseIdentity{Version: version, Commit: commit, Archive: sum("archive " + version), Size: 4096}
	sig, err := updates.SignRelease(id, sum(string(manifest)), key, rotation)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(sig)
	if err != nil {
		t.Fatal(err)
	}
	return append(raw, '\n')
}

func (p publisher) proof(t *testing.T, version string) agentproof.Proof {
	t.Helper()
	manifest := p.manifest(version, version)
	return agentproof.Proof{Manifest: manifest, Signature: p.sign(t, p.private, version, manifest, nil)}
}

func TestVerifyBindsPlatformVersionAndDigest(t *testing.T) {
	p := newPublisher(t, false)
	proof := p.proof(t, "1.2.4")
	for _, platform := range []string{"", "linux-amd64", "linux-arm64"} {
		sig, err := agentproof.Verify(p.trust, proof, platform, "1.2.4", p.agentHash[platform])
		if err != nil || sig.Version != "1.2.4" {
			t.Fatalf("platform %q: %v", platform, err)
		}
		other := "linux-amd64"
		if platform == other {
			other = ""
		}
		if _, err := agentproof.Verify(p.trust, proof, platform, "1.2.4", p.agentHash[other]); !errors.Is(err, agentproof.ErrMismatch) {
			t.Fatalf("platform %q accepted another platform's executable: %v", platform, err)
		}
	}
	if _, err := agentproof.Verify(p.trust, proof, "", "1.2.5", p.agentHash[""]); !errors.Is(err, agentproof.ErrMismatch) {
		t.Fatalf("accepted a version the manifest does not name: %v", err)
	}
	if _, err := agentproof.Verify(p.trust, proof, "darwin-arm64", "1.2.4", p.agentHash[""]); !errors.Is(err, agentproof.ErrMismatch) {
		t.Fatalf("accepted an unknown platform: %v", err)
	}
	// A manifest that does not carry the agent version is never enough.
	unversioned := p.manifest("1.2.4", "")
	if _, err := agentproof.Verify(p.trust, agentproof.Proof{Manifest: unversioned, Signature: p.sign(t, p.private, "1.2.4", unversioned, nil)},
		"", "1.2.4", p.agentHash[""]); !errors.Is(err, agentproof.ErrMismatch) {
		t.Fatalf("accepted a manifest without the agent version: %v", err)
	}
}

func TestVerifyRefusesTamperingOtherKeysAndMissingTrust(t *testing.T) {
	p := newPublisher(t, false)
	proof := p.proof(t, "1.2.4")
	tampered := proof
	tampered.Manifest = []byte(strings.Replace(string(proof.Manifest), p.agentHash[""], sum("substituted"), 1))
	if _, err := agentproof.Verify(p.trust, tampered, "", "1.2.4", sum("substituted")); !errors.Is(err, updates.ErrSignature) {
		t.Fatalf("accepted a substituted manifest: %v", err)
	}
	other := newPublisher(t, false)
	if _, err := agentproof.Verify(other.trust, proof, "", "1.2.4", p.agentHash[""]); !errors.Is(err, updates.ErrSignature) {
		t.Fatalf("accepted another publisher's signature: %v", err)
	}
	if _, err := agentproof.Verify(updates.Trust{}, proof, "", "1.2.4", p.agentHash[""]); !errors.Is(err, updates.ErrTrust) {
		t.Fatalf("verified without local trust: %v", err)
	}
	broken := proof
	broken.Signature = []byte(`{"schema":1}`)
	if _, err := agentproof.Verify(p.trust, broken, "", "1.2.4", p.agentHash[""]); err == nil {
		t.Fatal("accepted an incomplete signature")
	}
	if _, err := agentproof.Verify(p.trust, agentproof.Proof{Signature: proof.Signature}, "", "1.2.4", p.agentHash[""]); !errors.Is(err, agentproof.ErrInvalid) {
		t.Fatalf("accepted a proof without a manifest: %v", err)
	}
}

func TestDevelopmentAndProductionTrustStaySeparate(t *testing.T) {
	version := "1.2.4-dev." + commit
	agent := "0.0.0-dev." + commit[:12]
	dev := newPublisher(t, true)
	manifest := dev.manifest(version, agent)
	proof := agentproof.Proof{Manifest: manifest, Signature: dev.sign(t, dev.private, version, manifest, nil)}
	if _, err := agentproof.Verify(dev.trust, proof, "linux-amd64", agent, dev.agentHash["linux-amd64"]); err != nil {
		t.Fatalf("development trust refused development media: %v", err)
	}
	// Even the same key pinned as production trust does not accept it.
	production := trustFor(t, dev.public, dev.recovery, false)
	if _, err := agentproof.Verify(production, proof, "linux-amd64", agent, dev.agentHash["linux-amd64"]); !errors.Is(err, updates.ErrSignature) {
		t.Fatalf("production trust accepted development media: %v", err)
	}
	stable := dev.proof(t, "1.2.4")
	if _, err := agentproof.Verify(dev.trust, stable, "", "1.2.4", dev.agentHash[""]); !errors.Is(err, updates.ErrSignature) {
		t.Fatalf("development trust accepted a stable release: %v", err)
	}
	// A valid signature on a release must not authorize an agent from the
	// other channel, even when both were signed by the same test key.
	for _, tc := range []struct {
		trust          updates.Trust
		release, agent string
	}{
		{production, "1.2.4", agent},
		{dev.trust, version, "1.2.4"},
	} {
		m := dev.manifest(tc.release, tc.agent)
		mixed := agentproof.Proof{Manifest: m, Signature: dev.sign(t, dev.private, tc.release, m, nil)}
		if _, err := agentproof.Verify(tc.trust, mixed, "", tc.agent, dev.agentHash[""]); !errors.Is(err, agentproof.ErrMismatch) {
			t.Errorf("release %q with agent %q: %v", tc.release, tc.agent, err)
		}
	}
}

func trustFor(t *testing.T, publisher ed25519.PublicKey, recovery ed25519.PrivateKey, development bool) updates.Trust {
	t.Helper()
	pins, err := json.Marshal(updates.Pins{Schema: 1, Publisher: hex.EncodeToString(publisher),
		Recovery: hex.EncodeToString(recovery.Public().(ed25519.PublicKey)), Development: development})
	if err != nil {
		t.Fatal(err)
	}
	trust, err := updates.TrustFromRecords(pins, nil)
	if err != nil {
		t.Fatal(err)
	}
	return trust
}

func TestRotationIsRecordedAndRevokesThePreviousPublisher(t *testing.T) {
	p := newPublisher(t, false)
	replacementPublic, replacement, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	rotation, err := updates.SignRotation(1, replacementPublic, p.recovery)
	if err != nil {
		t.Fatal(err)
	}
	manifest := p.manifest("1.3.0", "1.3.0")
	rotated := agentproof.Proof{Manifest: manifest, Signature: p.sign(t, replacement, "1.3.0", manifest, rotation)}
	sig, err := agentproof.Verify(p.trust, rotated, "", "1.3.0", p.agentHash[""])
	if err != nil {
		t.Fatalf("original pins refused a recovery-authorized publisher: %v", err)
	}
	record, err := agentproof.RotationRecord(p.trust, sig)
	if err != nil || record == nil {
		t.Fatalf("no rotation record for a newer generation: %s %v", record, err)
	}
	if again, err := agentproof.RotationRecord(p.trust, p.mustVerify(t, p.proof(t, "1.2.4"), "1.2.4")); again != nil || err != nil {
		t.Fatalf("recorded a rotation for generation zero: %s %v", again, err)
	}
	local, err := updates.TrustFromRecords(p.pins, record)
	if err != nil || local.Generation() != 1 {
		t.Fatalf("recorded rotation does not load: %v", err)
	}
	// The replaced key can no longer authorize an agent on this host.
	if _, err := agentproof.Verify(local, p.proof(t, "1.4.0"), "", "1.4.0", p.agentHash[""]); !errors.Is(err, updates.ErrSignature) {
		t.Fatalf("revoked publisher accepted after rotation: %v", err)
	}
	if _, err := agentproof.Verify(local, rotated, "", "1.3.0", p.agentHash[""]); err != nil {
		t.Fatalf("current publisher refused after rotation: %v", err)
	}
	// A rotation record without pins is not trust; it fails closed.
	if _, err := updates.TrustFromRecords(nil, record); !errors.Is(err, updates.ErrTrust) {
		t.Fatalf("rotation without pins: %v", err)
	}
}

func (p publisher) mustVerify(t *testing.T, proof agentproof.Proof, version string) *updates.Signature {
	t.Helper()
	sig, err := agentproof.Verify(p.trust, proof, "", version, p.agentHash[""])
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func TestParseAcceptsOnlyTheDocumentedEnvelope(t *testing.T) {
	p := newPublisher(t, false)
	proof := p.proof(t, "1.2.4")
	raw, err := json.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	got, err := agentproof.Parse(raw)
	if err != nil || string(got.Manifest) != string(proof.Manifest) || string(got.Signature) != string(proof.Signature) {
		t.Fatalf("round trip: %v", err)
	}
	for name, bad := range map[string][]byte{
		"empty":         nil,
		"extra field":   []byte(`{"manifest":"e30=","signature":"e30=","key":"x"}`),
		"trailing data": append(append([]byte{}, raw...), []byte(` {}`)...),
		"no signature":  []byte(`{"manifest":"e30="}`),
		"not base64":    []byte(`{"manifest":"!","signature":"e30="}`),
		"oversized":     make([]byte, agentproof.MaxWire+1),
	} {
		if _, err := agentproof.Parse(bad); !errors.Is(err, agentproof.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestBundleRelaysOnlyAConsistentStoredSignature(t *testing.T) {
	p := newPublisher(t, false)
	proof := p.proof(t, "1.2.4")
	if _, err := agentproof.Bundle("1.2.4", proof.Manifest, proof.Signature); err != nil {
		t.Fatal(err)
	}
	if _, err := agentproof.Bundle("1.2.5", proof.Manifest, proof.Signature); !errors.Is(err, agentproof.ErrInvalid) {
		t.Fatalf("relayed another release's signature: %v", err)
	}
	if _, err := agentproof.Bundle("1.2.4", append(proof.Manifest, ' '), proof.Signature); !errors.Is(err, agentproof.ErrInvalid) {
		t.Fatalf("relayed a signature for different manifest bytes: %v", err)
	}
}

func TestCatalogProofReadsTheRootRecordBesideTheRelease(t *testing.T) {
	p := newPublisher(t, false)
	base := t.TempDir()
	release := filepath.Join(base, "1.2.4")
	if err := os.Mkdir(release, 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := p.manifest("1.2.4", "1.2.4")
	if err := os.WriteFile(filepath.Join(release, "release-manifest.json"), manifest, 0o644); err != nil {
		t.Fatal(err)
	}
	catalog := agentrelease.Catalog{Directory: base, Current: "1.2.4"}
	want, err := catalog.LatestFor("linux-amd64")
	if err != nil || want.SHA256 != p.agentHash["linux-amd64"] {
		t.Fatalf("catalog: %+v %v", want, err)
	}
	if _, _, err := catalog.Proof(want); !errors.Is(err, agentrelease.ErrNoSignature) {
		t.Fatalf("unsigned release: %v", err)
	}
	signature := p.sign(t, p.private, "1.2.4", manifest, nil)
	if err := os.WriteFile(filepath.Join(base, agentrelease.SignatureFile("1.2.4")), signature, 0o644); err != nil {
		t.Fatal(err)
	}
	gotManifest, gotSignature, err := catalog.Proof(want)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := agentproof.Bundle(want.Release, gotManifest, gotSignature)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := agentproof.Verify(p.trust, proof, "linux-amd64", want.Version, want.SHA256); err != nil {
		t.Fatalf("relayed proof does not verify: %v", err)
	}
	changed := want
	changed.SHA256 = sum("other")
	if _, _, err := catalog.Proof(changed); err == nil {
		t.Fatal("served a proof for different agent metadata")
	}
}

func TestUpgradeRefusesSignedDowngrades(t *testing.T) {
	for _, c := range []struct {
		running, next string
		want          bool
	}{
		{"1.2.3", "1.2.4", true},
		{"1.2.3", "1.10.0", true},
		{"1.2.3", "1.2.3", false},
		{"1.2.4", "1.2.3", false},
		{"2.0.0", "1.9.9", false},
		{"0.0.0-dev.0123456789ab", "1.2.3", true},
		{"0.0.0-dev", "1.2.3", true},
		{"1.2.3", "0.0.0-dev.0123456789ab", true},
		{"0.0.0-dev.0123456789ab", "0.0.0-dev.0123456789ab", false},
		{"1.2.3", "1.2.4-rc.1", false},
		{"1.2.3", "", false},
	} {
		if got := agentproof.Upgrade(c.running, c.next); got != c.want {
			t.Errorf("Upgrade(%q, %q) = %t", c.running, c.next, got)
		}
	}
}

func TestCoverageListsEveryAgentTheSignatureAuthorizes(t *testing.T) {
	p := newPublisher(t, false)
	proof := p.proof(t, "1.2.4")
	got, err := agentproof.Coverage(p.trust, proof)
	if err != nil || len(got) != 3 {
		t.Fatalf("coverage: %+v, %v", got, err)
	}
	for _, a := range got {
		if a.Version != "1.2.4" || a.SHA256 != p.agentHash[a.Platform] {
			t.Fatalf("covered artifact %+v", a)
		}
	}
	if _, err := agentproof.Coverage(newPublisher(t, false).trust, proof); !errors.Is(err, updates.ErrSignature) {
		t.Fatalf("coverage under other pins: %v", err)
	}
	if _, err := agentproof.Coverage(updates.Trust{}, proof); !errors.Is(err, updates.ErrTrust) {
		t.Fatalf("coverage without pins: %v", err)
	}
	// A signed release without agent executables authorizes no agent.
	bare := []byte(fmt.Sprintf(`{"schema":1,"version":"1.2.4","agent_version":"1.2.4","commit":%q,"files":{"vernimpd":%q}}`, commit, sum("daemon")))
	if _, err := agentproof.Coverage(p.trust, agentproof.Proof{Manifest: bare, Signature: p.sign(t, p.private, "1.2.4", bare, nil)}); !errors.Is(err, agentproof.ErrMismatch) {
		t.Fatalf("coverage of a release without agents: %v", err)
	}
}
