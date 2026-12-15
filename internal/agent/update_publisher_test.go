package agent

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/agentproof"
	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

// testPublisher is an offline publisher whose keys exist only for one test.
type testPublisher struct {
	pins     []byte
	private  ed25519.PrivateKey
	recovery ed25519.PrivateKey
}

const testPublisherCommit = "0123456789abcdef0123456789abcdef01234567"

func newTestPublisher(t *testing.T) testPublisher {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	recoveryPublic, recovery, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pins, err := json.Marshal(updates.Pins{Schema: 1, Publisher: hex.EncodeToString(public), Recovery: hex.EncodeToString(recoveryPublic)})
	if err != nil {
		t.Fatal(err)
	}
	return testPublisher{pins: pins, private: private, recovery: recovery}
}

func testSHA256(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// proof returns the wire document the server relays for release version,
// naming digest as this platform's agent executable.
func (p testPublisher) proof(t *testing.T, version, digest string, key ed25519.PrivateKey, rotation *updates.Rotation) []byte {
	t.Helper()
	platform, ok := agentproof.Platform(runtime.GOOS, runtime.GOARCH)
	if !ok {
		t.Fatalf("no agent release for %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	files := map[string]string{
		agentrelease.Binary:     testSHA256("windows agent"),
		agentrelease.LinuxAMD64: testSHA256("linux amd64 agent"),
		agentrelease.LinuxARM64: testSHA256("linux arm64 agent"),
		"vernimpd":              testSHA256("daemon"),
	}
	files[agentrelease.BinaryName(platform)] = digest
	rawFiles, err := json.Marshal(files)
	if err != nil {
		t.Fatal(err)
	}
	manifest := fmt.Appendf(nil, `{"schema":1,"version":%q,"agent_version":%q,"commit":%q,"go_version":"go1.27.5","os":"linux","arch":"amd64","files":%s}`,
		version, version, testPublisherCommit, rawFiles)
	sig, err := updates.SignRelease(updates.ReleaseIdentity{Version: version, Commit: testPublisherCommit, Archive: testSHA256("archive " + version), Size: 4096},
		testSHA256(string(manifest)), key, rotation)
	if err != nil {
		t.Fatal(err)
	}
	rawSig, err := json.Marshal(sig)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(agentproof.Proof{Manifest: manifest, Signature: append(rawSig, '\n')})
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func TestPublisherGateWithoutPinsIsTheUnpinnedMode(t *testing.T) {
	t.Parallel()
	gate, err := newPublisherGate(nil, nil)
	if err != nil || gate.required() {
		t.Fatalf("absent records: required=%t, %v", gate.required(), err)
	}
	target := updateTarget{ID: "wau_test", Version: "1.2.4", SHA256: testSHA256("next")}
	if _, code, err := gate.verify(newTestPublisher(t).proof(t, "1.2.4", target.SHA256, newTestPublisher(t).private, nil), target, "1.2.3"); err == nil || code != logPublisherTrustInvalid {
		t.Fatalf("an unpinned gate verified a proof: %q, %v", code, err)
	}
	p := newTestPublisher(t)
	for name, records := range map[string][2][]byte{
		"broken pins":         {[]byte(`{"schema":1}`), nil},
		"rotation, no pins":   {nil, []byte(`{"schema":1}`)},
		"pins, bad rotation":  {p.pins, []byte(`{"schema":1,"generation":1}`)},
		"pins, trailing data": {append(append([]byte{}, p.pins...), []byte(`{}`)...), nil},
	} {
		if _, err := newPublisherGate(records[0], records[1]); !errors.Is(err, errPublisherTrust) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestPublisherGateVerifiesVersionDigestAndRefusesDowngrade(t *testing.T) {
	t.Parallel()
	p := newTestPublisher(t)
	gate, err := newPublisherGate(p.pins, nil)
	if err != nil || !gate.required() {
		t.Fatalf("pinned gate: required=%t, %v", gate.required(), err)
	}
	target := updateTarget{ID: "wau_test", Version: "1.2.4", SHA256: testSHA256("next")}
	proof := p.proof(t, "1.2.4", target.SHA256, p.private, nil)
	if rotation, code, err := gate.verify(proof, target, "1.2.3"); err != nil || code != logPublisherVerified || rotation != nil {
		t.Fatalf("valid proof: %q, %s, %v", code, rotation, err)
	}
	other := newTestPublisher(t)
	for name, c := range map[string]struct {
		raw     []byte
		target  updateTarget
		running string
		code    string
	}{
		"other digest":         {proof, updateTarget{ID: target.ID, Version: "1.2.4", SHA256: testSHA256("substituted")}, "1.2.3", logPublisherMismatch},
		"other version":        {proof, updateTarget{ID: target.ID, Version: "1.2.5", SHA256: target.SHA256}, "1.2.3", logPublisherMismatch},
		"other publisher":      {other.proof(t, "1.2.4", target.SHA256, other.private, nil), target, "1.2.3", logPublisherRefused},
		"not a proof":          {[]byte(`{"manifest":"","signature":""}`), target, "1.2.3", logPublisherInvalid},
		"unknown field":        {[]byte(`{"manifest":"e30=","signature":"e30=","note":1}`), target, "1.2.3", logPublisherInvalid},
		"signed downgrade":     {p.proof(t, "1.2.2", target.SHA256, p.private, nil), updateTarget{ID: target.ID, Version: "1.2.2", SHA256: target.SHA256}, "1.2.3", logPublisherDowngrade},
		"signed same build":    {proof, target, "1.2.4", logPublisherDowngrade},
		"same dev build":       {proof, updateTarget{ID: target.ID, Version: "0.0.0-dev.0123456789ab", SHA256: target.SHA256}, "0.0.0-dev.0123456789ab", logPublisherDowngrade},
		"production signs dev": {proof, updateTarget{ID: target.ID, Version: "0.0.0-dev.0123456789ab", SHA256: target.SHA256}, "1.2.3", logPublisherMismatch},
	} {
		if rotation, code, err := gate.verify(c.raw, c.target, c.running); !errors.Is(err, errPublisherProof) || code != c.code || rotation != nil {
			t.Fatalf("%s: %q, %v", name, code, err)
		}
	}
}

func TestPublisherGateRecordsRotationAndRevokesTheOldPublisher(t *testing.T) {
	t.Parallel()
	p := newTestPublisher(t)
	gate, err := newPublisherGate(p.pins, nil)
	if err != nil {
		t.Fatal(err)
	}
	replacementPublic, replacement, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	statement, err := updates.SignRotation(1, replacementPublic, p.recovery)
	if err != nil {
		t.Fatal(err)
	}
	target := updateTarget{ID: "wau_test", Version: "1.2.4", SHA256: testSHA256("next")}
	rotation, code, err := gate.verify(p.proof(t, "1.2.4", target.SHA256, replacement, statement), target, "1.2.3")
	if err != nil || code != logPublisherVerified || rotation == nil {
		t.Fatalf("rotated proof: %q, %v", code, err)
	}
	rotated, err := newPublisherGate(p.pins, rotation)
	if err != nil || !rotated.required() {
		t.Fatalf("recorded rotation: %v", err)
	}
	if _, code, err := rotated.verify(p.proof(t, "1.2.5", target.SHA256, p.private, nil), updateTarget{ID: target.ID, Version: "1.2.5", SHA256: target.SHA256}, "1.2.4"); err == nil || code != logPublisherRefused {
		t.Fatalf("revoked publisher still signs: %q, %v", code, err)
	}
	// Every later release carries the statement; it is recorded only once.
	if again, code, err := rotated.verify(p.proof(t, "1.2.5", target.SHA256, replacement, statement), updateTarget{ID: target.ID, Version: "1.2.5", SHA256: target.SHA256}, "1.2.4"); err != nil || code != logPublisherVerified || again != nil {
		t.Fatalf("replacement publisher: %q, %s, %v", code, again, err)
	}
}
