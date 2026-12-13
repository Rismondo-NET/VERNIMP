// Package agentproof authenticates agent software against the offline
// publisher signature of the release that carries it.
//
// The release signature binds the SHA-256 of the exact release-manifest.json
// bytes, and that manifest names the agent version and the SHA-256 of each
// platform's agent executable. An agent therefore needs only the manifest and
// the detached signature to prove, before it downloads anything, that the
// offered version and digest for its own platform were published by the
// holder of the offline key. The server relays both documents. It is never a
// source of trust: an agent verifies with its compiled-in pins or with pins
// that an administrator placed on the host.
package agentproof

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

const (
	// MaxManifest matches the installed release manifest read limit.
	MaxManifest = 1 << 20
	// MaxWire bounds the JSON envelope carrying both base64 documents.
	MaxWire = 2 << 20
)

var (
	// ErrInvalid means the relayed documents are malformed or inconsistent.
	ErrInvalid = errors.New("agent update publisher proof is malformed")
	// ErrMismatch means a valid release signature does not cover this
	// platform's executable at the offered version and SHA-256.
	ErrMismatch = errors.New("publisher-signed release does not name this agent version and SHA-256 for this platform")
	// ErrDowngrade means a signed offer would not move the agent forward.
	ErrDowngrade = errors.New("signed agent update is not newer than the running agent")
)

// Proof is the body of GET /worker/v1/agent-proof/{version}: the exact bytes
// of the release manifest and of the detached release signature.
type Proof struct {
	Manifest  []byte `json:"manifest"`
	Signature []byte `json:"signature"`
}

// Parse decodes one envelope with exactly the two documented fields.
func Parse(raw []byte) (Proof, error) {
	var p Proof
	if len(raw) == 0 || len(raw) > MaxWire {
		return Proof{}, ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil {
		return Proof{}, ErrInvalid
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return Proof{}, ErrInvalid
	}
	if len(p.Manifest) == 0 || len(p.Manifest) > MaxManifest || len(p.Signature) == 0 || len(p.Signature) > updates.SignatureLimit {
		return Proof{}, ErrInvalid
	}
	return p, nil
}

// Bundle checks that a stored signature names this installed release and its
// manifest bytes. It authenticates nothing; it keeps a server from relaying a
// signature it already knows cannot match.
func Bundle(release string, manifest, signature []byte) (Proof, error) {
	if len(manifest) == 0 || len(manifest) > MaxManifest {
		return Proof{}, ErrInvalid
	}
	sig, err := updates.ParseSignature(signature)
	if err != nil || sig.Version != release || sig.Manifest != digest(manifest) {
		return Proof{}, ErrInvalid
	}
	return Proof{Manifest: bytes.Clone(manifest), Signature: bytes.Clone(bytes.TrimSpace(signature))}, nil
}

// Platform names the agentrelease platform of an executable built for
// goos/goarch. Windows x64 is the empty platform for compatibility.
func Platform(goos, goarch string) (string, bool) {
	switch goos + "/" + goarch {
	case "windows/amd64":
		return "", true
	case "linux/amd64":
		return "linux-amd64", true
	case "linux/arm64":
		return "linux-arm64", true
	default:
		return "", false
	}
}

type manifestIdentity struct {
	Version string            `json:"version"`
	Commit  string            `json:"commit"`
	Agent   string            `json:"agent_version"`
	Files   map[string]string `json:"files"`
}

// Verify authenticates the identity of an agent executable before download.
// It checks the publisher signature first and reads the manifest only after
// its digest is authenticated. The caller must still hash the downloaded
// bytes against sha256. The returned signature lets the caller record a
// recovery generation newer than its local trust.
func Verify(trust updates.Trust, p Proof, platform, version, sha256Hex string) (*updates.Signature, error) {
	if !trust.Available() {
		return nil, updates.ErrTrust
	}
	name := agentrelease.BinaryName(platform)
	if name == "" || !agentrelease.ValidVersion(version) || !agentrelease.ValidSHA256(sha256Hex) {
		return nil, ErrMismatch
	}
	if len(p.Manifest) == 0 || len(p.Manifest) > MaxManifest {
		return nil, ErrInvalid
	}
	sig, err := updates.ParseSignature(p.Signature)
	if err != nil {
		return nil, ErrInvalid
	}
	if err := trust.Verify(sig.ReleaseIdentity, digest(p.Manifest), sig); err != nil {
		return nil, err
	}
	var m manifestIdentity
	if json.Unmarshal(p.Manifest, &m) != nil {
		return nil, ErrInvalid
	}
	if m.Version != sig.Version || m.Commit != sig.Commit || m.Agent != version || m.Files[name] != sha256Hex ||
		strings.HasPrefix(m.Agent, "0.0.0-dev.") != trust.Development() {
		return nil, ErrMismatch
	}
	return sig, nil
}

// Artifact is one agent executable that a release signature covers.
type Artifact struct {
	Platform string
	Version  string
	SHA256   string
}

// Platforms lists every agent platform a release can carry.
var Platforms = []string{"", "linux-amd64", "linux-arm64"}

// Coverage authenticates p with trust and lists the agent executables an
// agent holding that trust would accept from it. Release producers use it to
// check a signature offline before distributing it.
func Coverage(trust updates.Trust, p Proof) ([]Artifact, error) {
	if !trust.Available() {
		return nil, updates.ErrTrust
	}
	sig, err := updates.ParseSignature(p.Signature)
	if err != nil || len(p.Manifest) == 0 || len(p.Manifest) > MaxManifest {
		return nil, ErrInvalid
	}
	if err := trust.Verify(sig.ReleaseIdentity, digest(p.Manifest), sig); err != nil {
		return nil, err
	}
	var m manifestIdentity
	if json.Unmarshal(p.Manifest, &m) != nil {
		return nil, ErrInvalid
	}
	var out []Artifact
	for _, platform := range Platforms {
		sum, ok := m.Files[agentrelease.BinaryName(platform)]
		if !ok {
			continue
		}
		if _, err := Verify(trust, p, platform, m.Agent, sum); err != nil {
			return nil, err
		}
		out = append(out, Artifact{Platform: platform, Version: m.Agent, SHA256: sum})
	}
	if len(out) == 0 {
		return nil, ErrMismatch
	}
	return out, nil
}

// RotationRecord returns the recovery statement to record locally when an
// accepted signature advances the publisher generation, or nil.
func RotationRecord(trust updates.Trust, sig *updates.Signature) ([]byte, error) {
	if sig == nil || sig.Generation <= trust.Generation() {
		return nil, nil
	}
	if sig.Rotation == nil {
		return nil, updates.ErrSignature
	}
	return json.Marshal(sig.Rotation)
}

// Upgrade reports whether a signed offer moves the agent forward. Production
// publisher trust signs stable versions only, so a stable target must be
// strictly newer than a stable running version; any stable release replaces a
// development build. Development trust signs development versions, which
// have no order and need only differ from the running build.
func Upgrade(running, next string) bool {
	if !agentrelease.ValidVersion(next) || running == next {
		return false
	}
	if strings.Contains(next, "-") {
		return strings.HasPrefix(next, "0.0.0-dev.")
	}
	old, ok := stable(running)
	if !ok {
		return true
	}
	target, _ := stable(next)
	for i := range old {
		if old[i] != target[i] {
			return target[i] > old[i]
		}
	}
	return false
}

func stable(version string) ([3]uint64, bool) {
	var out [3]uint64
	if !agentrelease.ValidVersion(version) || strings.Contains(version, "-") {
		return out, false
	}
	for i, part := range strings.Split(version, ".") {
		for _, r := range part {
			out[i] = out[i]*10 + uint64(r-'0')
		}
	}
	return out, true
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
