package updates

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const (
	SignatureLimit = 4096
	TrustPath      = "/etc/vernimp/release-keys.json"
	RotationPath   = "/etc/vernimp/release-rotation.json"
)

var (
	ErrUnsigned  = errors.New("release is missing its publisher signature")
	ErrSignature = errors.New("release publisher signature or recovery rotation is invalid")
	ErrTrust     = errors.New("release trust is unavailable or invalid")
)

// The owner sets these to the ceremony's public keys in a reviewed commit
// to enable signed releases. An empty pair leaves signing optional.
const embeddedPublisher = ""
const embeddedRecovery = ""

func EmbeddedPins() Pins {
	return Pins{Schema: 1, Publisher: embeddedPublisher, Recovery: embeddedRecovery}
}

func AssetName(version string) string     { return "vernimp-" + version + ".tar.gz" }
func SignatureName(version string) string { return AssetName(version) + ".sig.json" }

type Pins struct {
	Schema      int    `json:"schema"`
	Publisher   string `json:"publisher"`
	Recovery    string `json:"recovery"`
	Development bool   `json:"development,omitempty"`
}

// Trust has one active publisher and a separate, fixed recovery authority.
// Each recovery statement names the entire replacement policy and can skip
// generations. A locally recorded generation never moves backwards.
type Trust struct {
	publisher, recovery ed25519.PublicKey
	productionPublisher ed25519.PublicKey
	development         bool
	rotation            *Rotation
}

func (t Trust) Available() bool { return len(t.publisher) == ed25519.PublicKeySize }

func (t Trust) Development() bool { return t.development }

func KeyID(key ed25519.PublicKey) string { return fmt.Sprintf("%x", sha256.Sum256(key)) }

func ParsePublicKey(value string) ed25519.PublicKey {
	if !digestRE.MatchString(value) {
		return nil
	}
	key, _ := hex.DecodeString(value)
	return key
}

func NewTrust(publisher, recovery ed25519.PublicKey) (Trust, error) {
	if len(publisher) != ed25519.PublicKeySize || len(recovery) != ed25519.PublicKeySize ||
		bytes.Equal(publisher, recovery) || bytes.Equal(publisher, make(ed25519.PublicKey, ed25519.PublicKeySize)) ||
		bytes.Equal(recovery, make(ed25519.PublicKey, ed25519.PublicKeySize)) {
		return Trust{}, ErrTrust
	}
	return Trust{publisher: bytes.Clone(publisher), recovery: bytes.Clone(recovery)}, nil
}

func (p Pins) Trust() (Trust, error) {
	return p.trust(ParsePublicKey(embeddedPublisher))
}

func (p Pins) trust(production ed25519.PublicKey) (Trust, error) {
	if p.Schema != 1 {
		return Trust{}, ErrTrust
	}
	t, err := NewTrust(ParsePublicKey(p.Publisher), ParsePublicKey(p.Recovery))
	if err != nil || p.Development && bytes.Equal(t.publisher, production) {
		return Trust{}, ErrTrust
	}
	t.development, t.productionPublisher = p.Development, production
	return t, nil
}

// Pins may be formatted by administrators. Protocol statements and envelopes
// use canonical JSON, which also rejects case aliases and duplicate keys.
func ParsePins(raw []byte) (Pins, error) {
	var p Pins
	if !canonicalJSON(raw, &p) {
		return Pins{}, ErrTrust
	}
	_, err := p.Trust()
	return p, err
}

func canonicalJSON(raw []byte, target any) bool {
	raw = bytes.TrimSpace(raw)
	var compact bytes.Buffer
	if len(raw) == 0 || len(raw) > SignatureLimit || json.Compact(&compact, raw) != nil ||
		json.Unmarshal(compact.Bytes(), target) != nil {
		return false
	}
	b, err := json.Marshal(target)
	return err == nil && bytes.Equal(compact.Bytes(), b)
}

type ReleaseIdentity struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
	Archive string `json:"archive_sha256"`
	Size    int64  `json:"archive_size"`
}

// ValidSigningVersion accepts stable versions and development media whose
// version names the same commit as the signed archive identity.
func ValidSigningVersion(version, commit string) bool {
	if !commitRE.MatchString(commit) {
		return false
	}
	base, revision, dev := strings.Cut(version, "-dev.")
	return ValidVersion(base) && (!dev || strings.TrimSuffix(revision, "+dirty") == commit)
}

func (r ReleaseIdentity) valid() bool {
	return ValidSigningVersion(r.Version, r.Commit) && digestRE.MatchString(r.Archive) &&
		r.Size > 0 && r.Size <= MaxAssetSize
}

type Signature struct {
	Schema int `json:"schema"`
	ReleaseIdentity
	Manifest   string    `json:"manifest_sha256"`
	Key        string    `json:"key_id"`
	Generation uint32    `json:"generation"`
	Value      []byte    `json:"signature"`
	Rotation   *Rotation `json:"rotation,omitempty"`
}

func ParseSignature(raw []byte) (*Signature, error) {
	var proof Signature
	if !canonicalJSON(raw, &proof) {
		return nil, ErrSignature
	}
	return &proof, nil
}

func (s Signature) message() []byte {
	return fmt.Appendf(nil, "VERNIMP release manifest digest v1\n%s\n%s\n%s\n%d\n%s\n%s\n%d\n",
		s.Version, s.Commit, s.Archive, s.Size, s.Manifest, s.Key, s.Generation)
}

func SignRelease(data ReleaseIdentity, manifest string, key ed25519.PrivateKey, rotation *Rotation) (*Signature, error) {
	if !data.valid() || !digestRE.MatchString(manifest) || len(key) != ed25519.PrivateKeySize {
		return nil, ErrSignature
	}
	proof := &Signature{Schema: 1, ReleaseIdentity: data, Manifest: manifest,
		Key: KeyID(key.Public().(ed25519.PublicKey)), Rotation: rotation}
	if rotation != nil {
		proof.Generation = rotation.Generation
	}
	proof.Value = ed25519.Sign(key, proof.message())
	return proof, nil
}

type Rotation struct {
	Schema     int    `json:"schema"`
	Generation uint32 `json:"generation"`
	Publisher  string `json:"publisher"`
	Value      []byte `json:"signature"`
}

func ParseRotation(raw []byte) (*Rotation, error) {
	var r Rotation
	if !canonicalJSON(raw, &r) {
		return nil, ErrSignature
	}
	return &r, nil
}

func (r Rotation) message() []byte {
	return fmt.Appendf(nil, "VERNIMP publisher recovery v1\n%d\n%s\n", r.Generation, r.Publisher)
}

func SignRotation(generation uint32, publisher ed25519.PublicKey, recovery ed25519.PrivateKey) (*Rotation, error) {
	if generation == 0 || len(recovery) != ed25519.PrivateKeySize {
		return nil, ErrSignature
	}
	if _, err := NewTrust(publisher, recovery.Public().(ed25519.PublicKey)); err != nil {
		return nil, err
	}
	r := &Rotation{Schema: 1, Generation: generation, Publisher: hex.EncodeToString(publisher)}
	r.Value = ed25519.Sign(recovery, r.message())
	return r, nil
}

func (t Trust) Generation() uint32 {
	if t.rotation != nil {
		return t.rotation.Generation
	}
	return 0
}

func (t Trust) WithRotation(r *Rotation) (Trust, error) {
	if r == nil {
		return t, nil
	}
	publisher := ParsePublicKey(r.Publisher)
	if !t.Available() || r.Schema != 1 || r.Generation == 0 ||
		r.Generation < t.Generation() || len(r.Value) != ed25519.SignatureSize ||
		!ed25519.Verify(t.recovery, r.message(), r.Value) {
		return Trust{}, ErrSignature
	}
	if _, err := NewTrust(publisher, t.recovery); err != nil {
		return Trust{}, ErrSignature
	}
	if t.development && bytes.Equal(publisher, t.productionPublisher) {
		return Trust{}, ErrSignature
	}
	if r.Generation == t.Generation() && !bytes.Equal(t.publisher, publisher) {
		return Trust{}, ErrSignature
	}
	t.publisher = publisher
	t.rotation = &Rotation{Schema: r.Schema, Generation: r.Generation, Publisher: r.Publisher, Value: bytes.Clone(r.Value)}
	return t, nil
}

// Verify applies publisher policy to an already digest-checked archive and
// its independently observed manifest.
func (t Trust) Verify(data ReleaseIdentity, manifest string, proof *Signature) error {
	if !digestRE.MatchString(manifest) || proof != nil && proof.Manifest != manifest {
		return ErrSignature
	}
	return t.verify(data, proof)
}

// VerifyMetadata qualifies a stable catalog entry before the archive is
// available. Call Verify with the extracted manifest before installing it.
func (t Trust) VerifyMetadata(data ReleaseIdentity, proof *Signature) error {
	if !ValidVersion(data.Version) {
		return ErrSignature
	}
	return t.verify(data, proof)
}

func (t Trust) verify(data ReleaseIdentity, proof *Signature) error {
	if proof == nil {
		if !t.Available() && ValidVersion(data.Version) {
			if !data.valid() {
				return ErrSignature
			}
			return nil
		}
		return ErrUnsigned
	}
	if !t.Available() {
		return ErrTrust
	}
	development := !ValidVersion(data.Version)
	if proof.Schema != 1 || !data.valid() || proof.ReleaseIdentity != data ||
		!digestRE.MatchString(proof.Manifest) || t.development != development {
		return ErrSignature
	}
	current, err := t.WithRotation(proof.Rotation)
	if err != nil || proof.Generation != current.Generation() || proof.Key != KeyID(current.publisher) ||
		len(proof.Value) != ed25519.SignatureSize || !ed25519.Verify(current.publisher, proof.message(), proof.Value) {
		return ErrSignature
	}
	return nil
}

// TrustFromRecords requires both local pins if supplied. Only absent records
// and an empty embedded pair enable stable releases without a signature.
func TrustFromRecords(pins, rotation []byte) (Trust, error) {
	return trustFromRecords(EmbeddedPins(), pins, rotation)
}

func trustFromRecords(embedded Pins, pins, rotation []byte) (Trust, error) {
	p := embedded
	if pins != nil {
		p = Pins{}
		if !canonicalJSON(pins, &p) {
			return Trust{}, ErrTrust
		}
	}
	if pins == nil && p.Publisher == "" && p.Recovery == "" && rotation == nil {
		return Trust{}, nil
	}
	t, err := p.trust(ParsePublicKey(embedded.Publisher))
	if err != nil || rotation == nil {
		return t, err
	}
	r, err := ParseRotation(rotation)
	if err != nil {
		return Trust{}, ErrTrust
	}
	return t.WithRotation(r)
}
