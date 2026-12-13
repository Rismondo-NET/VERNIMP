package agent

import (
	"errors"
	"runtime"

	"github.com/Rismondo-NET/VERNIMP/internal/agentproof"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

const (
	// publisherPinsFile holds publisher pins an administrator placed on this
	// host. It replaces the compiled-in pins, exactly as release-keys.json
	// does for the server. The server can neither read nor write it.
	publisherPinsFile = "release-keys.json"
	// publisherRotationFile is the newest recovery statement this agent
	// accepted. The generation never moves backwards on this host.
	publisherRotationFile = "release-rotation.json"
)

// Log codes. Each refusal stops before the executable is downloaded.
const (
	logPublisherUnpinned      = "update_publisher_unpinned"
	logPublisherTrustInvalid  = "update_publisher_trust_invalid"
	logPublisherUnavailable   = "update_publisher_proof_unavailable"
	logPublisherInvalid       = "update_publisher_proof_invalid"
	logPublisherMismatch      = "update_publisher_proof_mismatch"
	logPublisherRefused       = "update_publisher_signature_refused"
	logPublisherDowngrade     = "update_publisher_downgrade_refused"
	logPublisherVerified      = "update_publisher_verified"
	logPublisherRotationSaved = "update_publisher_rotation_recorded"
)

var (
	errPublisherTrust = errors.New("agent publisher trust is unreadable or invalid")
	errPublisherProof = errors.New("agent update publisher proof was refused")
)

// publisherGate is this host's software publisher policy. Its trust comes
// from the pins compiled into the running agent or from the local pins file,
// plus the recovery statement recorded here. With neither pins nor a record,
// the gate is the existing unpinned development mode: the pinned TLS server's
// lease alone names the digest, as before signing existed.
type publisherGate struct {
	trust    updates.Trust
	platform string
}

func newPublisherGate(pins, rotation []byte) (publisherGate, error) {
	trust, err := updates.TrustFromRecords(pins, rotation)
	if err != nil {
		return publisherGate{}, errPublisherTrust
	}
	platform, ok := agentproof.Platform(runtime.GOOS, runtime.GOARCH)
	if !ok && trust.Available() {
		return publisherGate{}, errPublisherTrust
	}
	return publisherGate{trust: trust, platform: platform}, nil
}

// required is true once this host has publisher pins. From then on every
// update needs a valid proof; there is no fallback to the lease digest.
func (g publisherGate) required() bool { return g.trust.Available() }

// verify authenticates the relayed proof for the leased version and digest
// on this platform and refuses a signed move backwards. It returns the log
// code and, when the proof advances the publisher generation, the recovery
// statement to record before staging.
func (g publisherGate) verify(raw []byte, t updateTarget, running string) ([]byte, string, error) {
	if !g.required() {
		return nil, logPublisherTrustInvalid, errPublisherTrust
	}
	if !agentproof.Upgrade(running, t.Version) {
		return nil, logPublisherDowngrade, errors.Join(errPublisherProof, agentproof.ErrDowngrade)
	}
	proof, err := agentproof.Parse(raw)
	if err != nil {
		return nil, logPublisherInvalid, errors.Join(errPublisherProof, err)
	}
	sig, err := agentproof.Verify(g.trust, proof, g.platform, t.Version, t.SHA256)
	switch {
	case errors.Is(err, agentproof.ErrMismatch):
		return nil, logPublisherMismatch, errors.Join(errPublisherProof, err)
	case errors.Is(err, agentproof.ErrInvalid):
		return nil, logPublisherInvalid, errors.Join(errPublisherProof, err)
	case err != nil:
		return nil, logPublisherRefused, errors.Join(errPublisherProof, err)
	}
	rotation, err := agentproof.RotationRecord(g.trust, sig)
	if err != nil {
		return nil, logPublisherRefused, errors.Join(errPublisherProof, err)
	}
	return rotation, logPublisherVerified, nil
}
