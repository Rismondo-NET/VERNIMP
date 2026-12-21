package splitrecovery

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	flipConfirmationFile    = "migration.flip-confirmed"
	flipConfirmationPending = ".migration.flip-confirmed.pending"
	flipConfirmationFormat  = "offline-split-flip-confirmation-v1"
	flipConfirmationPurpose = "offline combined to split coordinator flip confirmation v1"
)

var errFlipConfirmation = errors.New("the offline flip confirmation could not be confirmed; inspect the original coordinator record")

// WriteFlipConfirmation records the forward-only choice BEFORE compaction.
// Under the offline locks the caller must first independently verify the actual
// committed cell at F, staged Q, witness and coordinator progress. This helper
// observes no database. On any error inspect the same slot; never retry.
func WriteFlipConfirmation(ctx context.Context, dir string, installation *vault.Vault, w FlipWitness) error {
	return forwardDecision(w).check(ctx, dir, installation, w, true)
}

// CheckFlipConfirmation verifies this choice and its exact reservation, not
// monotonic freshness, compaction, publication, activation or startup authority.
func CheckFlipConfirmation(ctx context.Context, dir string, installation *vault.Vault, w FlipWitness) error {
	return forwardDecision(w).check(ctx, dir, installation, w, false)
}

func forwardDecision(w FlipWitness) coordinatorDecision {
	file := exclusiveEvidence{flipConfirmationFile, flipConfirmationPending, flipConfirmationPurpose}
	return coordinatorDecision{file, flipConfirmationFormat, w.FlipHead, w.FlipMS, errFlipConfirmation}
}

// Both branches bind the complete authenticated reservation (including tag),
// hence the independent coordinator path and entire v2 witness. Preserve the
// abort v1 encoding. ChangedMS is the event time, not a new wall-clock sample.
type coordinatorDecisionEnvelope struct {
	Format            string
	KeyVersion        uint32
	ReservationSHA256 [sha256.Size]byte
	Head              audit.Head
	ChangedMS         int64
}

type coordinatorDecision struct {
	file      exclusiveEvidence
	format    string
	head      audit.Head
	changedMS int64
	failure   error
}

func (d coordinatorDecision) check(ctx context.Context, dir string, installation *vault.Vault, w FlipWitness, publish bool) error {
	if ctx == nil {
		return d.failure
	}
	refuse := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return d.failure
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	root, err := openEvidenceRoot(dir, installation)
	if err != nil {
		return refuse()
	}
	defer root.Close()
	want, err := flipReservationBody(dir, installation.CurrentVersion(), w)
	if err != nil {
		return refuse()
	}
	if !publish {
		if _, err := d.read(root, dir, installation, want, nil); err != nil {
			return refuse()
		}
		return ctx.Err()
	}
	body, err := d.expected(root, dir, installation, want)
	if err != nil || !decisionSlot(root, nil, "") || ctx.Err() != nil {
		return refuse()
	}
	owner, err := claimDecision(root)
	if err != nil {
		return refuse()
	}
	// Recheck inside the claim: a delayed contender may have observed a free
	// slot before another writer completed and released its claim.
	unchanged := func() bool {
		after, err := d.expected(root, dir, installation, want)
		return err == nil && hmac.Equal(after, body)
	}
	beforeLink := func() bool {
		return unchanged() && decisionSlot(root, owner, d.file.pending)
	}
	ok := decisionSlot(root, owner, "") && unchanged() &&
		d.file.publishGuarded(ctx, root, installation, body, beforeLink) == nil
	if ok {
		_, err = d.read(root, dir, installation, want, owner)
		ok = err == nil && ctx.Err() == nil && compactEmpty(root)
	}
	// Even cancellation releases only our own claim. Any interrupted decision
	// stage remains disputed. A crash leaving the claim blocks both branches.
	if !releaseDecision(root, owner) || !ok {
		return refuse()
	}
	return ctx.Err()
}

func (d coordinatorDecision) expected(root *os.Root, dir string, installation *vault.Vault, want []byte) ([]byte, error) {
	digest, err := checkedReservation(root, dir, installation, want)
	if err != nil {
		return nil, d.failure
	}
	return json.Marshal(coordinatorDecisionEnvelope{d.format, installation.CurrentVersion(), digest, d.head, d.changedMS})
}

// Share the exact CheckFlipConfirmation path with successors. Return the hash
// of the authenticated bytes, including the tag, under the same pinned root.
func (d coordinatorDecision) read(root *os.Root, dir string, installation *vault.Vault, want []byte, owner os.FileInfo) ([32]byte, error) {
	if !decisionSlot(root, owner, d.file.name) {
		return [32]byte{}, d.failure
	}
	body, err := d.expected(root, dir, installation, want)
	if err != nil {
		return [32]byte{}, d.failure
	}
	got, digest, err := d.file.read(root, d.file.name, installation)
	if err != nil || !hmac.Equal(got, body) {
		return [32]byte{}, d.failure
	}
	after, err := d.expected(root, dir, installation, want)
	if err != nil || !hmac.Equal(after, body) || !decisionSlot(root, owner, d.file.name) {
		return [32]byte{}, d.failure
	}
	return digest, nil
}
