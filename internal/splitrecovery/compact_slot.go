package splitrecovery

import (
	"context"
	"crypto/hmac"
	"errors"
	"os"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// One ordered chain after F. A writer requires exactly the preceding prefix,
// never a hole underneath a later final or stage. Readers can inspect earlier
// records without taking their successors as proof of progress.
type forwardStep int

const (
	reserveCompact forwardStep = iota
	finishCompact
	reservePublish
	finishPublish
	expectActivation
	expectCompletion
	forwardStepCount
)

func forwardFiles() [forwardStepCount]exclusiveEvidence {
	return [forwardStepCount]exclusiveEvidence{
		reserveCompact:   {compactReservationFile, compactReservationPending, compactReservationPurpose},
		finishCompact:    {compactReceiptFile, compactReceiptPending, compactReceiptPurpose},
		reservePublish:   {publishReservationFile, publishReservationPending, publishReservationPurpose},
		finishPublish:    {publishReceiptFile, publishReceiptPending, publishReceiptPurpose},
		expectActivation: {activationExpectationFile, activationExpectationPending, activationExpectationPurpose},
		expectCompletion: {completionExpectationFile, completionExpectationPending, completionExpectationPurpose},
	}
}

type forwardRecord struct {
	step           forwardStep
	failure        error
	cell, platform compactPair
	activation     activationTarget
	completion     completionTarget
}

// Return the length of the uninterrupted prefix or -1 for a disputed state.
// Only the publisher, under its own claim, may allow its just-read-back stage.
func forwardPrefix(root *os.Root, stage string) forwardStep {
	var count forwardStep
	for i, file := range forwardFiles() {
		if file.pending != stage {
			if _, err := root.Lstat(file.pending); !errors.Is(err, os.ErrNotExist) {
				return -1
			}
		}
		st, err := root.Lstat(file.name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || forwardStep(i) != count || !st.Mode().IsRegular() || !privateEvidenceEntry(st) {
			return -1
		}
		count++
	}
	return count
}

func compactEmpty(root *os.Root) bool { return forwardPrefix(root, "") == 0 }

func compactSettled(root *os.Root) bool {
	n := forwardPrefix(root, "")
	if n <= 0 {
		return n == 0
	}
	st, err := root.Lstat(flipConfirmationFile)
	return err == nil && st.Mode().IsRegular() && privateEvidenceEntry(st)
}

func (c forwardRecord) validInputs(w FlipWitness) bool {
	if c.step == reserveCompact {
		return true
	}
	if c.step < finishCompact || c.step >= forwardStepCount {
		return false
	}
	values := [][32]byte{c.cell.MainSHA256, c.cell.AnchorSHA256}
	if c.step >= reservePublish {
		values = append(values, c.platform.MainSHA256, c.platform.AnchorSHA256)
	}
	if c.step >= expectActivation {
		if !c.activation.valid(w) {
			return false
		}
		values = append(values, c.activation.ActiveMAC)
	}
	if c.step >= expectCompletion {
		if !c.completion.valid(w, c.activation) {
			return false
		}
		values = append(values, c.completion.CompletedMAC)
	}
	seen := map[[32]byte]bool{}
	for _, value := range values {
		if value == [32]byte{} || seen[value] {
			return false
		}
		seen[value] = true
	}
	return true
}

// Use the same canonical bytes for publication, comparison and historical reads.
func (c forwardRecord) stepBody(step forwardStep, version uint32, digest [32]byte, ref FlipRef) ([]byte, error) {
	switch step {
	case reserveCompact:
		return compactReservationBody(version, digest)
	case finishCompact:
		return compactReceiptBody(version, digest, c.cell)
	case reservePublish:
		return c.publishReservationBody(version, digest, ref)
	case finishPublish:
		return publishReceiptBody(version, digest)
	case expectActivation:
		return c.activation.body(version, digest)
	case expectCompletion:
		return c.completion.body(version, digest)
	default:
		return nil, errEvidence
	}
}

// Reconstruct every expectation using independent inputs and the full digest
// (including tag) of the preceding, authenticated and byte-matched record.
func (c forwardRecord) expected(root *os.Root, dir string, installation *vault.Vault, w FlipWitness, want []byte, owner os.FileInfo) ([]byte, error) {
	digest, err := forwardDecision(w).read(root, dir, installation, want, owner)
	if err != nil {
		return nil, c.failure
	}
	version := installation.CurrentVersion()
	for i, file := range forwardFiles() {
		body, err := c.stepBody(forwardStep(i), version, digest, w.Ref)
		if err != nil || forwardStep(i) == c.step {
			return body, err
		}
		got, sum, err := file.read(root, file.name, installation)
		if err != nil || !hmac.Equal(got, body) {
			return nil, c.failure
		}
		digest = sum
	}
	return nil, c.failure
}

func (c forwardRecord) check(ctx context.Context, dir string, installation *vault.Vault, w FlipWitness, publish bool) error {
	if ctx == nil {
		return c.failure
	}
	refuse := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return c.failure
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !c.validInputs(w) {
		return refuse()
	}
	file := forwardFiles()[c.step]
	root, err := openEvidenceRoot(dir, installation)
	if err != nil {
		return refuse()
	}
	defer root.Close()
	want, err := flipReservationBody(dir, installation.CurrentVersion(), w)
	if err != nil || publish && forwardPrefix(root, "") != c.step {
		return refuse()
	}
	body, err := c.expected(root, dir, installation, w, want, nil)
	if err != nil || ctx.Err() != nil {
		return refuse()
	}
	unchanged := func(owner os.FileInfo) bool {
		after, err := c.expected(root, dir, installation, w, want, owner)
		return err == nil && hmac.Equal(after, body) && ctx.Err() == nil
	}
	verify := func(owner os.FileInfo) bool {
		if ctx.Err() != nil {
			return false
		}
		got, _, err := file.read(root, file.name, installation)
		if err != nil || !hmac.Equal(got, body) || !unchanged(owner) || !decisionClaim(root, owner) {
			return false
		}
		n := forwardPrefix(root, "")
		return n == c.step+1 || !publish && n > c.step
	}
	if !publish {
		if !verify(nil) {
			return refuse()
		}
		return ctx.Err()
	}
	owner, err := claimDecision(root)
	if err != nil {
		return refuse()
	}
	// A delayed contender may acquire the claim after a winner has released
	// it. A previously published final is never a successful acquisition.
	beforeLink := func() bool { return unchanged(owner) && forwardPrefix(root, file.pending) == c.step }
	ok := forwardPrefix(root, "") == c.step && unchanged(owner) &&
		file.publishGuarded(ctx, root, installation, body, beforeLink) == nil && verify(owner)
	if !releaseDecision(root, owner) || !ok {
		return refuse()
	}
	return ctx.Err()
}
