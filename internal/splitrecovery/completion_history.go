package splitrecovery

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"os"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

var errCompletionHistory = errors.New("offline completion history unconfirmed; inspect the coordinator without repeating effects")

// CompletionHistory holds only the historical compacted F and published Q
// file digests. They are not hashes of the current C and A files.
type CompletionHistory struct {
	CellMain, CellAnchor         [32]byte
	PlatformMain, PlatformAnchor [32]byte
}

// ReadCompletionHistory recovers the historical pairs under the caller's
// continuous offline locks, given an independently authenticated witness and
// pinned coordinator location. It checks the chain through completion v2, not
// the actual commits, freshness or monotonic progress. Independently observe
// A and C and use CheckCompletionExpectation with those observations and the
// returned pairs. Never use this read to authorize startup or repeat an effect.
func ReadCompletionHistory(ctx context.Context, dir string, installation *vault.Vault, w FlipWitness) (CompletionHistory, error) {
	r, err := readCompletionRecord(ctx, dir, installation, w)
	if err != nil {
		return CompletionHistory{}, err
	}
	return CompletionHistory{r.cell.MainSHA256, r.cell.AnchorSHA256, r.platform.MainSHA256, r.platform.AnchorSHA256}, nil
}

// CheckProposedHeads compares the supervisor's precommit handoff with the
// authenticated proposals. Neither the files nor a match prove either commit.
// The supervisor must independently check the live predecessor and activation.
func CheckProposedHeads(ctx context.Context, dir string, installation *vault.Vault, w FlipWitness, platform, cell audit.Head) error {
	r, err := readCompletionRecord(ctx, dir, installation, w)
	if err != nil {
		return err
	}
	if r.activation.Active != platform || r.completion.Completed != cell {
		return errCompletionHistory
	}
	return ctx.Err()
}

func readCompletionRecord(ctx context.Context, dir string, installation *vault.Vault, w FlipWitness) (forwardRecord, error) {
	refuse := func() (forwardRecord, error) {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return forwardRecord{}, err
			}
		}
		return forwardRecord{}, errCompletionHistory
	}
	if ctx == nil || ctx.Err() != nil {
		return refuse()
	}
	root, err := openEvidenceRoot(dir, installation)
	if err != nil {
		return refuse()
	}
	defer root.Close()
	version := installation.CurrentVersion()
	want, err := flipReservationBytes(dir, version, w, true)
	if err != nil || forwardPrefix(root, "") != expectCompletion+1 {
		return refuse()
	}
	// The final file digest commits transitively to every tagged predecessor.
	// Recheck the entire chain under the same root before releasing either pair.
	history, first, err := readCompletionChain(ctx, root, dir, installation, w, want)
	if err != nil || ctx.Err() != nil {
		return refuse()
	}
	_, last, err := readCompletionChain(ctx, root, dir, installation, w, want)
	if err != nil || !hmac.Equal(first[:], last[:]) || installation.CurrentVersion() != version ||
		!reservationLocation(root, dir) || !decisionSlot(root, nil, flipConfirmationFile) ||
		forwardPrefix(root, "") != expectCompletion+1 || ctx.Err() != nil {
		return refuse()
	}
	return history, nil
}

func readCompletionChain(ctx context.Context, root *os.Root, dir string, installation *vault.Vault, w FlipWitness, want []byte) (forwardRecord, [32]byte, error) {
	digest, err := forwardDecision(w).read(root, dir, installation, want, nil)
	if err != nil {
		return forwardRecord{}, [32]byte{}, errCompletionHistory
	}
	version := installation.CurrentVersion()
	r := forwardRecord{step: expectCompletion}
	for i, file := range forwardFiles() {
		step := forwardStep(i)
		body, sum, err := file.read(root, file.name, installation)
		if err != nil || ctx.Err() != nil || !r.historyFields(step, body) {
			return forwardRecord{}, [32]byte{}, errCompletionHistory
		}
		canonical, err := r.stepBody(step, version, digest, w.Ref)
		if err != nil || !hmac.Equal(canonical, body) {
			return forwardRecord{}, [32]byte{}, errCompletionHistory
		}
		digest = sum
	}
	if !r.validInputs(w) {
		return forwardRecord{}, [32]byte{}, errCompletionHistory
	}
	return r, digest, nil
}

// Extract only newly introduced fields from authenticated bodies. In particular,
// never overwrite the compact receipt's F pair with the copy reservation's pair.
// The caller compares the entire canonical body, including all omitted fields.
func (r *forwardRecord) historyFields(step forwardStep, body []byte) bool {
	switch step {
	case reserveCompact, finishPublish:
		return true
	case finishCompact:
		return json.Unmarshal(body, &r.cell) == nil
	case reservePublish:
		var q struct{ PlatformMainSHA256, PlatformAnchorSHA256 [32]byte }
		if json.Unmarshal(body, &q) != nil {
			return false
		}
		r.platform = compactPair{q.PlatformMainSHA256, q.PlatformAnchorSHA256}
		return true
	case expectActivation:
		return json.Unmarshal(body, &r.activation) == nil
	case expectCompletion:
		return json.Unmarshal(body, &r.completion) == nil
	default:
		return false
	}
}
