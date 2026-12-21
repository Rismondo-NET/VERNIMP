package splitrecovery

import (
	"errors"
	"os"
)

// One filesystem claim for both branches and their compaction successors, not
// a process-local mutex. Never acquire by deleting an old claim or by waiting.
const decisionPending = ".migration.decision.pending"

func claimDecision(root *os.Root) (os.FileInfo, error) {
	f, err := root.OpenFile(decisionPending, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, errEvidence
	}
	owner, err := f.Stat()
	if errors.Join(err, f.Sync(), f.Close(), syncEvidenceDir(root)) != nil {
		return nil, errEvidence
	}
	return owner, nil
}

func decisionClaim(root *os.Root, owner os.FileInfo) bool {
	st, err := root.Lstat(decisionPending)
	if owner == nil {
		return errors.Is(err, os.ErrNotExist)
	}
	return err == nil && st.Mode().IsRegular() && st.Size() == 0 && privateEvidenceEntry(st) && os.SameFile(owner, st)
}

func releaseDecision(root *os.Root, owner os.FileInfo) bool {
	return owner != nil && decisionClaim(root, owner) && root.Remove(decisionPending) == nil && syncEvidenceDir(root) == nil
}

// A reservation remains independently inspectable after one decision, but not
// during a disputed publication. Never recreate a missing predecessor under it.
// This is not a validation of the successor or evidence of FlipReserved.
func reservationDecisionState(root *os.Root, publish bool) bool {
	allowed := ""
	if !publish {
		if _, err := root.Lstat(abortExpectationFile); err == nil {
			allowed = abortExpectationFile
		} else if errors.Is(err, os.ErrNotExist) {
			allowed = flipConfirmationFile
		} else {
			return false
		}
	}
	return decisionSlot(root, nil, allowed)
}

// Only the specified name may be present. Its actual bytes are checked by the
// caller. Any other entry, even a dangling link or an empty stage, is disputed.
func decisionSlot(root *os.Root, owner os.FileInfo, allowed string) bool {
	for _, name := range []string{abortExpectationFile, flipConfirmationFile, abortExpectationPending, flipConfirmationPending} {
		if name != allowed {
			if _, err := root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
				return false
			}
		}
	}
	// A successor precludes an abort or reconstruction of either predecessor.
	// A compaction writer checks its own precise stage under the claim.
	if allowed != flipConfirmationFile {
		if !compactEmpty(root) {
			return false
		}
	} else if owner == nil && !compactSettled(root) {
		return false
	}
	return decisionClaim(root, owner)
}
