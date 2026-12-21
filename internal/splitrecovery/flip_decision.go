package splitrecovery

import (
	"crypto/hmac"
	"crypto/sha256"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
)

// FlipProgress is the last independently verified durable step for this exact
// attempt and witness, outside both rollback domains. Never infer it from the
// files being inspected. Missing, conflicting or later progress must be zero.
type FlipProgress uint8

const (
	FlipReserved  FlipProgress = iota + 1 // Submission uncertain; no confirmed F or later effect.
	FlipConfirmed                         // F confirmed; platform still staged.
	FlipPublished                         // F and the complete canonical publication of Q confirmed.
)

// FlipCellEvidence is present only for a freshly verified tenant. Verified
// requires the exact migration.flipped event, cleanup, the bound cell key,
// opening every retained box and checking ownership, users and references.
// Compute these actual values independently of the precommit commitments.
type FlipCellEvidence struct {
	Verified                 bool
	FlipMS                   int64
	RetainedSHA256           [sha256.Size]byte
	RetainedCount            int64
	RetainedReferencesSHA256 [sha256.Size]byte
	CellUsersMAC             [sha256.Size]byte
	CellReferencesMAC        [sha256.Size]byte
	CellInventoryMAC         [sha256.Size]byte // Full independently observed F snapshot.
}

// FlipEvidence describes one fresh locked inspection after the writer exited.
// The offline hold must remain in force. Database verification includes pinned
// WAL-aware snapshots, anchors and exactly one unambiguous platform location.
// PreparationVerified includes the final backup, Q events, E, usable platform
// pairs and redundant key. Ref is the independently checked ReadFlipWitness
// input (including prefixes B and Q), not a copy from its result.
type FlipEvidence struct {
	Evidence
	Ref             FlipRef
	WitnessVerified bool // ReadFlipWitness succeeded for this exact witness and Ref.
	Progress        FlipProgress

	// HistoryVerified covers the unique open register row, authenticated
	// order and phase, historical approval, audit events through B and times.
	HistoryVerified                 bool
	Phase                           string
	Revision, AdmittedMS, ChangedMS int64

	// Actual final heads, not merely authenticated prefixes. The path hash
	// identifies the single observed platform, not the proposed destination.
	OriginalHead, PlatformHead audit.Head
	PlatformPathSHA256         [sha256.Size]byte
	PlatformInventoryMAC       [sha256.Size]byte
	CombinedProjectionMAC      [sha256.Size]byte // Only on unchanged Combined.
	Cell                       FlipCellEvidence
}

// DecideFlip selects only the next reconciliation path for an uncertain
// original commit. The caller authenticates all evidence; structure alone
// cannot establish freshness. Only historical times matter, never the clock
// at diagnosis. No result permits a retry, activation or service startup.
func DecideFlip(w FlipWitness, e FlipEvidence) Decision {
	if !e.WitnessVerified || !e.HistoryVerified || e.Ref != w.Ref || !w.valid() ||
		e.Phase != w.Phase || e.Revision != w.Revision || e.AdmittedMS != w.AdmittedMS || e.ChangedMS != w.ChangedMS {
		return Blocked
	}
	// The file reader verifies Prepared separately. Reject malformed matching
	// inputs here too, without reopening either file.
	p := w.Ref.Prepared
	i, b, q := p.Intent, p.CombinedHead, p.PlatformHead
	if !validHead(b) || !validHead(q) || b.Seq-2 != i.ChainHead.Seq || q.Seq != 2 ||
		b.Hash == q.Hash || b.Hash == i.ChainHead.Hash || q.Hash == i.ChainHead.Hash ||
		e.InstallationID != i.InstallationID || e.DefaultID != i.TenantID || e.CellInstanceID != i.CellInstanceID ||
		e.PlatformHead != q || !hmac.Equal(e.PlatformInventoryMAC[:], w.PlatformInventoryMAC[:]) {
		return Blocked
	}
	path := w.Ref.StagedPathSHA256
	switch e.Progress {
	case FlipReserved, FlipConfirmed:
	case FlipPublished:
		path = w.Ref.PlatformPathSHA256
	default:
		return Blocked
	}
	if e.PlatformPathSHA256 != path || len(e.Tenants) != 1 || e.Tenants[0].Name != i.TenantName || e.Tenants[0].BackupRetentionDays != 0 {
		return Blocked
	}

	// Decide checks the complete role links, instances, schemas, default
	// registry and preparation. Never forward either ordinary startup result.
	switch Decide(e.Evidence) {
	case AbortPreparation:
		if e.Progress == FlipReserved && e.OriginalHead == b && e.Cell == (FlipCellEvidence{}) &&
			hmac.Equal(e.CombinedProjectionMAC[:], w.CombinedProjectionMAC[:]) {
			return AbortPreparation
		}
	case FinishActivation:
		c := e.Cell
		if e.OriginalHead == w.FlipHead && e.CombinedProjectionMAC == ([sha256.Size]byte{}) &&
			c.Verified && c.FlipMS == w.FlipMS && c.RetainedCount == w.RetainedCount &&
			c.RetainedSHA256 == w.RetainedSHA256 && c.RetainedReferencesSHA256 == w.RetainedReferencesSHA256 &&
			hmac.Equal(c.CellUsersMAC[:], w.CellUsersMAC[:]) && hmac.Equal(c.CellReferencesMAC[:], w.CellReferencesMAC[:]) &&
			hmac.Equal(c.CellInventoryMAC[:], w.CellInventoryMAC[:]) {
			return FinishActivation
		}
	}
	return Blocked
}
