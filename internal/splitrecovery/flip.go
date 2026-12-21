package splitrecovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"path/filepath"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	flipFile    = "migration.flip"
	flipFormat  = "offline-split-flip-v2"
	flipPurpose = "offline combined to split precommit flip witness v2"
)

var errFlip = errors.New("the offline precommit witness could not be confirmed; inspect the original attempt")

// FlipRef is independently pinned by the offline owner, never populated from
// migration.flip. Digest is D from the handoff; Prepared carries the full intent
// at H and the verified B, Q and E. OrderSHA256 covers the authenticated order
// body (not its tag). Path hashes cover canonical absolute path bytes. Receipt,
// archive and redundant key hashes cover the complete verified files, including
// any trailers. Only the caller can establish their provenance and durability.
type FlipRef struct {
	Plan     Plan
	Digest   string
	Prepared Prepared

	OrderSHA256            [sha256.Size]byte
	OriginalPathSHA256     [sha256.Size]byte
	StagedPathSHA256       [sha256.Size]byte
	PlatformPathSHA256     [sha256.Size]byte
	ArchivePathSHA256      [sha256.Size]byte
	RedundantKeyPathSHA256 [sha256.Size]byte
	ReceiptSHA256          [sha256.Size]byte
	ArchiveSHA256          [sha256.Size]byte
	RedundantKeySHA256     [sha256.Size]byte
}

// FlipWitness describes an expected outcome, including the still uncommitted
// audit head F and its event time. The phase is the authenticated predecessor,
// not a new register state. RetainedCount includes the one original probe.
// Bind the ordered post-transfer boxes and their ownership graph separately.
// Sensitive projections require distinct purpose-separated installation MACs;
// never put credentials, plaintext keys or raw verifier digests here.
type FlipWitness struct {
	Ref                             FlipRef
	Generation                      int64
	Phase                           string
	Revision, AdmittedMS, ChangedMS int64
	FlipHead                        audit.Head
	FlipMS                          int64
	RetainedSHA256                  [sha256.Size]byte
	RetainedCount                   int64
	RetainedReferencesSHA256        [sha256.Size]byte
	CombinedProjectionMAC           [sha256.Size]byte
	CellUsersMAC                    [sha256.Size]byte
	CellReferencesMAC               [sha256.Size]byte
	CellInventoryMAC                [sha256.Size]byte // v2: full tenant writer snapshot at F.
	PlatformInventoryMAC            [sha256.Size]byte
}

type flipEnvelope struct {
	Format          string
	KeyVersion      uint32
	DirectorySHA256 [sha256.Size]byte
	Witness         FlipWitness
}

func (w FlipWitness) valid() bool {
	return w.validate(false)
}

func (w FlipWitness) validate(historical bool) bool {
	r := w.Ref
	p, i := r.Plan, r.Prepared.Intent
	if w.Generation != 1 || w.Phase != "staging_started" || w.Revision != 3 || w.RetainedCount <= 0 ||
		w.AdmittedMS < p.PreviewMS || w.ChangedMS < w.AdmittedMS || w.FlipMS < w.ChangedMS || w.FlipMS >= p.DeadlineMS {
		return false
	}
	b, q, f := r.Prepared.CombinedHead, r.Prepared.PlatformHead, w.FlipHead
	if !validHead(f) || f.Seq-1 != b.Seq || f.Hash == b.Hash || f.Hash == q.Hash ||
		f.Hash == i.ChainHead.Hash || f.Hash == p.H0.Hash {
		return false
	}
	return r.validate(historical, w.RetainedSHA256, w.RetainedReferencesSHA256, w.CombinedProjectionMAC,
		w.CellUsersMAC, w.CellReferencesMAC, w.CellInventoryMAC, w.PlatformInventoryMAC)
}

// Validate the reference independently of F. Additional commitments from the
// enclosing record must be nonzero and distinct from each other and the Ref.
func (r FlipRef) validWith(extra ...[sha256.Size]byte) bool {
	return r.validate(false, extra...)
}

func (r FlipRef) validate(historical bool, extra ...[sha256.Size]byte) bool {
	p, i := r.Prepared, r.Prepared.Intent
	if r.Plan.checkIntent(i, r.Digest, i.ChainHead, historical) != nil || !p.validBoundaries() ||
		p.CombinedHead.Hash == r.Plan.H0.Hash || p.PlatformHead.Hash == r.Plan.H0.Hash {
		return false
	}
	// E may describe the same wrapped bytes as cell.key.
	seen := map[[sha256.Size]byte]bool{p.CellEnvelopeSHA256: true, r.RedundantKeySHA256: true}
	if seen[[sha256.Size]byte{}] {
		return false
	}
	values := [][sha256.Size]byte{
		r.OrderSHA256, r.OriginalPathSHA256, r.StagedPathSHA256, r.PlatformPathSHA256,
		r.ArchivePathSHA256, r.RedundantKeyPathSHA256, r.ReceiptSHA256, r.ArchiveSHA256,
	}
	for _, d := range append(values, extra...) {
		if d == ([sha256.Size]byte{}) || seen[d] {
			return false
		}
		seen[d] = true
	}
	return true
}

// WriteFlipWitness publishes once under the caller's exclusive offline hold,
// after verifying the writer and before requesting commit. An error can leave
// the file published. Inspect the same attempt; never retry or infer a commit.
func WriteFlipWitness(ctx context.Context, dir string, installation *vault.Vault, w FlipWitness) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !w.valid() || CheckPrepared(ctx, dir, installation, w.Ref.Prepared) != nil {
		return flipFailure(ctx)
	}
	body, err := json.Marshal(flipEnvelope{flipFormat, installation.CurrentVersion(), sha256.Sum256([]byte(dir)), w})
	file := evidenceFile{flipFile, flipPurpose}
	if err != nil || file.write(ctx, dir, installation, body) != nil {
		return flipFailure(ctx)
	}
	got, err := ReadFlipWitness(ctx, dir, installation, w.Ref)
	if err != nil || got != w {
		return flipFailure(ctx)
	}
	return ctx.Err()
}

// ReadFlipWitness checks the fixed published name, independent bindings and
// predecessor files. It does not check the current clock, databases, approval,
// backup or projections. A valid witness can survive rollback and grants no
// authority to commit, repeat an effect or start serving requests.
func ReadFlipWitness(ctx context.Context, dir string, installation *vault.Vault, expected FlipRef) (FlipWitness, error) {
	if ctx.Err() != nil || !evidenceLocation(dir, installation) {
		return FlipWitness{}, flipFailure(ctx)
	}
	file := evidenceFile{flipFile, flipPurpose}
	body, err := file.read(filepath.Join(dir, file.name), installation)
	var env flipEnvelope
	if err != nil || json.Unmarshal(body, &env) != nil || env.Format != flipFormat ||
		env.KeyVersion != installation.CurrentVersion() || env.DirectorySHA256 != sha256.Sum256([]byte(dir)) ||
		env.Witness.Ref != expected || !env.Witness.validate(true) {
		return FlipWitness{}, flipFailure(ctx)
	}
	canonical, err := json.Marshal(env)
	if err != nil || !bytes.Equal(body, canonical) || CheckPrepared(ctx, dir, installation, expected.Prepared) != nil || ctx.Err() != nil {
		return FlipWitness{}, flipFailure(ctx)
	}
	return env.Witness, nil
}

func flipFailure(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return errFlip
}
