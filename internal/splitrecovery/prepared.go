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
	preparedFile    = "migration.prepared"
	preparedFormat  = "offline-split-prepared-v2"
	preparedPurpose = "offline combined to split prepared platform v2"
)

var errPrepared = errors.New("the offline platform preparation could not be confirmed; inspect the original attempt")

// Prepared identifies the checked, unpublished platform and the exact combined
// source after backup. Both heads come from independently verified snapshots,
// not from the receipt. Intent.ChainHead is the earlier, pre-backup boundary.
type Prepared struct {
	Intent             Intent
	PlatformHead       audit.Head
	CombinedHead       audit.Head
	CellEnvelopeSHA256 [sha256.Size]byte
}

type preparedEnvelope struct {
	Format             string
	KeyVersion         uint32
	DirectorySHA256    [sha256.Size]byte
	IntentSHA256       [sha256.Size]byte
	PlatformHead       audit.Head
	CombinedHead       audit.Head
	CellEnvelopeSHA256 [sha256.Size]byte
}

// Staging has exactly platform.preparing and access.prepared. The combined
// journal advances by two backup events. Shape alone proves neither chain.
func (p Prepared) validBoundaries() bool {
	platform, combined, original := p.PlatformHead, p.CombinedHead, p.Intent.ChainHead
	return p.CellEnvelopeSHA256 != ([sha256.Size]byte{}) && validHead(original) && validHead(platform) && validHead(combined) &&
		platform.Seq == 2 && combined.Seq-2 == original.Seq && platform.Hash != combined.Hash &&
		platform.Hash != original.Hash && combined.Hash != original.Hash
}

func (p Prepared) body(ctx context.Context, dir string, installation *vault.Vault) ([]byte, error) {
	if !p.validBoundaries() {
		return nil, errPrepared
	}
	i, err := ReadIntent(ctx, dir, installation, p.Intent.IntentRef)
	if err != nil || i != p.Intent {
		return nil, errPrepared
	}
	// Bind every field without copying the name or reducing the maximum
	// supported intent size. The original signed intent must remain present.
	canonical, err := json.Marshal(i)
	if err != nil {
		return nil, errPrepared
	}
	return json.Marshal(preparedEnvelope{
		Format: preparedFormat, KeyVersion: installation.CurrentVersion(),
		DirectorySHA256: sha256.Sum256([]byte(dir)), IntentSHA256: sha256.Sum256(canonical),
		PlatformHead: p.PlatformHead, CombinedHead: p.CombinedHead, CellEnvelopeSHA256: p.CellEnvelopeSHA256,
	})
}

// WritePrepared records one successful offline verification, not permission to
// publish or activate. The caller holds the offline locks and must have checked
// the staged platform, source, backup and approval. Never retry on error: check
// the same attempt with CheckPrepared. Even identical files are not replaced.
func WritePrepared(ctx context.Context, dir string, installation *vault.Vault, p Prepared) error {
	body, err := p.body(ctx, dir, installation)
	file := evidenceFile{preparedFile, preparedPurpose}
	if err != nil || file.write(ctx, dir, installation, body) != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errPrepared
	}
	return CheckPrepared(ctx, dir, installation, p)
}

// CheckPrepared compares both authenticated files with caller-supplied facts.
// It does not inspect databases, infer expected heads or change recovery state.
func CheckPrepared(ctx context.Context, dir string, installation *vault.Vault, expected Prepared) error {
	want, err := expected.body(ctx, dir, installation)
	if err == nil {
		file := evidenceFile{preparedFile, preparedPurpose}
		// Byte equality with the canonical expected envelope also rejects
		// duplicate fields, unknown fields and alternate encodings.
		if got, err := file.read(filepath.Join(dir, file.name), installation); err == nil && bytes.Equal(got, want) {
			return ctx.Err()
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return errPrepared
}
