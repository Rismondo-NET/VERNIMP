package app

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"

	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// activationProof must be independently authenticated by the offline coordinator.
// No field is derived from the databases being inspected.
type activationProof struct {
	installation, tenant, cell string
	prepared, completed        bool
}

// inspectActivationPair is only for the initial conversion with both files
// present and locked. Both snapshots must stay open throughout inspection.
// A decision is advisory: it never opens listeners or modifies either file.
func inspectActivationPair(ctx context.Context, path string, original, platform *sql.Tx, originalKeys, platformKeys *keystore.Keystore, proof activationProof) splitrecovery.Decision {
	p := filepath.Join(filepath.Dir(path), "platform.db")
	if original == nil || platform == nil || original == platform || !proof.prepared {
		return splitrecovery.Blocked
	}
	for _, file := range []string{path, p} {
		st, err := os.Lstat(file)
		if err != nil || !st.Mode().IsRegular() {
			return splitrecovery.Blocked
		}
		if _, ok := splitLedgerFile(file); !ok {
			return splitrecovery.Blocked
		}
		anchor, err := os.Lstat(file + ".audit-anchor")
		if err != nil || !anchor.Mode().IsRegular() {
			return splitrecovery.Blocked
		}
	}
	e := splitrecovery.Evidence{InstallationID: proof.installation, DefaultID: proof.tenant, CellInstanceID: proof.cell, PreparationVerified: proof.prepared, CompletionVerified: proof.completed}
	e.Platform = inspectSplitDatabase(ctx, platform, p, platformKeys)
	if !e.Platform.Verified {
		return splitrecovery.Blocked
	}
	rows, err := store.ListTenants(ctx, platform)
	if err != nil {
		return splitrecovery.Blocked
	}
	e.Tenants = rows
	e.Original = inspectSplitDatabase(ctx, original, path, originalKeys)
	if !e.Original.Verified {
		return splitrecovery.Blocked
	}
	installation := erasure.Owner{Instance: proof.installation, Vault: platformKeys.Vault}
	if !splitLedgerVerified(ctx, original, path, installation, erasure.Owner{Instance: proof.cell, Vault: originalKeys.Vault}) ||
		!splitLedgerVerified(ctx, platform, p, installation) {
		return splitrecovery.Blocked
	}
	if ctx.Err() != nil {
		return splitrecovery.Blocked
	}
	return splitrecovery.Decide(e)
}
