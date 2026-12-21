package splitrecovery

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	restartRefFile    = "migration.restart-ref"
	restartRefPending = ".migration.restart-ref.pending"
	restartRefPurpose = "offline combined to split independent restart reference v1"
)

var errRestartRef = errors.New("offline restart reference unconfirmed; inspect the original restart directory without repeating effects")

type restartRefEnvelope struct {
	Format          string
	KeyVersion      uint32
	DirectorySHA256 [sha256.Size]byte
	Ref             FlipRef
}

func restartRefBody(dir string, version uint32, ref FlipRef) ([]byte, error) {
	return restartRefBytes(dir, version, ref, false)
}

func restartRefBytes(dir string, version uint32, ref FlipRef, historical bool) ([]byte, error) {
	digest := sha256.Sum256([]byte(dir))
	// Reject direct aliases; hashes cannot prove physical storage isolation.
	if !ref.validate(historical, digest, sha256.Sum256([]byte(filepath.Join(dir, restartRefFile))),
		sha256.Sum256([]byte(filepath.Join(dir, restartRefPending)))) {
		return nil, errRestartRef
	}
	return json.Marshal(restartRefEnvelope{"offline-split-restart-ref-v1", version, digest, ref})
}

// This is a separate single-purpose directory, never a coordinator prefix or
// attempt slot. Inspect at most two names and recheck the pinned directory.
func restartSlot(root *os.Root, dir, only string) bool {
	d, err := root.Open(".")
	if err != nil {
		return false
	}
	pinned, statErr := d.Stat()
	names, readErr := d.Readdirnames(2)
	if d.Close() != nil || statErr != nil || readErr != nil && readErr != io.EOF {
		return false
	}
	if only == "" && len(names) != 0 || only != "" && (len(names) != 1 || names[0] != only) {
		return false
	}
	current, err := os.Lstat(dir)
	return err == nil && current.IsDir() && privateEvidenceEntry(current) && os.SameFile(pinned, current)
}

func restartRefEntry() exclusiveEvidence {
	return exclusiveEvidence{restartRefFile, restartRefPending, restartRefPurpose}
}

// WriteRestartRef exclusively records the independently verified reference
// before the original commit. The caller holds offline locks and protects a
// dedicated empty private directory outside both rollback domains, separate
// from the attempt and coordinator. On error do not commit, retry or replace:
// publication may already have happened. Inspect the same location instead.
func WriteRestartRef(ctx context.Context, dir string, installation *vault.Vault, ref FlipRef) error {
	if ctx == nil || ctx.Err() != nil {
		return restartRefFailure(ctx)
	}
	root, err := openEvidenceRoot(dir, installation)
	if err != nil {
		return restartRefFailure(ctx)
	}
	defer root.Close()
	body, err := restartRefBody(dir, installation.CurrentVersion(), ref)
	if err != nil || !restartSlot(root, dir, "") {
		return restartRefFailure(ctx)
	}
	beforeLink := func() bool { return restartSlot(root, dir, restartRefPending) }
	if restartRefEntry().publishGuarded(ctx, root, installation, body, beforeLink) != nil {
		return restartRefFailure(ctx)
	}
	got, err := readRestartRef(root, dir, installation, ref.Plan.InstallationID)
	if err != nil || got != ref || ctx.Err() != nil {
		return restartRefFailure(ctx)
	}
	return nil
}

// ReadRestartRef authenticates the historical reference for the independently
// pinned installation and directory. Use it as the expected input to
// ReadFlipWitness, not as a witness, proof of commit, freshness, monotonic
// progress or authority to retry or start. No current deadline is applied.
func ReadRestartRef(ctx context.Context, dir string, installation *vault.Vault, installationID string) (FlipRef, error) {
	if ctx == nil || ctx.Err() != nil || !instanceID.MatchString(installationID) {
		return FlipRef{}, restartRefFailure(ctx)
	}
	root, err := openEvidenceRoot(dir, installation)
	if err != nil {
		return FlipRef{}, restartRefFailure(ctx)
	}
	defer root.Close()
	ref, err := readRestartRef(root, dir, installation, installationID)
	if err != nil || ctx.Err() != nil {
		return FlipRef{}, restartRefFailure(ctx)
	}
	return ref, nil
}

func readRestartRef(root *os.Root, dir string, installation *vault.Vault, installationID string) (FlipRef, error) {
	if !restartSlot(root, dir, restartRefFile) {
		return FlipRef{}, errRestartRef
	}
	body, _, err := restartRefEntry().read(root, restartRefFile, installation)
	var env restartRefEnvelope
	if err != nil || json.Unmarshal(body, &env) != nil || env.Ref.Plan.InstallationID != installationID {
		return FlipRef{}, errRestartRef
	}
	want, err := restartRefBytes(dir, installation.CurrentVersion(), env.Ref, true)
	if err != nil || !hmac.Equal(body, want) || !restartSlot(root, dir, restartRefFile) {
		return FlipRef{}, errRestartRef
	}
	return env.Ref, nil
}

func restartRefFailure(ctx context.Context) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	return errRestartRef
}
