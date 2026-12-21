package splitrecovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	intentFile    = "migration.intent"
	intentFormat  = "offline-split-intent-v1"
	intentPurpose = "offline combined to split migration intent v1"
)

var (
	intentHash = regexp.MustCompile(`^[0-9a-f]{64}$`)
	errIntent  = errors.New("the offline migration intent could not be confirmed; inspect the original attempt")
)

// IntentRef is pinned independently by the offline coordinator. A valid file
// for another attempt, installation or approval cannot supply this reference.
type IntentRef struct {
	AttemptID, InstallationID, ApprovalID string
}

// Intent is fixed before backup creation. ChainHead and ServerVersion describe
// the original combined source. AdminID names a local user, not a login token.
// Neither the IDs nor a valid MAC establish eligibility or authorization.
type Intent struct {
	IntentRef
	CellInstanceID, TenantID, TenantName, AdminID string
	ServerVersion                                 string
	ChainHead                                     audit.Head
}

type intentEnvelope struct {
	Format          string
	KeyVersion      uint32
	DirectorySHA256 [sha256.Size]byte
	Intent          Intent
}

func (ref IntentRef) valid() bool {
	return instanceID.MatchString(ref.InstallationID) &&
		strings.HasPrefix(ref.AttemptID, "split_") && tenantID.MatchString(ref.AttemptID) &&
		strings.HasPrefix(ref.ApprovalID, "apv_") && tenantID.MatchString(ref.ApprovalID)
}

func validHead(h audit.Head) bool {
	return h.Seq > 0 && int64(h.Rows) == h.Seq && intentHash.MatchString(h.Hash) && h.Hash != audit.GenesisHash
}

func (i Intent) valid() bool {
	text := func(s string) bool {
		return len(s) > 0 && len(s) <= maxEvidenceSize && utf8.ValidString(s) &&
			strings.TrimSpace(s) == s && strings.IndexFunc(s, unicode.IsControl) < 0
	}
	return i.IntentRef.valid() && instanceID.MatchString(i.CellInstanceID) && i.CellInstanceID != i.InstallationID &&
		strings.HasPrefix(i.TenantID, "tenant_") && tenantID.MatchString(i.TenantID) &&
		strings.HasPrefix(i.AdminID, "usr_") && tenantID.MatchString(i.AdminID) &&
		text(i.TenantName) && text(i.ServerVersion) && validHead(i.ChainHead)
}

// WriteIntent publishes once, never replacing even an identical file. The
// caller holds exclusive offline locks, protects dir and its ancestors, and
// supplies an existing private attempt directory separate from the backup
// output. On any error, inspect with ReadIntent; never infer absence or retry.
func WriteIntent(ctx context.Context, dir string, installation *vault.Vault, i Intent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !i.valid() || !evidenceLocation(dir, installation) {
		return errIntent
	}
	env := intentEnvelope{Format: intentFormat, KeyVersion: installation.CurrentVersion(),
		DirectorySHA256: sha256.Sum256([]byte(dir)), Intent: i}
	body, err := json.Marshal(env)
	file := evidenceFile{intentFile, intentPurpose}
	if err != nil || file.write(ctx, dir, installation, body) != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errIntent
	}
	got, err := ReadIntent(ctx, dir, installation, i.IntentRef)
	if err != nil {
		return err
	}
	if got != i {
		return errIntent
	}
	return ctx.Err()
}

// ReadIntent only accepts the fixed published file, never a staging file or
// another source of evidence. The caller must still check the approval and
// the current source against this intent before performing any operation.
func ReadIntent(ctx context.Context, dir string, installation *vault.Vault, expected IntentRef) (Intent, error) {
	if err := ctx.Err(); err != nil {
		return Intent{}, err
	}
	if !expected.valid() || !evidenceLocation(dir, installation) {
		return Intent{}, errIntent
	}
	file := evidenceFile{intentFile, intentPurpose}
	body, err := file.read(filepath.Join(dir, file.name), installation)
	if ctx.Err() != nil {
		return Intent{}, ctx.Err()
	}
	var env intentEnvelope
	if err != nil || json.Unmarshal(body, &env) != nil || env.Format != intentFormat || env.KeyVersion != installation.CurrentVersion() ||
		!env.Intent.valid() || env.Intent.IntentRef != expected || env.DirectorySHA256 != sha256.Sum256([]byte(dir)) {
		return Intent{}, errIntent
	}
	// Re-encoding rejects aliases, unknown or duplicate fields, alternate
	// escapes, trailing data and whitespace.
	canonical, err := json.Marshal(env)
	if err != nil || !bytes.Equal(body, canonical) {
		return Intent{}, errIntent
	}
	if err := ctx.Err(); err != nil {
		return Intent{}, err
	}
	return env.Intent, nil
}
