package approval

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"math"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	splitHandoffFormat  = "offline-split-handoff-v1"
	splitHandoffPurpose = "offline combined to split coordinator handoff v1"
	maxSplitHandoffSize = 2048
	maxSplitHandoffDir  = 16 << 10
)

var (
	handoffInstallation = regexp.MustCompile(`^inst_[0-9a-f]{24}$`)
	handoffAttempt      = regexp.MustCompile(`^split_[0-9a-f]{24}$`)
	handoffApproval     = regexp.MustCompile(`^apv_[0-9a-f]{24}$`)
	handoffHash         = regexp.MustCompile(`^[0-9a-f]{64}$`)
	handoffDrive        = regexp.MustCompile(`^[A-Za-z]:$`)
)

type splitHandoffEnvelope struct {
	Format          string
	KeyVersion      uint32
	DirectorySHA256 [sha256.Size]byte
	Ref             SplitOrderRef
}

// Only shape is knowable without P. A v1 H follows a nonempty H0 and three
// admission events, with room for the two backup events (see Plan.Canonical).
func validHandoffRef(ref SplitOrderRef) bool {
	h := ref.ChainHead
	return handoffInstallation.MatchString(ref.InstallationID) && handoffAttempt.MatchString(ref.AttemptID) &&
		handoffApproval.MatchString(ref.ApprovalID) && handoffHash.MatchString(ref.Digest) && ref.Digest != audit.GenesisHash &&
		h.Rows >= 4 && h.Rows <= math.MaxInt-2 && int64(h.Rows) == h.Seq &&
		handoffHash.MatchString(h.Hash) && h.Hash != audit.GenesisHash
}

// Bind the exact native spelling used by migration.intent. Never resolve or
// silently clean a candidate. Directory identity and protection require I/O
// under the caller's locks and cannot be established by this lexical check.
func validHandoffDir(dir string) bool {
	if len(dir) == 0 || len(dir) > maxSplitHandoffDir || !utf8.ValidString(dir) ||
		strings.TrimSpace(dir) != dir || strings.IndexFunc(dir, unicode.IsControl) >= 0 ||
		!filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return false
	}
	volume := filepath.VolumeName(dir)
	if len(dir) <= len(volume)+1 { // a volume root cannot be a private attempt directory
		return false
	}
	rel := dir[len(volume)+1:]
	if filepath.Separator == '\\' {
		// Drive paths only: exclude device namespaces, UNC and drive-relative paths.
		if !handoffDrive.MatchString(volume) {
			return false
		}
		for _, part := range strings.Split(rel, `\`) {
			if strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") || strings.ContainsAny(part, `<>:"|?*`) {
				return false
			}
		}
	}
	return filepath.IsLocal(rel)
}

// SealSplitHandoff binds the coordinator's independently verified order reference
// to its attempt directory. Keep these exact bytes and the detached tag outside
// the database. The caller owns the tag and must Zero it after use.
func SealSplitHandoff(installation *vault.Vault, ref SplitOrderRef, dir string) ([]byte, vault.Secret, error) {
	if installation == nil || installation.CurrentVersion() == 0 || !validHandoffRef(ref) || !validHandoffDir(dir) {
		return nil, vault.Secret{}, ErrInvalid
	}
	body, err := json.Marshal(splitHandoffEnvelope{splitHandoffFormat, installation.CurrentVersion(), sha256.Sum256([]byte(dir)), ref})
	if err != nil || len(body) > maxSplitHandoffSize {
		return nil, vault.Secret{}, ErrInvalid
	}
	tag, err := installation.MAC(splitHandoffPurpose, body)
	defer clear(tag)
	if err != nil || len(tag) != sha256.Size {
		return nil, vault.Secret{}, ErrInvalid
	}
	return body, vault.NewSecret(tag), nil
}

// OpenSplitHandoff borrows body and tag. The installation, attempt and directory
// must be pinned independently of both the handoff and the database. The result
// is input to OpenSplitOrder, not proof of freshness, authorization or commit.
func OpenSplitHandoff(installation *vault.Vault, installationID, attemptID, dir string, body []byte, tag vault.Secret) (SplitOrderRef, error) {
	if installation == nil || installation.CurrentVersion() == 0 || len(body) == 0 || len(body) > maxSplitHandoffSize ||
		tag.Len() != sha256.Size || !validHandoffDir(dir) {
		return SplitOrderRef{}, ErrInvalid
	}
	want, err := installation.MAC(splitHandoffPurpose, body)
	defer clear(want)
	if err != nil || !hmac.Equal(want, tag.Reveal()) {
		return SplitOrderRef{}, ErrInvalid
	}
	var env splitHandoffEnvelope
	if json.Unmarshal(body, &env) != nil || env.Format != splitHandoffFormat || env.KeyVersion != installation.CurrentVersion() ||
		env.DirectorySHA256 != sha256.Sum256([]byte(dir)) || env.Ref.InstallationID != installationID ||
		env.Ref.AttemptID != attemptID || !validHandoffRef(env.Ref) {
		return SplitOrderRef{}, ErrInvalid
	}
	canonical, err := json.Marshal(env)
	if err != nil || !bytes.Equal(body, canonical) {
		return SplitOrderRef{}, ErrInvalid
	}
	return env.Ref, nil
}
