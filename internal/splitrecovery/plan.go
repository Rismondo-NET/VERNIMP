package splitrecovery

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"regexp"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// PlanAction names the only operation described by a v1 plan.
const PlanAction = "activate_tenant_separation"

var (
	errPlan = errors.New("the offline migration plan could not be confirmed")
	// Keep the registry spelling and release grammar without depending on
	// httpapi or updates (which itself depends on approval).
	planName    = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N}\p{M} ._&'()-]{0,127}$`)
	planVersion = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)
)

// Plan is the reviewed combined source at H0, before the three admission
// events. AdminID names the sole platform admin. ProjectionSHA256 must cover
// only non-secret projection inputs, never credentials or their verifiers.
// PreviewMS and DeadlineMS are Unix milliseconds; the deadline is exclusive.
// The caller checks the actual source, projection, clock and authorization.
type Plan struct {
	IntentRef
	CellInstanceID, TenantID, TenantName, AdminID string
	ServerVersion                                 string
	SchemaVersion                                 int
	H0                                            audit.Head
	ProjectionSHA256                              string
	PreviewMS, DeadlineMS                         int64
}

func (p Plan) at(head audit.Head) Intent {
	return Intent{
		IntentRef: p.IntentRef, CellInstanceID: p.CellInstanceID,
		TenantID: p.TenantID, TenantName: p.TenantName, AdminID: p.AdminID,
		ServerVersion: p.ServerVersion, ChainHead: head,
	}
}

// ValidPlanTarget lets the offline controller reject invalid input before
// creating a session. Canonical enforces the same rule on every preview.
func ValidPlanTarget(name, version string) bool {
	return planName.MatchString(name) && planVersion.MatchString(version)
}

// Canonical returns the exact v1 digest input. The fixed fields are not
// caller options. H is intentionally absent: the admission events bind D.
func (p Plan) Canonical() ([]byte, error) {
	return p.canonical(false)
}

func (p Plan) canonical(historical bool) ([]byte, error) {
	if !p.at(p.H0).valid() || !ValidPlanTarget(p.TenantName, p.ServerVersion) ||
		!intentHash.MatchString(p.ProjectionSHA256) || p.ProjectionSHA256 == audit.GenesisHash ||
		p.PreviewMS <= 0 || p.DeadlineMS <= p.PreviewMS || p.H0.Rows > math.MaxInt-5 {
		return nil, errPlan
	}
	// The embedded schema only. Leave room above H0 for admission and backup.
	latest, err := store.LatestSchemaVersion()
	// A sealed conversion record survives software upgrades. Only its
	// authenticated readers may reproduce an older digest, never admission.
	if err != nil || p.SchemaVersion != latest && (!historical || p.SchemaVersion < 103 || p.SchemaVersion > latest) {
		return nil, errPlan
	}
	body, err := json.Marshal(struct {
		Format, Action, SourceRole string
		DefaultGeneration          int
		ProjectionRule             string
		Plan
	}{"offline-split-plan-v1", PlanAction, "combined", 1, "local-single-platform-admin-v1", p})
	if err != nil || len(body) > maxEvidenceSize {
		return nil, errPlan
	}
	return body, nil
}

// Digest returns D as lowercase SHA-256 hex. This is not a MAC or a grant.
func (p Plan) Digest() (string, error) {
	return p.digest(false)
}

// HistoricalDigest reproduces a spent approval's digest after a schema
// upgrade. A new approval must always use Digest.
func (p Plan) HistoricalDigest() (string, error) {
	return p.digest(true)
}

func (p Plan) digest(historical bool) (string, error) {
	body, err := p.canonical(historical)
	if err != nil {
		return "", err
	}
	d := sha256.Sum256(body)
	return hex.EncodeToString(d[:]), nil
}

// CheckIntent requires the independently retained D and the actual verified
// head H after approval.created, approval.used and migration.authorized.
// It checks shape and equality, not those events, the chain or the deadline.
func (p Plan) CheckIntent(i Intent, expectedDigest string, h audit.Head) error {
	return p.checkIntent(i, expectedDigest, h, false)
}

// CheckHistoricalIntent checks an authenticated order, never a new intent.
func (p Plan) CheckHistoricalIntent(i Intent, expectedDigest string, h audit.Head) error {
	return p.checkIntent(i, expectedDigest, h, true)
}

func (p Plan) checkIntent(i Intent, expectedDigest string, h audit.Head, historical bool) error {
	d, err := p.digest(historical)
	if err != nil || d != expectedDigest || !validHead(h) || h.Seq-p.H0.Seq != 3 ||
		h.Hash == p.H0.Hash || i != p.at(h) {
		return errPlan
	}
	return nil
}
