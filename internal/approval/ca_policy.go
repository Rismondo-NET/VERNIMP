package approval

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	// ActionCAPolicyChange changes what an active VERNIMP CA may issue.
	ActionCAPolicyChange = "ca_policy_change"
	CAPolicyType         = "ca_policy"
)

// CAPolicyChange is the one change that an approval allows: from the revision
// that was reviewed to exactly this policy.
type CAPolicyChange struct {
	Revision int    `json:"revision"`
	SHA256   string `json:"sha256"`
}

// CAPolicyChangeOf names the change to policy, which is the stored JSON.
func CAPolicyChangeOf(revision int, policy string) CAPolicyChange {
	sum := sha256.Sum256([]byte(policy))
	return CAPolicyChange{revision, hex.EncodeToString(sum[:])}
}

func (c CAPolicyChange) ref() Ref {
	raw, _ := json.Marshal(c)
	return Ref{Type: CAPolicyType, ID: string(raw)}
}

func (c CAPolicyChange) valid() bool {
	b, err := hex.DecodeString(c.SHA256)
	return c.Revision > 0 && err == nil && len(b) == sha256.Size
}

// policyChangeRef reads the reference of a new approval.
func policyChangeRef(ctx context.Context, action string, o Ref) (Ref, error) {
	var c CAPolicyChange
	if action != ActionCAPolicyChange || IsMCP(ctx) || len(o.ID) > 200 || json.Unmarshal([]byte(o.ID), &c) != nil || !c.valid() {
		return Ref{}, invalid("approve the change of what a CA may issue in the console, as its review shows it")
	}
	return c.ref(), nil
}

func namesPolicyChange(refs []Ref) bool {
	return len(refs) == 2 && slices.ContainsFunc(refs, func(r Ref) bool { return r.Type == CAPolicyType }) &&
		slices.ContainsFunc(refs, func(r Ref) bool { return r.Type == caProfileType })
}

// givenUnder says which version of a CA's policy an approval is given under.
// Whatever stores an approval has to name one: no approval gets a newer policy
// by itself.
type givenUnder func(context.Context, store.Querier, Approval) (string, error)

// noCAPolicy is for an approval that lets no CA sign anything.
func noCAPolicy(context.Context, store.Querier, Approval) (string, error) { return "", nil }

// asGiven is a version that a person has approved before: the one of an earlier
// approval, or the one that was reviewed for a step that comes later.
func asGiven(version string) givenUnder {
	return func(context.Context, store.Querier, Approval) (string, error) { return version, nil }
}

// asReviewed is the version that the person has just seen. It has to be the
// current one still. Before the first change of a CA there is only one, and an
// approval that lets no VERNIMP CA sign has none.
func asReviewed(version string) givenUnder {
	return func(ctx context.Context, q store.Querier, a Approval) (string, error) {
		now, err := a.policyNow(ctx, q)
		if err != nil || now.ID == "" || now.ID == version || version == "" && now.Revision == 1 {
			return now.ID, err
		}
		return "", fmt.Errorf("%w: what the CA may issue changed since you opened this. Review it again", ErrUnavailable)
	}
}

// letsSign says whether an approval of the action lets a CA sign, now or later.
func letsSign(action string) bool {
	switch action {
	case ActionIssue, ActionForceRenew, ActionRenew, ActionReissueDeliver, ActionRetry, ActionACMEActivate, ActionACMEEAB, ActionACMERenewGrant, ActionSCEPGrant:
		return true
	}
	return false
}

// PolicyVersion is the version that a new single-use approval would be given
// under, for the preview that a person reviews.
func (s *Service) PolicyVersion(ctx context.Context, q store.Querier, action string, named []Ref) (string, error) {
	v, err := Approval{Kind: SingleUse, Action: action, Objects: named}.policyNow(ctx, q)
	return v.ID, err
}

// policyNow is the current version of the policy of the VERNIMP CA whose
// certificates the approval is about. It is empty without such a CA.
func (a Approval) policyNow(ctx context.Context, q store.Querier) (store.IssuingCAPolicyVersion, error) {
	var none store.IssuingCAPolicyVersion
	if a.Kind == SingleUse && !letsSign(a.Action) {
		return none, nil
	}
	named := func(kind string) string {
		for _, r := range a.Objects {
			if r.Type == kind {
				return r.ID
			}
		}
		return ""
	}
	ca := a.CAProfileID
	if ca == "" {
		err := q.QueryRowContext(ctx, `SELECT COALESCE((SELECT ca_id FROM acmes_profiles WHERE id=?1),(SELECT ca_id FROM scep_profiles WHERE id=?2),'')`,
			named("acme_profile"), named("scep_profile")).Scan(&ca)
		if err != nil {
			return none, err
		}
	}
	if ca == "" {
		certificate, job := a.CertificateID, named("job")
		if certificate == "" {
			certificate = named("certificate")
		}
		if job != "" {
			err := q.QueryRowContext(ctx, `SELECT subject_id FROM jobs WHERE id=? AND kind='issue'`, job).Scan(&certificate)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return none, err
			}
		}
		if certificate == "" {
			return none, nil
		}
		c, err := store.CertificateForJob(ctx, q, certificate, job)
		if errors.Is(err, store.ErrNotFound) {
			return none, nil
		}
		if err != nil {
			return none, err
		}
		ca = c.CAProfileID
	}
	return store.CurrentIssuingCAPolicy(ctx, q, ca)
}

// lastReviewed is the version under which a person last approved a certificate
// from its present CA. A program gets no newer one. known is false if a person
// has to approve first. Outside production no approval limits a CA.
func lastReviewed(ctx context.Context, q store.Querier, a Approval, production bool) (version string, known bool, err error) {
	now, err := a.policyNow(ctx, q)
	if err != nil || now.ID == "" || !production {
		return now.ID, err == nil, err
	}
	certificate := ""
	for _, r := range a.Objects {
		switch r.Type {
		case "certificate":
			certificate = r.ID
		case "job":
			if err := q.QueryRowContext(ctx, `SELECT subject_id FROM jobs WHERE id=?`, r.ID).Scan(&certificate); err != nil {
				return "", false, err
			}
		}
	}
	err = q.QueryRowContext(ctx, `SELECT a.ca_policy FROM approvals a JOIN issuing_ca_policy_versions v ON v.id=a.ca_policy
		WHERE v.ca_profile_id=?1 AND a.auto=0 AND a.state<>'revoked' AND (a.certificate_id=?2
			OR a.id IN (SELECT approval_id FROM jobs WHERE kind='issue' AND subject_id=?2))
		ORDER BY a.created_ms DESC,a.rowid DESC LIMIT 1`, now.CAProfileID, certificate).Scan(&version)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return version, err == nil, err
}

// OtherLimits is the one reason why an approval that names an order can't have
// it signed.
const OtherLimits = "This CA issues more than when the approval was given. Approve it again."

// allowsOrder says whether the CA would sign the order under the approval: its
// policy may have changed since. The issuing CA itself decides, as it does when
// it signs. Without it, as in a test of this package, only signing decides.
// refused is set if it is not.
func (s *Service) allowsOrder(ctx context.Context, q store.Querier, a Approval, sc Scope, job string, refused *bool) (bool, error) {
	if s.PolicyAllows == nil || sc.Certificate == "" || !sc.signs() {
		return true, nil
	}
	c, err := store.CertificateForJob(ctx, q, sc.Certificate, job)
	if err != nil {
		return false, err
	}
	allows, err := s.PolicyAllows(ctx, q, a.CAPolicy, c)
	*refused = *refused || err == nil && !allows
	return allows, err
}

// coversOrder is coversCurrent for a standing approval, with allowsOrder.
func (s *Service) coversOrder(ctx context.Context, q store.Querier, a Approval, sc Scope, job string, refused *bool) (bool, error) {
	covers, err := a.coversCurrent(ctx, q, sc)
	if err != nil || !covers {
		return false, err
	}
	return s.allowsOrder(ctx, q, a, sc, job, refused)
}

// signs says whether the action has a CA sign a certificate.
func (s Scope) signs() bool {
	action := s.Action
	if action == ActionRetry {
		action = s.JobAction
	}
	return action == ActionIssue || action == ActionForceRenew || action == ActionRenew
}

// OtherLimits says that the approval does not cover what its CA issues now.
func (a Approval) OtherLimits() bool { return a.otherLimits }

// admitGrant spends the approval of a standing grant and returns the policy
// that it was given under. The CA can have been allowed more since.
func (s *Service) admitGrant(ctx context.Context, tx *sql.Tx, sc Scope, actor, usedBy string) (givenUnder, error) {
	id, err := s.Admit(ctx, tx, sc, actor, usedBy)
	if err != nil {
		return nil, err
	}
	a, err := s.Get(ctx, tx, id)
	return asGiven(a.CAPolicy), err
}
