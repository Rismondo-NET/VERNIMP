package lifecycle

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// CAPolicyInput is a change of what an active VERNIMP CA may issue.
type CAPolicyInput struct {
	Revision int                    `json:"revision"` // the one that the person started from
	Policy   issuingca.PolicyChange `json:"policy"`
	Reviewed string                 `json:"reviewed,omitempty"` // of the review that the person saw
}

// CAPolicy is what a VERNIMP CA may issue, how that came about, and what its
// certificate leaves room for.
type CAPolicy struct {
	Revision int                    `json:"revision"`
	Policy   issuingca.PolicyChange `json:"policy"`
	Limits   *issuingca.Limits      `json:"limits,omitempty"` // of an active CA
	History  []CAPolicyRevision     `json:"history"`          // newest first
}

type CAPolicyRevision struct {
	Revision  int              `json:"revision"`
	CreatedAt time.Time        `json:"createdAt"`
	CreatedBy string           `json:"createdBy,omitempty"`
	Changes   []CAPolicyChange `json:"changes"` // empty for the one the CA was created with
}

// CAPolicyChange is one value before and after.
type CAPolicyChange struct {
	Field  string `json:"field"`
	Before any    `json:"before"`
	After  any    `json:"after"`
}

// What a change means for something that uses the CA.
const (
	PolicyRefuses = "refused" // the CA will not issue it any more
	PolicyPartly  = "partly"  // the CA will not issue some of its names any more
	PolicyChanges = "changed" // the next certificate is another one
	PolicyKeeps   = "kept"    // its approval keeps the former limits
)

type CAPolicyEffect struct {
	Kind   string `json:"kind"` // certificate, order, template, acme, acme_order, scep, scep_request, request or unsigned
	ID     string `json:"id"`
	ItemID string `json:"itemId,omitempty"` // the order, request, job or reissue item when ID names its profile or certificate
	Name   string `json:"name"`
	Effect string `json:"effect"`
	Text   string `json:"text"`
}

type CAPolicyReview struct {
	Name       string           `json:"name"`
	Production bool             `json:"production"`
	Revision   int              `json:"revision"`
	Changes    []CAPolicyChange `json:"changes"`
	Effects    []CAPolicyEffect `json:"effects"`
	Reviewed   string           `json:"reviewed"` // stands for all of the above
}

func editable(p issuingca.Policy) issuingca.PolicyChange {
	return issuingca.PolicyChange{EKUTemplate: p.EKUTemplate, KeyUsages: append([]string{}, p.KeyUsages...), AllowedNamePatterns: append([]string{}, p.AllowedNamePatterns...),
		LeafValidityDays: p.LeafValidityDays, CRLValidityDays: p.CRLValidityDays, ExpiryNoticeDays: p.ExpiryNoticeDays, AllowKerberosLogon: p.AllowKerberosLogon}
}

func policyChanges(old, next issuingca.Policy) []CAPolicyChange {
	a, b := editable(old), editable(next)
	out := []CAPolicyChange{}
	for _, c := range []CAPolicyChange{
		{"ekuTemplate", a.EKUTemplate, b.EKUTemplate}, {"keyUsages", a.KeyUsages, b.KeyUsages}, {"allowedNamePatterns", a.AllowedNamePatterns, b.AllowedNamePatterns},
		{"leafValidityDays", a.LeafValidityDays, b.LeafValidityDays}, {"allowKerberosLogon", a.AllowKerberosLogon, b.AllowKerberosLogon},
		{"crlValidityDays", a.CRLValidityDays, b.CRLValidityDays}, {"expiryNoticeDays", a.ExpiryNoticeDays, b.ExpiryNoticeDays}} {
		if store.JSONString(c.Before) != store.JSONString(c.After) {
			out = append(out, c)
		}
	}
	return out
}

func decodeCAPolicy(raw string) (issuingca.Policy, error) {
	var p issuingca.Policy
	err := json.Unmarshal([]byte(raw), &p)
	return p, err
}

// GetCAPolicy changes nothing. It answers for a retired CA too.
func (a Acting) GetCAPolicy(ctx context.Context, id string) (CAPolicy, error) {
	if err := a.allow(authz.Read); err != nil {
		return CAPolicy{}, err
	}
	var out CAPolicy
	err := a.s.DB.Read(ctx, func(tx *sql.Tx) (err error) {
		out, err = a.s.caPolicy(ctx, tx, id)
		return err
	})
	return out, err
}

// caPolicy reads the policy and its history as they are at one moment.
func (s *Service) caPolicy(ctx context.Context, q store.Querier, id string) (CAPolicy, error) {
	current, err := s.IssuingCA.LeafPolicy(ctx, q, id)
	if err != nil {
		return CAPolicy{}, err
	}
	out := CAPolicy{Policy: editable(current), History: []CAPolicyRevision{}}
	limits, err := s.IssuingCA.Limits(ctx, q, id)
	if err == nil {
		out.Limits = &limits
	} else if !errors.Is(err, store.ErrNotFound) {
		return CAPolicy{}, err
	}
	versions, err := store.IssuingCAPolicyVersions(ctx, q, id)
	if err != nil {
		return CAPolicy{}, err
	}
	for i, v := range versions {
		r := CAPolicyRevision{Revision: v.Revision, CreatedAt: v.Created, CreatedBy: v.CreatedBy, Changes: []CAPolicyChange{}}
		if i+1 < len(versions) {
			next, err := decodeCAPolicy(v.Policy)
			if err != nil {
				return CAPolicy{}, err
			}
			before, err := decodeCAPolicy(versions[i+1].Policy)
			if err != nil {
				return CAPolicy{}, err
			}
			r.Changes = policyChanges(before, next)
		}
		out.Revision = max(out.Revision, v.Revision)
		out.History = append(out.History, r)
	}
	return out, nil
}

// ReviewCAPolicy says what a change would mean and changes nothing.
func (a Acting) ReviewCAPolicy(ctx context.Context, id string, in CAPolicyInput) (CAPolicyReview, error) {
	if err := a.allow(authz.Manage); err != nil {
		return CAPolicyReview{}, err
	}
	var out CAPolicyReview
	err := a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := requireGlobalAdministrator(ctx, tx, a.who.ID); err != nil {
			return err
		}
		change, err := a.s.caPolicyChange(ctx, tx, id, in)
		out = change.review
		return err
	})
	return out, err
}

// ChangeCAPolicy changes what the CA issues from now on. Its certificate, every
// issued certificate, and every profile and approval stay as they are.
func (a Acting) ChangeCAPolicy(ctx context.Context, id string, in CAPolicyInput) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	s := a.s
	return s.issuingCATx(ctx, id, func(tx *sql.Tx) error {
		if err := requireGlobalAdministrator(ctx, tx, a.who.ID); err != nil {
			return err
		}
		change, err := s.caPolicyChange(ctx, tx, id, in)
		if err != nil {
			return err
		}
		if in.Reviewed != change.review.Reviewed {
			return conflictf("what the change means for %s is no longer what you reviewed. Review it again", change.review.Name)
		}
		approvalID, err := s.Approvals.Admit(ctx, tx, change.scope, a.who.ID, "ca_policy:"+id)
		if err != nil {
			return err
		}
		if err := store.SetIssuingCAPolicy(ctx, tx, id, change.stored, a.who.ID, s.Clock.Now()); err != nil {
			return err
		}
		// The templates for a use that the CA did not issue before.
		if err := store.SeedCertificateTemplates(ctx, tx, id, ""); err != nil {
			return err
		}
		detail := map[string]any{"revision": in.Revision + 1, "before": editable(change.current), "after": editable(change.next)}
		if approvalID != "" {
			detail["approval"] = approvalID
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "issuing_ca.policy_changed", ObjectType: "ca_profile", ObjectID: id, Detail: detail})
	})
}

type caPolicyChange struct {
	current, next issuingca.Policy
	stored        string
	scope         approval.Scope
	review        CAPolicyReview
}

func (s *Service) caPolicyChange(ctx context.Context, tx *sql.Tx, id string, in CAPolicyInput) (caPolicyChange, error) {
	var out caPolicyChange
	if approval.IsMCP(ctx) {
		return out, authz.ErrRole
	}
	ca, err := store.GetCAProfile(ctx, tx, id)
	if err != nil {
		return out, err
	}
	if ca.Source != store.CASourceVernimp {
		return out, conflictf("%s is not a VERNIMP CA. What it issues is set at the CA itself", ca.Name)
	}
	if err := refuseRetired(ca.Name, ca.Retired); err != nil {
		return out, err
	}
	limits, err := s.IssuingCA.Limits(ctx, tx, id)
	if errors.Is(err, store.ErrNotFound) {
		return out, conflictf("%s is not active yet. Activate it first, or discard it and create it again", ca.Name)
	}
	if err != nil {
		return out, err
	}
	versions, err := store.IssuingCAPolicyVersions(ctx, tx, id)
	if err != nil {
		return out, err
	}
	if len(versions) == 0 || in.Revision != versions[0].Revision {
		return out, conflictf("somebody changed what %s may issue since you opened this page. Open it again to see the current limits", ca.Name)
	}
	if out.current, err = s.IssuingCA.LeafPolicy(ctx, tx, id); err != nil {
		return out, err
	}
	out.next = in.Policy.To(out.current)
	if err := limits.Check(out.current, out.next); err != nil {
		return out, err
	}
	out.review = CAPolicyReview{Name: ca.Name, Revision: in.Revision, Changes: policyChanges(out.current, out.next)}
	if len(out.review.Changes) == 0 {
		return out, conflictf("nothing would change. %s already issues exactly this", ca.Name)
	}
	out.stored = store.JSONString(out.next)
	if out.scope, err = s.caPolicyScope(ctx, tx, ca, in.Revision, out.stored); err != nil {
		return out, err
	}
	out.review.Production = ca.Environment == store.EnvProduction || out.scope.CAProduction
	if out.review.Effects, err = s.caPolicyEffects(ctx, tx, ca, out.next); err != nil {
		return out, err
	}
	sum := sha256.Sum256([]byte(id + out.stored + store.JSONString(out.review)))
	out.review.Reviewed = hex.EncodeToString(sum[:])
	return out, nil
}

// caPolicyScope names the CA and exactly this policy. Like a retirement it is a
// production action also when the anchors of a lab CA now belong to production.
func (s *Service) caPolicyScope(ctx context.Context, q store.Querier, ca store.CAProfile, revision int, policy string) (approval.Scope, error) {
	production, err := s.anchorsNowProduction(ctx, q, ca)
	return approval.Scope{Action: approval.ActionCAPolicyChange, CAProfile: ca.ID, CAProduction: production, CAPolicy: approval.CAPolicyChangeOf(revision, policy)}, err
}

func (s *Service) caPolicyPreview(ctx context.Context, q ApprovalQuestion) (approval.Scope, error) {
	if q.MCPPreview || approval.IsMCP(ctx) || q.CAPolicy == nil {
		return approval.Scope{}, invalid("change what a CA may issue in the console")
	}
	var change caPolicyChange
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		change, err = s.caPolicyChange(ctx, tx, q.CAProfileID, *q.CAPolicy)
		return err
	})
	if errors.Is(err, store.ErrNotFound) {
		return approval.Scope{}, invalid("choose a VERNIMP CA")
	}
	return change.scope, err
}
