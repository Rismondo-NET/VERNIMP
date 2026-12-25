package approval

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	ReissueDeliveryParam = "reissue_delivery"
	ReissueApprovalParam = "reissue_approval"
	ReissueAfter         = "after_reissue"
	ReissueLater         = "later"
	ReissueStanding      = "standing"
	reissueScopeType     = "reissue_scope"
	reissueItemType      = "ca_reissue_item"
	changePrefix         = "change:"
)

type ReissueTarget struct {
	ConsumerID   string   `json:"consumerId"`
	ConsumerName string   `json:"consumerName"`
	BindingIDs   []string `json:"bindingIds"`
}

type ReissuePlan struct {
	Mode       string          `json:"mode"`
	Targets    []ReissueTarget `json:"targets"`
	Production bool            `json:"production"`
	Objects    []Ref           `json:"-"`
	// Scope changes with the certificate, its bindings and their environments.
	Scope string `json:"-"`
}

func reissueCertificate(c store.Certificate) string {
	names := slices.Clone(c.Names)
	slices.Sort(names)
	identity := []any{c.ID, names, c.CAProfileID, c.Environment, c.DNSProfileIDs, c.KeyPolicy}
	if c.TemplateVersionID != "" {
		identity = append(identity, c.TemplateVersionID)
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(store.JSONString(identity))))
}

func (s *Service) PlanReissue(ctx context.Context, q store.Querier, id string) (ReissuePlan, error) {
	c, err := store.GetCertificate(ctx, q, id)
	if err != nil {
		return ReissuePlan{Mode: ReissueAfter, Targets: []ReissueTarget{}}, err
	}
	plan, err := s.PlanReissueOf(ctx, q, c)
	if len(plan.Targets) == 0 {
		plan.Objects = nil
	}
	return plan, err
}

// PlanReissueOf plans the reissue of a certificate as c describes it, which may
// differ from the stored one in what issues it.
func (s *Service) PlanReissueOf(ctx context.Context, q store.Querier, c store.Certificate) (ReissuePlan, error) {
	id := c.ID
	plan := ReissuePlan{Mode: ReissueAfter, Targets: []ReissueTarget{}, Objects: []Ref{{Type: "certificate", ID: id}}}
	prod, err := ProductionObjects(ctx, q, Scope{Certificate: id, CAProfile: c.CAProfileID, DNSProfiles: c.DNSProfileIDs})
	if err != nil {
		return plan, err
	}
	plan.Production = len(prod) != 0 || c.Environment == store.EnvProduction
	bindings, err := store.ListCertificateBindings(ctx, q, id)
	if err != nil {
		return plan, err
	}
	grants, err := s.standingCandidates(ctx, q, id)
	if err != nil {
		return plan, err
	}
	// Only a grant that covers the certificate as c describes it delivers it.
	grants = slices.DeleteFunc(grants, func(a Approval) bool {
		matches, e := a.scopeMatchesOf(ctx, q, c)
		err = errors.Join(err, e)
		return !matches
	})
	if err != nil {
		return plan, err
	}
	allStanding, anyProductionDelivery := true, false
	for first := 0; first < len(bindings); {
		consumer, err := store.GetConsumer(ctx, q, bindings[first].ConsumerID)
		if err != nil {
			return plan, err
		}
		target := ReissueTarget{ConsumerID: consumer.ID, ConsumerName: consumer.Name}
		for ; first < len(bindings) && bindings[first].ConsumerID == consumer.ID; first++ {
			target.BindingIDs = append(target.BindingIDs, bindings[first].ID)
			plan.Objects = append(plan.Objects, Ref{Type: "binding", ID: bindings[first].ID})
		}
		plan.Targets = append(plan.Targets, target)
		scope := Scope{Action: ActionDeliver, Certificate: id, CAProfile: c.CAProfileID, Consumer: consumer.ID, Connection: consumer.ConnectionProfileID, Bindings: target.BindingIDs}
		prod, err := ProductionObjects(ctx, q, scope)
		if err != nil {
			return plan, err
		}
		if len(prod) != 0 {
			anyProductionDelivery, plan.Production = true, true
			allStanding = allStanding && slices.ContainsFunc(grants, func(a Approval) bool { return a.CoversAt(scope, s.Clock.Now()) })
		}
	}
	if anyProductionDelivery && allStanding {
		plan.Mode = ReissueStanding
	}
	_, agents, err := enrollmentAgents(ctx, q, c.CAProfileID)
	if err != nil {
		return plan, err
	}
	for _, agent := range agents {
		plan.Objects = append(plan.Objects, Ref{Type: workerHostType, ID: agent})
	}
	custody, err := store.CertificateKeyCustody(ctx, q, id)
	if err != nil {
		return plan, err
	}
	if custody.ConnectionID != "" {
		plan.Objects = append(plan.Objects, Ref{Type: KeyComputerType, ID: custody.ConnectionID})
	}
	digest, err := standingScope(ctx, q, c)
	if err != nil {
		return plan, err
	}
	plan.Scope = reissueCertificate(c) + ":" + digest
	plan.Objects = append(plan.Objects, Ref{Type: reissueScopeType, ID: plan.Mode + ":" + plan.Scope})
	return plan, nil
}

func (s *Service) draftReissue(ctx context.Context, q store.Querier, a *Approval, objects []Ref) error {
	var id string
	for _, ref := range objects {
		if ref.Type == "certificate" {
			id = ref.ID
		}
	}
	if id == "" {
		return invalid("a reissue approval must name a certificate")
	}
	plan, err := s.PlanReissue(ctx, q, id)
	if err != nil {
		return err
	}
	if len(plan.Targets) == 0 || !slices.Equal(sortedRefs(objects), sortedRefs(plan.Objects)) {
		return invalid("the reissue or delivery scope changed. Review the current bindings and confirm again")
	}
	a.Action, a.CertificateID, a.Objects = ActionReissueDeliver, id, plan.Objects
	for _, target := range plan.Targets {
		a.BindingIDs = append(a.BindingIDs, target.BindingIDs...)
	}
	return nil
}

// GrantReissue records the approval to reissue one certificate as next
// describes it and to deliver the result to its present bindings. The
// administrator reviewed and confirmed it as part of a CA reissue or as
// the change of one certificate. item names it and what was reviewed: only its
// order can spend the approval. It holds until then, because a rate limit or a
// pause can outlast any date, or until the reissue is stopped. policy is the
// version of the policy of its CA that the review showed.
func (s *Service) GrantReissue(ctx context.Context, tx *sql.Tx, actor, id string, next store.Certificate, item, policy string) error {
	if err := RequireConfirmation(ctx, tx, s.Clock.Now(), ActionReissueDeliver); err != nil {
		return err
	}
	if active, err := isActiveGlobalAdmin(ctx, tx, actor); err != nil {
		return err
	} else if !active {
		return invalid("only a global administrator can approve the reissue of production certificates")
	}
	plan, err := s.PlanReissueOf(ctx, tx, next)
	if err != nil {
		return err
	}
	a := Approval{ID: id, Kind: SingleUse, State: StateActive, Action: ActionReissueDeliver, Objects: append(plan.Objects, Ref{Type: reissueItemType, ID: item}),
		CertificateID: next.ID, CreatedBy: actor, Created: s.Clock.Now()}
	for _, target := range plan.Targets {
		a.BindingIDs = append(a.BindingIDs, target.BindingIDs...)
	}
	return s.insert(ctx, tx, a, asGiven(policy))
}

// ChangeItem is the item of the approval that changes one certificate. standing
// is the standing approval that goes on for the changed certificate, if any,
// with the end date that was confirmed.
func ChangeItem(standing Approval, review string) string {
	return fmt.Sprintf("%s%s:%d:%s", changePrefix, standing.ID, standing.expiryMS(), review)
}

// StandingDue says that KeepStanding still has to give the standing approval of
// a certificate again after the change that brought v.
func (s *Service) StandingDue(ctx context.Context, q store.Querier, v store.Version) (bool, error) {
	_, _, due, err := s.standingToKeep(ctx, q, v)
	return due, err
}

func (s *Service) standingToKeep(ctx context.Context, q store.Querier, v store.Version) (old Approval, r ReissueDelivery, due bool, err error) {
	r, err = s.DeliveryAfterReissue(ctx, q, v)
	if err != nil || r.Choice != ReissueAfter || r.Changed {
		return old, r, false, err
	}
	change, ok := strings.CutPrefix(r.Approval.reissueItem(), changePrefix)
	id, confirmed, _ := strings.Cut(change, ":")
	if !ok || id == "" {
		return old, r, false, nil
	}
	if old, err = s.Get(ctx, q, id); err != nil || old.Status(s.Clock.Now()) != StateActive || old.SupersededBy != "" ||
		!strings.HasPrefix(confirmed, fmt.Sprintf("%d:", old.expiryMS())) {
		return old, r, false, err
	}
	c, err := store.GetCertificate(ctx, q, v.CertificateID)
	if err != nil {
		return old, r, false, err
	}
	matches, err := old.scopeMatchesOf(ctx, q, c)
	if err != nil || matches && old.CAProfileID == c.CAProfileID {
		return old, r, false, err
	}
	due, err = isActiveGlobalAdmin(ctx, q, r.Approval.CreatedBy)
	return old, r, due, err
}

// KeepStanding gives the standing approval of a certificate again after the
// change that ended it. The administrator who confirmed the change saw its
// bindings, actions and end date. If one of them, the certificate or a pairing
// is another one by now, a person has to approve the renewal anew.
func (s *Service) KeepStanding(ctx context.Context, v store.Version) error {
	if due, err := s.StandingDue(ctx, s.DB.SQL(), v); err != nil || !due {
		return err
	}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		old, r, due, err := s.standingToKeep(ctx, tx, v)
		if err != nil || !due {
			return err
		}
		c, err := store.GetCertificate(ctx, tx, v.CertificateID)
		if err != nil {
			return err
		}
		// The review names the agents of another CA. With the same CA, an agent
		// that was added since still needs a new approval.
		agents := old.EnrollmentAgents()
		if old.CAProfileID != c.CAProfileID {
			agents = r.Approval.namedAgents()
		}
		actor := r.Approval.CreatedBy
		next, err := s.create(ctx, tx, actor, CreateInput{Kind: Standing, CertificateID: v.CertificateID, BindingIDs: old.BindingIDs,
			Actions: old.Actions, End: old.Expires, Reason: old.Reason, keepAgents: true, agents: agents}, asGiven(r.Approval.CAPolicy)) // as reviewed with the change
		if err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "approval.kept_after_change", ObjectType: "approval", ObjectID: next.ID,
			Detail: map[string]any{"previous": old.ID, "confirmed_by_approval": r.Approval.ID, "issue_job": r.IssueJob, "version": v.ID}})
	})
}

// ReissueHolds says whether an approval from GrantReissue can still be spent on
// next. allows is false if only its CA issues more by now than when it was given.
func (s *Service) ReissueHolds(ctx context.Context, q store.Querier, id string, next store.Certificate) (holds, allows bool, err error) {
	held, err := s.ReissuesHold(ctx, q, []string{id})
	if err != nil || !held[id] || s.PolicyAllows == nil {
		return held[id], true, err
	}
	a, err := s.Get(ctx, q, id)
	if err != nil {
		return true, true, err
	}
	allows, err = s.PolicyAllows(ctx, q, a.CAPolicy, next)
	return true, allows, err
}

// ReissuesHold names those of the approvals from GrantReissue that can still be
// spent: they are active, and the person who gave them is still an active
// administrator. They have no end date, so nothing else limits what somebody
// without the role left.
func (s *Service) ReissuesHold(ctx context.Context, q store.Querier, ids []string) (map[string]bool, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+cols+` FROM approvals WHERE id IN (SELECT value FROM json_each(?))`, store.JSONString(ids))
	if err != nil {
		return nil, err
	}
	all, err := collect(rows)
	if err != nil {
		return nil, err
	}
	out, disabled := map[string]bool{}, map[string]bool{}
	for _, a := range all {
		if a.Status(s.Clock.Now()) != StateActive {
			continue
		}
		who := a.approver()
		if _, known := disabled[who]; !known {
			if disabled[who], err = a.approverDisabled(ctx, q); err != nil {
				return nil, err
			}
		}
		out[a.ID] = !disabled[who]
	}
	return out, nil
}

// WithdrawReissue revokes an approval from GrantReissue if it was not used.
func (s *Service) WithdrawReissue(ctx context.Context, tx *sql.Tx, actor, id string) error {
	a, err := s.Get(ctx, tx, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil || a.Status(s.Clock.Now()) != StateActive {
		return err
	}
	return s.revoke(ctx, tx, actor, id, false)
}

func sortedRefs(refs []Ref) []Ref {
	refs = slices.Clone(refs)
	slices.SortFunc(refs, func(a, b Ref) int { return strings.Compare(a.String(), b.String()) })
	return refs
}

func (a Approval) reissueScope() (mode, certificate, bindings string) {
	if a.Kind == SingleUse && a.Action == ActionReissueDeliver {
		for _, ref := range a.Objects {
			if ref.Type == reissueScopeType {
				parts := strings.Split(ref.ID, ":")
				if len(parts) == 3 {
					return parts[0], parts[1], parts[2]
				}
			}
		}
	}
	return "", "", ""
}

// reissueItem is the item of a CA reissue, or the change, that the approval was
// given for.
func (a Approval) reissueItem() string {
	for _, ref := range a.Objects {
		if ref.Type == reissueItemType {
			return ref.ID
		}
	}
	return ""
}

// SpendReissue spends the explicit approval with the issuance job. The
// bindings stay as confirmed, even if they changed before the click arrived.
// item is the item of a CA reissue as in GrantReissue, or empty for a reissue
// of its own.
func (s *Service) SpendReissue(ctx context.Context, tx *sql.Tx, approvalID, actor, job string, c store.Certificate, item string) (string, error) {
	if IsMCP(ctx) {
		return "", fmt.Errorf("%w: reissue and delivery requires a console approval", ErrRequired)
	}
	a, err := s.Get(ctx, tx, approvalID)
	if errors.Is(err, store.ErrNotFound) {
		return "", fmt.Errorf("%w: reissue approval was not found", ErrRequired)
	}
	if err != nil {
		return "", err
	}
	current, err := store.CertificateForJob(ctx, tx, c.ID, job)
	if err != nil {
		return "", err
	}
	if a.reissueItem() != item {
		return "", fmt.Errorf("%w: the approval belongs to another reissue", ErrRequired)
	}
	mode, cert, _ := a.reissueScope()
	if a.Status(s.Clock.Now()) != StateActive || a.CertificateID != c.ID || cert != reissueCertificate(current) || (mode != ReissueAfter && mode != ReissueStanding) {
		return "", fmt.Errorf("%w: the approval cannot be used for this reissue", ErrRequired)
	}
	if disabled, err := a.approverDisabled(ctx, tx); err != nil {
		return "", err
	} else if disabled {
		return "", fmt.Errorf("%w: the person who approved this reissue is no longer an administrator", ErrRequired)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE approvals SET state='used',used_ms=?,used_by=? WHERE id=?`, store.Ms(s.Clock.Now()), job, a.ID); err != nil {
		return "", err
	}
	err = s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "approval.used", ObjectType: "approval", ObjectID: a.ID,
		Detail: map[string]any{"kind": a.Kind, "action": ActionForceRenew, "used_by": job, "bindings": a.BindingIDs}})
	return a.ID, err
}

type ReissueDelivery struct {
	Choice   string
	Approval Approval
	IssueJob string
	Changed  bool
	Standing bool // a standing approval covers the delivery, not Approval itself
}

// Admits reports whether the delivery that n is about may start by itself: with
// the approval of the order, or in production with a standing one that covers it
// now. A single-use approval for a delivery waits for a person.
func (r ReissueDelivery) Admits(n Need) bool {
	return !r.Standing || !n.Production || n.Covering != nil && n.Covering.Kind == Standing
}

// DeliveryAfterReissue follows the version's persisted order back to the
// issuing job. Only that job's combined approval can authorize delivery.
func (s *Service) DeliveryAfterReissue(ctx context.Context, q store.Querier, v store.Version) (ReissueDelivery, error) {
	var r ReissueDelivery
	var approvalID string
	err := q.QueryRowContext(ctx, `SELECT j.id,COALESCE(json_extract(j.params,'$.reissue_approval'),''),COALESCE(json_extract(j.params,'$.reissue_delivery'),'') FROM jobs j
		WHERE j.id=COALESCE((SELECT job_id FROM acme_orders WHERE id=?),?) AND j.kind='issue' AND j.subject_id=?`,
		v.OrderID, v.OrderID, v.CertificateID).Scan(&r.IssueJob, &approvalID, &r.Choice)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && r.Choice != ReissueAfter) {
		return r, nil
	}
	if err != nil {
		return r, err
	}
	r.Approval, err = s.Get(ctx, q, approvalID)
	if err != nil {
		return r, err
	}
	c, err := store.GetCertificate(ctx, q, v.CertificateID)
	if err != nil {
		return r, err
	}
	digest, err := standingScope(ctx, q, c)
	mode, _, previous := r.Approval.reissueScope()
	r.Standing = mode == ReissueStanding
	r.Changed = digest != previous || mode == "" || r.Approval.State != StateUsed || r.Approval.UsedBy != r.IssueJob || r.Approval.CertificateID != c.ID
	return r, err
}

func (s *Service) AdmitReissueDelivery(ctx context.Context, tx *sql.Tx, v store.Version, scope Scope, job string) (string, error) {
	r, err := s.DeliveryAfterReissue(ctx, tx, v)
	if err != nil {
		return "", err
	}
	n, err := s.Need(ctx, tx, scope)
	if err != nil {
		return "", err
	}
	if r.Choice != ReissueAfter || r.Changed || len(scope.Bindings) == 0 {
		return "", &RequiredError{Scope: scope, Need: Need{Message: "the confirmed binding scope changed. Approve a manual delivery for this version"}}
	}
	for _, b := range scope.Bindings {
		if !slices.Contains(r.Approval.BindingIDs, b) {
			return "", fmt.Errorf("%w: the approval does not name this binding", ErrRequired)
		}
	}
	a := r.Approval
	if !r.Admits(n) {
		return "", &RequiredError{Scope: scope, Need: Need{Message: "the standing approval no longer covers this delivery"}}
	}
	if r.Standing {
		if !n.Production {
			return "", nil
		}
		a = *n.Covering
	}
	return a.ID, s.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "approval.used", ObjectType: "approval", ObjectID: a.ID,
		Detail: map[string]any{"kind": a.Kind, "action": ActionDeliver, "used_by": job, "version": v.ID, "issue_job": r.IssueJob, "bindings": scope.Bindings}})
}

func (s *Service) checkReissueIssue(ctx context.Context, q store.Querier, job engine.Job, scope Scope) (bool, error) {
	a, err := s.Get(ctx, q, job.Params[ReissueApprovalParam])
	if err != nil {
		return false, err
	}
	_, expected, _ := a.reissueScope()
	c, err := store.CertificateForJob(ctx, q, scope.Certificate, job.ID)
	if err != nil {
		return false, err
	}
	return a.State == StateUsed && a.UsedBy == job.ID && a.CertificateID == c.ID && expected == reissueCertificate(c), nil
}

func (s *Service) checkReissueDelivery(ctx context.Context, q store.Querier, job engine.Job, scope Scope) (ReissueDelivery, error) {
	var versionID string
	if err := q.QueryRowContext(ctx, `SELECT version_id FROM deployments WHERE id=? AND job_id=? AND consumer_id=? AND certificate_id=?`,
		job.SubjectID, job.ID, scope.Consumer, scope.Certificate).Scan(&versionID); err != nil {
		return ReissueDelivery{}, err
	}
	v, err := store.GetVersion(ctx, q, versionID)
	if err != nil {
		return ReissueDelivery{}, err
	}
	root, err := separatedRoot(ctx, q, job)
	if err != nil {
		return ReissueDelivery{}, err
	}
	key := job.IdempotencyKey
	if root.ID != "" {
		key = root.IdempotencyKey
	}
	r, err := s.DeliveryAfterReissue(ctx, q, v)
	r.Changed = r.Changed || r.Choice != ReissueAfter || key != "deploy:"+versionID+":"+scope.Consumer || len(scope.Bindings) == 0
	for _, binding := range scope.Bindings {
		if !slices.Contains(r.Approval.BindingIDs, binding) {
			r.Changed = true
		}
	}
	return r, err
}
