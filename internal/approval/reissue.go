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
	plan.Production = len(prod) != 0
	bindings, err := store.ListCertificateBindings(ctx, q, id)
	if err != nil {
		return plan, err
	}
	grants, err := s.StandingFor(ctx, q, id)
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
// administrator reviewed and freshly confirmed it as part of a CA reissue. item
// names the place in that reissue and what was reviewed: only its order can
// spend the approval.
func (s *Service) GrantReissue(ctx context.Context, tx *sql.Tx, actor string, next store.Certificate, item string) (string, error) {
	if err := CheckFreshConfirmation(ctx, tx, s.Clock.Now()); err != nil {
		return "", err
	}
	if active, err := isActiveGlobalAdmin(ctx, tx, actor); err != nil {
		return "", err
	} else if !active {
		return "", invalid("only a global administrator can approve the reissue of production certificates")
	}
	plan, err := s.PlanReissueOf(ctx, tx, next)
	if err != nil {
		return "", err
	}
	a := Approval{ID: store.NewID("apv"), Kind: SingleUse, State: StateActive, Action: ActionReissueDeliver, Objects: append(plan.Objects, Ref{Type: reissueItemType, ID: item}),
		CertificateID: next.ID, CreatedBy: actor, Created: s.Clock.Now()}
	a.Expires = a.Created.Add(MaxSingleUseTTL)
	for _, target := range plan.Targets {
		a.BindingIDs = append(a.BindingIDs, target.BindingIDs...)
	}
	return a.ID, s.insert(ctx, tx, a)
}

// WithdrawReissue revokes an approval from GrantReissue if it was not used.
func (s *Service) WithdrawReissue(ctx context.Context, tx *sql.Tx, actor, id string) error {
	a, err := s.Get(ctx, tx, id)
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

// reissueItem is the item of a CA reissue that the approval was given for.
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
	current, err := store.GetCertificate(ctx, tx, c.ID)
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
	mode, _, _ := r.Approval.reissueScope()
	a := r.Approval
	if mode == ReissueStanding {
		if !n.Production {
			return "", nil
		}
		if n.Covering == nil || n.Covering.Kind != Standing {
			return "", &RequiredError{Scope: scope, Need: Need{Message: "the standing approval no longer covers this delivery"}}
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
	c, err := store.GetCertificate(ctx, q, scope.Certificate)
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
	r, err := s.DeliveryAfterReissue(ctx, q, v)
	r.Changed = r.Changed || r.Choice != ReissueAfter || job.IdempotencyKey != "deploy:"+versionID+":"+scope.Consumer || len(scope.Bindings) == 0
	for _, binding := range scope.Bindings {
		if !slices.Contains(r.Approval.BindingIDs, binding) {
			r.Changed = true
		}
	}
	return r, err
}
