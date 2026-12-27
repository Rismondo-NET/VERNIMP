package lifecycle

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/acmeserver"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/namepolicy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// ChangePlan is what a person sees before they confirm the change of a
// certificate.
type ChangePlan struct {
	// Review covers the certificate, the change, the CA and every place. The
	// order is refused when any of them is no longer what was reviewed.
	Review string   `json:"review"`
	Names  []string `json:"names"`
	Issuer string   `json:"issuer"`
	// Environment is the one of the changed certificate. It rises with its CA
	// or DNS provider.
	Environment string `json:"environment"`
	Production  bool   `json:"production"`
	// Renews says that VERNIMP renews the changed certificate by itself, or
	// would if it was not for the end of its approval.
	Renews bool `json:"renews"`
	// Approval is the standing approval that the confirmation gives again for
	// the changed certificate.
	Approval *ChangeApproval `json:"approval,omitempty"`
	// ApprovalDue says that the one of the last change is still to be given
	// again. A change that is confirmed before that loses it.
	ApprovalDue     bool          `json:"approvalDue,omitempty"`
	Places          []ChangePlace `json:"places"`
	DeliveryNotices []string      `json:"deliveryNotices,omitempty"`

	standing approval.Approval
	policy   string // the version of the CA's policy that Review covers
}

type ChangeApproval struct {
	ExpiresAt  *time.Time `json:"expiresAt,omitempty"`
	Actions    []string   `json:"actions"`
	BindingIDs []string   `json:"bindingIds"`
	// EnrollmentAgents are the Windows agents of another CA that would send the
	// requests of later renewals. With the same CA they stay as they are.
	EnrollmentAgents []EnrollmentAgent `json:"enrollmentAgents,omitempty"`
}

type ChangePlace struct {
	BindingID  string `json:"bindingId"`
	ConsumerID string `json:"consumerId"`
	Consumer   string `json:"consumer"`
	Kind       string `json:"kind"`
	// Later says that the place gets the certificate when it is resumed or
	// after its first delivery.
	Later bool `json:"later,omitempty"`
	// Problem is why the place cannot use the changed certificate.
	Problem string `json:"problem,omitempty"`
	// Uncovered are names under which the place is checked and that the
	// changed certificate does not have.
	Uncovered []string `json:"uncovered,omitempty"`
}

// ReviewCertificateChange says what a change would do. It changes nothing.
func (a Acting) ReviewCertificateChange(ctx context.Context, id string, in CertificateInput) (ChangePlan, error) {
	plan, _, err := a.certificateChange(ctx, id, in)
	return plan, err
}

// ChangeCertificate orders the certificate as in describes it and delivers it
// to its present places. The certificate, its renewal and its approval stay as
// they are until the new version is there.
func (a Acting) ChangeCertificate(ctx context.Context, id, requestKey string, in CertificateInput, review string) (engine.Job, bool, error) {
	var none engine.Job
	s := a.s
	plan, next, err := a.certificateChange(ctx, id, in)
	if err != nil {
		return none, false, err
	}
	stale := conflictf("something changed since you reviewed this. Review it again")
	if plan.Review != review {
		return none, false, stale
	}
	choice := ReissueChoice{change: store.ChangeOf(next.old, next.cert)}
	if plan.Production {
		choice.Delivery, choice.ApprovalID, choice.item = approval.ReissueAfter, store.NewID("apv"), approval.ChangeItem(plan.standing, review)
	}
	if requestKey == "" {
		requestKey = store.NewID("req")
	}
	return s.forceRenewAs(ctx, a.who.ID, next.cert, requestKey, choice, func(tx *sql.Tx, job string) error {
		if err := a.allowCAReissue(ctx, tx); err != nil {
			return err
		}
		if err := s.checkRestoreIn(ctx, tx); err != nil {
			return err
		}
		if hold, err := s.RenewalHold(ctx, tx, id, job); err != nil {
			return err
		} else if hold != "" {
			return conflictf("%s", hold)
		}
		if next.old, err = changeSource(ctx, tx, id); err != nil {
			return err
		}
		if err := next.check(tx); err != nil {
			return err
		}
		now, err := s.changePlan(ctx, tx, next)
		if err != nil {
			return err
		}
		if now.Review != review {
			return stale
		}
		for _, p := range now.Places {
			if p.Problem != "" {
				return conflictf("%s cannot use the changed certificate: %s", p.Consumer, p.Problem)
			}
		}
		if plan.Production {
			if err := s.Approvals.GrantReissue(ctx, tx, a.who.ID, choice.ApprovalID, next.cert, choice.item, now.policy); err != nil {
				return err
			}
		}
		detail := map[string]any{"job": job, "change": choice.change, "names_before": next.old.Names, "dns_plan": next.dnsPlan}
		approval.ConfirmationDetail(ctx, detail)
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "certificate.change_ordered", ObjectType: "certificate", ObjectID: id, Detail: detail})
	})
}

type changedCertificate struct {
	old, cert store.Certificate
	dnsPlan   any
	// check repeats in a transaction what allowed the change.
	check func(*sql.Tx) error
}

func (a Acting) certificateChange(ctx context.Context, id string, in CertificateInput) (ChangePlan, changedCertificate, error) {
	var out changedCertificate
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return ChangePlan{}, out, err
	}
	if err := a.allowCAReissue(ctx, nil); err != nil {
		return ChangePlan{}, out, err
	}
	s, q := a.s, a.s.DB.SQL()
	old, err := changeSource(ctx, q, id)
	if err != nil {
		return ChangePlan{}, out, err
	}
	if old.Identity != nil {
		if in.Identity == nil {
			return ChangePlan{}, out, invalid("send all names of the certificate and its common name")
		}
		identity := *in.Identity
		identity.Subject = old.Identity.Subject
		in.Identity = &identity
	}
	in.Name, in.OwnerTeamID, in.RenewBeforeDays, in.externalID, in.changes = old.Name, old.OwnerTeamID, old.RenewBeforeDays, old.ID, true
	next, err := s.prepareCertificate(ctx, a.who.ID, "", in, func(_ context.Context, _, _, _ string, detail map[string]any, insert func(*sql.Tx) error) error {
		out.dnsPlan, out.check = detail["dns_plan"], insert
		return nil
	})
	if err != nil {
		return ChangePlan{}, out, err
	}
	next.Paused, next.Created = old.Paused, old.Created
	if slices.Index(environmentOrder, next.Environment) < slices.Index(environmentOrder, old.Environment) {
		next.Environment = old.Environment
	}
	out.old, out.cert = old, next
	if store.ChangeOf(old, next).Empty() {
		return ChangePlan{}, out, invalid("nothing is different from the present certificate")
	}
	plan, err := s.changePlan(ctx, q, out)
	return plan, out, err
}

// changeSource loads a certificate that a person may change here.
func changeSource(ctx context.Context, q store.Querier, id string) (store.Certificate, error) {
	c, err := store.GetCertificate(ctx, q, id)
	if err != nil {
		return c, err
	}
	src, err := acmeserver.CertificateSource(ctx, q, id)
	if err != nil {
		return c, err
	}
	custody, err := store.CertificateKeyCustody(ctx, q, id)
	if err != nil {
		return c, err
	}
	switch {
	case c.Deleted:
		return c, errDeleted()
	case c.Archived:
		return c, conflictf("restore this certificate before you change it")
	case src.Source != "":
		return c, conflictf("the device or client that holds the key requests its names. Change them there")
	case custody.ConnectionID != "":
		return c, conflictf("the private key of this certificate is made on the computer that uses it. Add a new certificate with the names it needs")
	case custody.Elsewhere:
		return c, conflictf("this certificate was signed from a CSR. Submit a new CSR with the names it needs")
	case c.ACMEPreauthorizedOnly:
		return c, conflictf("this certificate relies on authorizations that its CA already has. Create a new certificate for other names")
	case c.Paused:
		return c, conflictf("renewal and delivery of this certificate are paused. Resume them before you change it")
	}
	ca, err := store.GetCAProfile(ctx, q, c.CAProfileID)
	if err == nil && ca.Source == store.CASourceManual {
		err = conflictf("this certificate is signed by hand. Prepare a new CSR with the names it needs")
	}
	return c, err
}

func (s *Service) changePlan(ctx context.Context, q store.Querier, change changedCertificate) (ChangePlan, error) {
	old, next := change.old, change.cert
	plan := ChangePlan{Names: next.Names, Environment: next.Environment, Places: []ChangePlace{}}
	_, ca, err := s.reissuePair(ctx, q, old.CAProfileID, CAReissueInput{TargetCAProfileID: next.CAProfileID, KeyPolicy: next.KeyPolicy})
	if err != nil {
		return plan, err
	}
	plan.Issuer = ca.Name
	if err := checkRegistrationUse(ctx, q, old, next); err != nil {
		return plan, err
	}
	version, err := store.LatestVersion(ctx, q, old.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return plan, err
	}
	reissue, err := s.Approvals.PlanReissueOf(ctx, q, next)
	if err != nil {
		return plan, err
	}
	plan.Production = reissue.Production
	grants, err := s.Approvals.StandingFor(ctx, q, old.ID)
	if err != nil {
		return plan, err
	}
	for _, g := range grants {
		if slices.Contains(g.Actions, approval.ActionRenew) {
			plan.standing = g
		}
	}
	plan.Renews = !plan.Production || plan.standing.ID != ""
	if g := plan.standing; plan.Production && plan.Renews {
		plan.Approval = &ChangeApproval{Actions: g.Actions, BindingIDs: append([]string{}, g.BindingIDs...)}
		if !g.Expires.IsZero() {
			plan.Approval.ExpiresAt = &g.Expires
		}
		if next.CAProfileID != old.CAProfileID {
			if plan.Approval.EnrollmentAgents, err = nameStandingAgents(ctx, q, &g, ca.ID); err != nil {
				return plan, err
			}
		}
	} else if plan.Production && version.ID != "" {
		if plan.ApprovalDue, err = s.Approvals.StandingDue(ctx, q, version); err != nil {
			return plan, err
		}
	}
	bindings, err := store.ListCertificateBindings(ctx, q, old.ID)
	if err != nil {
		return plan, err
	}
	names := deliveryNames(next, "")
	earlier, err := earlierVersions(ctx, q, old.ID, "", names)
	if err != nil {
		return plan, err
	}
	review := s.deliveryReview(ctx, q, old.ID, names, earlier)
	for _, b := range bindings {
		consumer, err := store.GetConsumer(ctx, q, b.ConsumerID)
		if err != nil {
			return plan, err
		}
		adapter, err := s.Adapters.Get(consumer.Adapter)
		if err != nil {
			return plan, err
		}
		if authz.VisibleOwner(ctx, consumer.OwnerTeamID) {
			if err := review.add(&plan.DeliveryNotices, consumer.Adapter, consumer.ConnectionProfileID, b.Kind, consumer.Name); err != nil {
				return plan, err
			}
		}
		place := ChangePlace{BindingID: b.ID, ConsumerID: consumer.ID, Consumer: consumer.Name, Kind: b.Kind,
			Later: consumer.Paused || b.FirstDelivery == store.FirstDeliveryHold}
		selection := adapters.Binding{Kind: b.Kind, Params: b.Params}
		check := checkPlaceCertificateNames
		if next.KeyPolicy != old.KeyPolicy {
			selection, err = PlaceForKeyCheck(ctx, q, adapter, b)
			if err != nil {
				return plan, err
			}
			check = checkPlaceCertificate
		}
		if err := check(adapter, selection, next); err != nil {
			if place.Problem, err = refusedFor(err); err != nil {
				return plan, err
			}
		}
		for _, endpoint := range b.Endpoints {
			host := strings.TrimSuffix(endpoint.SNI, ".")
			if host == "" {
				host = strings.TrimSuffix(endpoint.Host, ".")
			}
			if coversHost(old.Names, host) && !coversHost(next.Names, host) && !slices.Contains(place.Uncovered, host) {
				place.Uncovered = append(place.Uncovered, host)
			}
		}
		plan.Places = append(plan.Places, place)
	}
	config, _, err := issuingConfig(ctx, q, ca)
	if err != nil {
		return plan, err
	}
	policy, err := store.CurrentIssuingCAPolicy(ctx, q, ca.ID)
	if err != nil {
		return plan, err
	}
	plan.policy = policy.ID
	digest := sha256.Sum256([]byte(store.JSONString([]any{version.ID, old, next, config, plan.policy, change.dnsPlan, bindings, reissue.Scope, plan.standing.ID, plan})))
	plan.Review = fmt.Sprintf("%x", digest)
	return plan, nil
}

func coversHost(names []string, host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		return slices.Contains(names, ip.String())
	}
	return slices.ContainsFunc(names, func(pattern string) bool { return namepolicy.MatchesDNSPattern(host, pattern) })
}

// PendingChange is a change of a certificate that no version has brought yet.
type PendingChange struct {
	JobID string `json:"jobId"`
	// State is the state of its order: queued, running, needs_attention or
	// failed.
	State string `json:"state"`
	// The certificate as the order asks for it, to correct it.
	Names         []string `json:"names"`
	CAProfileID   string   `json:"caProfileId"`
	KeyPolicy     string   `json:"keyPolicy"`
	DNSProfileIDs []string `json:"dnsProfileIds"`
}

// PendingChangeOf finds the newest order that is to change the certificate, if
// it is not done, nobody closed it and no later order has succeeded.
func PendingChangeOf(ctx context.Context, q store.Querier, id string) (*PendingChange, error) {
	var p PendingChange
	var over bool
	err := q.QueryRowContext(ctx, `SELECT id,state,EXISTS(SELECT 1 FROM jobs later WHERE later.kind=j.kind AND later.subject_id=j.subject_id AND later.rowid>j.rowid AND later.state=?)
		FROM jobs j WHERE kind=? AND subject_id=? AND json_extract(params,?)<>'' ORDER BY rowid DESC LIMIT 1`,
		engine.JobSucceeded, acme.Kind, id, "$."+store.ChangeParam).Scan(&p.JobID, &p.State, &over)
	if errors.Is(err, sql.ErrNoRows) || err == nil && (over || p.State == engine.JobSucceeded || p.State == engine.JobCancelled) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	c, err := store.CertificateForJob(ctx, q, id, p.JobID)
	p.Names, p.CAProfileID, p.KeyPolicy, p.DNSProfileIDs = c.Names, c.CAProfileID, c.KeyPolicy, append([]string{}, c.DNSProfileIDs...)
	return &p, err
}
