package lifecycle

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acmeserver"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsplan"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/reports"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	// reissueOrders is how many orders of one CA reissue are open at a time.
	// One that waits for a rate limit of the CA keeps its place, so that no
	// further ones run into it.
	reissueOrders = 3
	// reissueFailures in a row point at the CA or its settings rather than at
	// one certificate. The reissue then pauses for a person.
	reissueFailures = 5
)

var (
	// errReissueRun ends a scheduler pass: the run it belongs to is over.
	errReissueRun = errors.New("the reissue was paused, stopped or resumed")
	// errReissueItem means that the certificate no longer matches its review.
	errReissueItem = errors.New("the certificate cannot be ordered as reviewed")
)

// reissueApprovalEnded is the reason of an item whose approval is gone.
const reissueApprovalEnded = "Its approval has ended."

// What a waiting item needs from a person.
const (
	reissueNeedsApproval    = "approval"
	reissueNeedsCertificate = "certificate"
)

// CAReissueInput chooses what issues the new certificates. An empty target is
// the same CA, an empty key policy keeps the key type of each certificate.
// ReissueID names an open reissue instead, whose CA and key type stay: the
// certificates in question are then those of it that need another approval.
type CAReissueInput struct {
	ReissueID         string `json:"reissueId,omitempty"`
	TargetCAProfileID string `json:"targetCaProfileId"`
	KeyPolicy         string `json:"keyPolicy"`
}

// CAReissueChoice is a certificate as the administrator reviewed it.
type CAReissueChoice struct {
	CertificateID string `json:"certificateId"`
	Review        string `json:"review"`
}

type CAReissueReview struct {
	Items []CAReissueCandidate `json:"items"`
}

type CAReissueCandidate struct {
	CertificateID string                   `json:"certificateId"`
	Name          string                   `json:"name"`
	Names         []string                 `json:"names"`
	Environment   string                   `json:"environment"`
	KeyPolicy     string                   `json:"keyPolicy"`
	NotAfter      *time.Time               `json:"notAfter"`
	Targets       []approval.ReissueTarget `json:"targets"`
	// Production says that the start has to approve this certificate.
	Production bool `json:"production"`
	// Blocker is why it cannot be reissued. Notes are what else changes.
	Blocker string   `json:"blocker"`
	Notes   []string `json:"notes"`
	Review  string   `json:"review"`

	version string
	next    store.Certificate
	// generation is the one of a VERNIMP CA that the review covers.
	generation string
}

type CAReissueView struct {
	ID         string              `json:"id"`
	TargetID   string              `json:"targetCaProfileId"`
	TargetName string              `json:"targetName"`
	KeyPolicy  string              `json:"keyPolicy"`
	State      string              `json:"state"`
	Note       string              `json:"note"`
	StartedAt  time.Time           `json:"startedAt"`
	FinishedAt *time.Time          `json:"finishedAt"`
	AtOnce     int                 `json:"atOnce"`
	Items      []CAReissueProgress `json:"items"`
}

type CAReissueProgress struct {
	CertificateID string `json:"certificateId"`
	Name          string `json:"name"`
	Environment   string `json:"environment"`
	// State is waiting, ordering, attention, failed, delivering, done,
	// superseded, renewed, skipped or stopped.
	State  string `json:"state"`
	Reason string `json:"reason"`
	// Needs says what a waiting certificate needs from a person: approval,
	// certificate (a change of the certificate), or nothing.
	Needs    string `json:"needs"`
	JobID    string `json:"jobId"`
	Bindings int    `json:"bindings"`
	Verified int    `json:"verifiedBindings"`
}

// allowCAReissue reads the account from tx, or from the database without one.
func (a Acting) allowCAReissue(ctx context.Context, tx *sql.Tx) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	var q store.Querier = tx
	if tx == nil {
		q = a.s.DB.SQL()
	}
	if approval.IsMCP(ctx) {
		return authz.ErrRole
	}
	return requireGlobalAdministrator(ctx, q, a.who.ID)
}

// reissuePair loads both CAs and refuses a target that cannot issue now.
func (s *Service) reissuePair(ctx context.Context, q store.Querier, id string, in CAReissueInput) (source, target store.CAProfile, err error) {
	if source, err = store.GetCAProfile(ctx, q, id); err != nil {
		return source, target, err
	}
	target = source
	if in.TargetCAProfileID != "" && in.TargetCAProfileID != id {
		if target, err = store.GetCAProfile(ctx, q, in.TargetCAProfileID); errors.Is(err, store.ErrNotFound) {
			return source, target, invalid("unknown CA profile")
		} else if err != nil {
			return source, target, err
		}
	}
	if err := refuseRetired(target.Name, target.Retired); err != nil {
		return source, target, err
	}
	if source.Source == store.CASourceManual || target.Source == store.CASourceManual {
		return source, target, invalid("certificates signed by hand are not ordered by VERNIMP. Prepare a new CSR on the certificate page")
	}
	if target.Status != store.StatusOK {
		return source, target, invalid("%s cannot issue at the moment. Check it under Certificate authorities", target.Name)
	}
	if err := s.Environments.CheckCAProfile(ctx, q, target); err != nil {
		return source, target, invalid("%v", err)
	}
	if slices.Index(environmentOrder, target.Environment) < slices.Index(environmentOrder, source.Environment) {
		return source, target, invalid("choose a CA in the environment of the current one or higher")
	}
	if target.Source == store.CASourceVernimp {
		g, err := store.ActiveIssuingCAGeneration(ctx, q, target.ID)
		if errors.Is(err, store.ErrNotFound) {
			return source, target, invalid("activate %s before it can issue", target.Name)
		} else if err != nil {
			return source, target, err
		}
		if end, err := issuingca.ChainEnd(g.NotAfter, g.ChainPEM); err != nil {
			return source, target, err
		} else if !s.Clock.Now().Before(end) {
			return source, target, invalid("the CA certificate of %s has expired. Renew it before you issue from this CA", target.Name)
		}
	}
	if in.KeyPolicy != "" && !slices.Contains(managedLeafKeyPolicies(target.Source), pki.KeyPolicy(in.KeyPolicy)) {
		return source, target, invalid("%s does not issue this key type", target.Name)
	}
	return source, target, nil
}

// reissued is the certificate as the target CA would issue it. A refusal says
// what prevents that.
func (s *Service) reissued(ctx context.Context, q store.Querier, c store.Certificate, target store.CAProfile, key string) (store.Certificate, []string, error) {
	next, notes := c, []string{}
	if key != "" {
		next.KeyPolicy = key
	}
	moved := c.CAProfileID != target.ID
	if !moved && next.KeyPolicy == c.KeyPolicy {
		return next, notes, nil
	}
	if moved {
		next.CAProfileID = target.ID
	}
	if err := checkRegistrationUse(ctx, q, c, next); err != nil {
		return next, notes, err
	}
	if !slices.Contains(managedLeafKeyPolicies(target.Source), pki.KeyPolicy(next.KeyPolicy)) {
		return next, notes, invalid("%s does not issue the key type %s. Choose another key type", target.Name, next.KeyPolicy)
	}
	if moved {
		if slices.Index(environmentOrder, c.Environment) < slices.Index(environmentOrder, target.Environment) {
			return next, notes, invalid("the certificate belongs to a lower environment than %s", target.Name)
		}
		if c.ACMEPreauthorizedOnly {
			return next, notes, invalid("it relies on authorizations at its current CA. Create a new certificate for the other CA")
		}
		if c.Identity != nil && target.Source == store.CASourceADCS {
			return next, notes, invalid("it has its own subject settings, which an AD CS profile does not take over. Create a new certificate")
		}
		if c.TemplateID != "" {
			notes = append(notes, "Its certificate template belongs to the current CA and is removed.")
		}
		next.TemplateID, next.TemplateVersionID = "", ""
		if target.Source != store.CASourceACME {
			next.DNSProfileIDs = nil
		} else if len(c.DNSProfileIDs) == 0 {
			var err error
			if next.DNSProfileIDs, err = s.dnsProfilesFor(ctx, q, c); err != nil {
				return next, notes, err
			}
		}
		if c.OwnerTeamID != "" {
			if err := authz.CheckTeamProfiles(ctx, q, c.OwnerTeamID, target.ID, next.DNSProfileIDs); errors.Is(err, authz.ErrTeamCertificatePolicy) {
				return next, notes, invalid("%v", err)
			} else if err != nil {
				return next, notes, err
			}
		}
	}
	// Certificates without a stored identity follow the same name rules.
	check := next
	if check.Identity == nil {
		check.Identity = &pki.Identity{}
		for _, name := range c.Names {
			check.Identity.SANs = append(check.Identity.SANs, pki.SAN{Type: pki.SANDNS, Value: name})
		}
	}
	err := checkCertificateIdentity(ctx, q, target, &check, true)
	if c.Identity != nil {
		next.TemplateVersionID = check.TemplateVersionID
	}
	return next, notes, err
}

// dnsProfilesFor finds the DNS profiles that answer every name of a certificate
// that had none, by their zones and without asking DNS.
func (s *Service) dnsProfilesFor(ctx context.Context, q store.Querier, c store.Certificate) ([]string, error) {
	all, err := store.ListDNSProfiles(ctx, q)
	if err != nil {
		return nil, err
	}
	var team store.TeamProfiles
	if c.OwnerTeamID != "" {
		if team, err = store.TeamProfileAccess(ctx, q, c.OwnerTeamID); err != nil {
			return nil, err
		}
	}
	var ids []string
	for _, p := range all {
		if p.Status == store.StatusOK && slices.Index(environmentOrder, p.Environment) <= slices.Index(environmentOrder, c.Environment) &&
			(c.OwnerTeamID == "" || slices.Contains(team.DNS, p.ID)) {
			ids = append(ids, p.ID)
		}
	}
	profiles, err := s.dnsProfiles(ctx, q, ids)
	if err != nil {
		return nil, err
	}
	plan, err := dnsplan.Resolve(ctx, c.Names, profiles, nil)
	var refusal *dnsplan.Error
	if len(profiles) == 0 {
		return nil, invalid("the new CA validates names through DNS, and no DNS provider is set up for them")
	} else if errors.As(err, &refusal) {
		return nil, invalid("%s", refusal.Msg)
	} else if err != nil {
		return nil, err
	}
	var used []string
	for _, a := range plan {
		if !slices.Contains(used, a.Profile.ID) {
			used = append(used, a.Profile.ID)
		}
	}
	slices.Sort(used)
	if len(used) > maxDNSProfiles {
		return nil, invalid("its names need more than %d DNS providers", maxDNSProfiles)
	}
	return used, nil
}

// refusedFor is the reason a person reads. Anything but a refusal is an error.
func refusedFor(err error) (string, error) {
	for _, kind := range []error{ErrInvalid, ErrConflict} {
		if errors.Is(err, kind) {
			text := strings.TrimPrefix(err.Error(), kind.Error()+": ")
			return strings.ToUpper(text[:1]) + text[1:] + ".", nil
		}
	}
	return "", err
}

// issuingConfig is what decides where and how a CA issues, with the generation
// of a VERNIMP CA. Its name, status and account do not.
func issuingConfig(ctx context.Context, q store.Querier, ca store.CAProfile) (config []any, generation string, err error) {
	config = []any{ca.ID, ca.Source, ca.Environment, ca.DirectoryURL, ca.TLSRootsPEM, ca.IssuerRootsPEM, ca.PrivateDirectory, ca.AllowLoopback}
	switch ca.Source {
	case store.CASourceADCS:
		p, err := store.GetADCSProfile(ctx, q, ca.ID)
		return append(config, p.HostIDs, p.CAConfig, p.Template, p.AllowedNames, p.AllowedSuffixes, p.AllowClientAuth, p.EnrollmentRevision), "", err
	case store.CASourceVernimp:
		g, err := store.ActiveIssuingCAGeneration(ctx, q, ca.ID)
		return append(config, g.ID), g.ID, err
	}
	return config, "", nil
}

// reissueCandidate reviews one certificate. The digest covers the version that
// is replaced, what is ordered, how the CA issues it and where it is delivered,
// so a later change of any of them is noticed. job is the order being placed,
// or empty before there is one.
func (s *Service) reissueCandidate(ctx context.Context, q store.Querier, c store.Certificate, target store.CAProfile, key, job string) (CAReissueCandidate, error) {
	out := CAReissueCandidate{CertificateID: c.ID, Name: c.Name, Names: c.Names, Environment: c.Environment, KeyPolicy: c.KeyPolicy, Notes: []string{}, next: c}
	v, err := store.LatestVersion(ctx, q, c.ID)
	issued := err == nil
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return out, err
	}
	if issued {
		out.NotAfter, out.version = &v.NotAfter, v.ID
	}
	blocked := func() error {
		source, err := acmeserver.CertificateSource(ctx, q, c.ID)
		if err != nil {
			return err
		}
		if source.Source != "" {
			return invalid("the key is held by the device or client that requested it. Request the new certificate there")
		}
		if external, err := store.HasCertificatePublicCSR(ctx, q, c.ID); err != nil {
			return err
		} else if external {
			return invalid("it was signed from a CSR and VERNIMP does not hold its key. Submit a new CSR")
		}
		if !issued {
			return invalid("it was not issued yet, so there is nothing to replace")
		}
		if c.Paused {
			return invalid("its renewal and delivery are paused. Resume them first")
		}
		var refusal error
		if out.next, out.Notes, refusal = s.reissued(ctx, q, c, target, key); refusal != nil {
			return refusal
		}
		_, err = s.checkIssueOwner(ctx, q, c.ID, job)
		return err
	}()
	if blocked != nil {
		if out.Blocker, err = refusedFor(blocked); err != nil {
			return out, err
		}
	}
	plan, err := s.Approvals.PlanReissueOf(ctx, q, out.next)
	if err != nil {
		return out, err
	}
	out.Targets, out.Production = plan.Targets, plan.Production
	if c.CAProfileID != target.ID {
		if grants, err := s.Approvals.StandingFor(ctx, q, c.ID); err != nil {
			return out, err
		} else if len(grants) != 0 {
			out.Notes = append(out.Notes, "Its standing approval names the current CA and ends. Approve unattended renewal again afterwards.")
		}
	}
	config, generation, err := issuingConfig(ctx, q, target)
	if err != nil {
		return out, err
	}
	out.generation = generation
	out.Review = fmt.Sprintf("%x", sha256.Sum256([]byte(store.JSONString([]any{out.version, c.CAProfileID, c.KeyPolicy, c.OwnerTeamID, c.Identity,
		plan.Scope, plan.Targets, plan.Production, config}))))
	return out, nil
}

// ReviewCAReissue lists every certificate of a CA with what a reissue would do
// to it and what prevents it. It changes nothing.
func (a Acting) ReviewCAReissue(ctx context.Context, id string, in CAReissueInput) (CAReissueReview, error) {
	s := a.s
	out := CAReissueReview{Items: []CAReissueCandidate{}}
	if err := a.allowCAReissue(ctx, nil); err != nil {
		return out, err
	}
	q := s.DB.SQL()
	_, in, approve, err := s.reissueToApprove(ctx, q, id, in)
	if err != nil {
		return out, err
	}
	_, target, err := s.reissuePair(ctx, q, id, in)
	if err != nil {
		return out, err
	}
	certs, err := store.ListCertificates(ctx, q)
	if err != nil {
		return out, err
	}
	for _, c := range certs {
		if c.Archived || c.CAProfileID != id || in.ReissueID != "" && approve[c.ID].ID == "" {
			continue
		}
		item, err := s.reissueCandidate(ctx, q, c, target, in.KeyPolicy, "")
		if err != nil {
			return out, err
		}
		out.Items = append(out.Items, item)
	}
	return out, nil
}

// CheckCAReissue says whether StartCAReissue would refuse, and whether it
// approves anything for production, before a person is asked to confirm.
func (a Acting) CheckCAReissue(ctx context.Context, id string, in CAReissueInput, choices []CAReissueChoice) (production bool, err error) {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return false, err
	}
	if err := a.allowCAReissue(ctx, nil); err != nil {
		return false, err
	}
	items, err := a.s.chosenForReissue(ctx, a.s.DB.SQL(), id, in, choices)
	return slices.ContainsFunc(items, func(i CAReissueCandidate) bool { return i.Production }), err
}

// reissueToApprove finds the open reissue that in names, with its CA and key
// type, and its items that need another approval by their certificate.
func (s *Service) reissueToApprove(ctx context.Context, q store.Querier, id string, in CAReissueInput) (store.CAReissue, CAReissueInput, map[string]store.CAReissueItem, error) {
	if in.ReissueID == "" {
		return store.CAReissue{}, in, nil, nil
	}
	r, err := store.LatestCAReissue(ctx, q, id)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return r, in, nil, err
	}
	if r.ID != in.ReissueID || r.State != store.ReissueRunning && r.State != store.ReissuePaused {
		return r, in, nil, conflictf("this reissue has ended")
	}
	if in.TargetCAProfileID != "" || in.KeyPolicy != "" {
		return r, in, nil, invalid("an open reissue keeps its CA and key type")
	}
	in.TargetCAProfileID, in.KeyPolicy = r.TargetCAProfileID, r.KeyPolicy
	items, err := store.CAReissueItems(ctx, q, r.ID)
	if err != nil {
		return r, in, nil, err
	}
	out := map[string]store.CAReissueItem{}
	for _, i := range items {
		if needs, err := s.reissueNeeds(ctx, q, i); err != nil {
			return r, in, nil, err
		} else if needs == reissueNeedsApproval {
			out[i.CertificateID] = i
		}
	}
	return r, in, out, nil
}

// reissueNeeds is what a waiting item needs from a person, or empty.
func (s *Service) reissueNeeds(ctx context.Context, q store.Querier, i store.CAReissueItem) (string, error) {
	if i.State != store.ReissueItemWaiting {
		return "", nil
	}
	if i.Reason != "" && i.Reason != reissueApprovalEnded {
		// An order that is under way ends by itself.
		job, err := CurrentIssueJobIn(ctx, q, i.CertificateID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return "", err
		}
		if err == nil && (job.State == engine.JobQueued || job.State == engine.JobRunning) {
			return "", nil
		}
		return reissueNeedsCertificate, nil
	}
	if i.ApprovalID == "" {
		return "", nil
	}
	if holds, err := s.Approvals.ReissueHolds(ctx, q, i.ApprovalID); err != nil || holds {
		return "", err
	}
	return reissueNeedsApproval, nil
}

func (s *Service) chosenForReissue(ctx context.Context, q store.Querier, id string, in CAReissueInput, choices []CAReissueChoice) ([]CAReissueCandidate, error) {
	_, in, approve, err := s.reissueToApprove(ctx, q, id, in)
	if err != nil {
		return nil, err
	}
	_, target, err := s.reissuePair(ctx, q, id, in)
	if err != nil {
		return nil, err
	}
	if len(choices) == 0 {
		return nil, invalid("choose at least one certificate")
	}
	if in.ReissueID == "" {
		open, err := store.LatestCAReissue(ctx, q, id)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		if open.State == store.ReissueRunning || open.State == store.ReissuePaused {
			return nil, conflictf("a reissue of this CA is already open. Open the page again to see it")
		}
	}
	var out []CAReissueCandidate
	seen := map[string]bool{}
	for _, choice := range choices {
		c, err := store.GetCertificate(ctx, q, choice.CertificateID)
		if err != nil {
			return nil, err
		}
		item, err := s.reissueCandidate(ctx, q, c, target, in.KeyPolicy, "")
		if err != nil {
			return nil, err
		}
		if seen[c.ID] || c.CAProfileID != id || c.Archived || item.Blocker != "" || item.Review != choice.Review ||
			in.ReissueID != "" && approve[c.ID].Review != choice.Review {
			return nil, conflictf("%s changed since you opened the list. Review it again", c.Name)
		}
		seen[c.ID] = true
		out = append(out, item)
	}
	return out, nil
}

// StartCAReissue stores the reissue with one approval for each production
// certificate. The scheduler places the orders. For an open reissue it gives
// the approvals that ended again, and nothing else changes.
func (a Acting) StartCAReissue(ctx context.Context, id string, in CAReissueInput, choices []CAReissueChoice) (CAReissueView, error) {
	s := a.s
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return CAReissueView{}, err
	}
	var r store.CAReissue
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := a.allowCAReissue(ctx, tx); err != nil {
			return err
		}
		if err := s.checkRestoreIn(ctx, tx); err != nil {
			return err
		}
		chosen, err := s.chosenForReissue(ctx, tx, id, in, choices)
		if err != nil {
			return err
		}
		if in.ReissueID != "" {
			r, err = s.approveReissueItems(ctx, tx, a.who.ID, id, in, chosen)
			return err
		}
		r = store.CAReissue{ID: store.NewID("rei"), CAProfileID: id, TargetCAProfileID: in.TargetCAProfileID, KeyPolicy: in.KeyPolicy,
			State: store.ReissueRunning, Run: 1, Actor: a.who.ID, Created: s.Clock.Now()}
		if r.TargetCAProfileID == "" {
			r.TargetCAProfileID = id
		}
		var items []store.CAReissueItem
		var names []string
		for _, c := range chosen {
			item := store.CAReissueItem{ID: store.NewID("rit"), CertificateID: c.CertificateID, VersionID: c.version, Review: c.Review}
			if c.Production {
				item.ApprovalID = store.NewID("apv")
				if err = s.Approvals.GrantReissue(ctx, tx, a.who.ID, item.ApprovalID, c.next, reissueItemRef(item)); err != nil {
					return err
				}
			}
			items, names = append(items, item), append(names, c.CertificateID)
		}
		if err := store.CreateCAReissue(ctx, tx, r, items); err != nil {
			return err
		}
		detail := map[string]any{"reissue": r.ID, "targetCaProfileId": r.TargetCAProfileID, "keyPolicy": r.KeyPolicy, "certificates": names}
		approval.ConfirmationDetail(ctx, detail)
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "ca_reissue.started", ObjectType: "ca_profile", ObjectID: id, Detail: detail})
	})
	if err != nil {
		return CAReissueView{}, err
	}
	view, err := s.caReissueView(ctx, r)
	if err != nil {
		return CAReissueView{}, err
	}
	return *view, nil
}

func (s *Service) approveReissueItems(ctx context.Context, tx *sql.Tx, actor, id string, in CAReissueInput, chosen []CAReissueCandidate) (store.CAReissue, error) {
	r, _, items, err := s.reissueToApprove(ctx, tx, id, in)
	if err != nil {
		return r, err
	}
	var names []string
	for _, c := range chosen {
		item := items[c.CertificateID]
		// One that still stands was given by somebody who lost the role since.
		if err := s.Approvals.WithdrawReissue(ctx, tx, actor, item.ApprovalID); err != nil {
			return r, err
		}
		grant := store.NewID("apv")
		if err := s.Approvals.GrantReissue(ctx, tx, actor, grant, c.next, reissueItemRef(item)); err != nil {
			return r, err
		}
		if err := store.ApproveCAReissueItem(ctx, tx, item.ID, grant); err != nil {
			return r, err
		}
		names = append(names, c.CertificateID)
	}
	detail := map[string]any{"reissue": r.ID, "certificates": names}
	approval.ConfirmationDetail(ctx, detail)
	return r, s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "ca_reissue.approved", ObjectType: "ca_profile", ObjectID: id, Detail: detail})
}

// reissueItemRef binds an approval to one item and to what was reviewed for it.
func reissueItemRef(i store.CAReissueItem) string { return i.ID + ":" + i.Review }

// settleReissueItem ends a waiting item without an order and withdraws its
// approval.
func (s *Service) settleReissueItem(ctx context.Context, tx *sql.Tx, i store.CAReissueItem, state, reason, actor string) error {
	if err := store.SetCAReissueItem(ctx, tx, i.ID, state, reason); err != nil || i.ApprovalID == "" {
		return err
	}
	return s.Approvals.WithdrawReissue(ctx, tx, actor, i.ApprovalID)
}

// SetCAReissueState pauses, resumes or stops a reissue. Orders already placed
// go on. After a stop the remaining certificates keep their CA and key type.
func (a Acting) SetCAReissueState(ctx context.Context, id, state string) error {
	s := a.s
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	if state == store.ReissueRunning {
		if err := s.checkRestore(ctx); err != nil {
			return err
		}
	}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := a.allowCAReissue(ctx, tx); err != nil {
			return err
		}
		r, err := store.GetCAReissue(ctx, tx, id)
		if err != nil {
			return err
		}
		from, action := r.State, map[string]string{store.ReissueRunning: "resumed", store.ReissuePaused: "paused", store.ReissueStopped: "stopped"}[state]
		switch {
		case action == "":
			return invalid("choose running, paused or stopped")
		case from == state:
			return nil // another administrator did the same
		case from != store.ReissueRunning && from != store.ReissuePaused:
			return conflictf("this reissue has ended")
		}
		if state == store.ReissueStopped {
			items, err := store.CAReissueItems(ctx, tx, id)
			if err != nil {
				return err
			}
			for _, i := range items {
				if i.State != store.ReissueItemWaiting {
					continue
				}
				if err := s.settleReissueItem(ctx, tx, i, store.ReissueItemStopped, "", a.who.ID); err != nil {
					return err
				}
			}
		}
		return s.setReissueState(ctx, tx, r, state, "", a.who.ID, a.who.ID, action)
	})
}

func (s *Service) setReissueState(ctx context.Context, tx *sql.Tx, r store.CAReissue, state, note, runs, actor, action string) error {
	if err := store.SetCAReissueState(ctx, tx, r, state, note, runs, s.Clock.Now()); err != nil {
		return err
	}
	detail := map[string]any{"reissue": r.ID}
	if note != "" {
		detail["reason"] = note
	}
	return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "ca_reissue." + action, ObjectType: "ca_profile", ObjectID: r.CAProfileID, Detail: detail})
}

// CAReissue is the open reissue of a CA or its last one, nil without any.
func (a Acting) CAReissue(ctx context.Context, caProfileID string) (*CAReissueView, error) {
	s := a.s
	if err := a.allowCAReissue(ctx, nil); err != nil {
		return nil, err
	}
	q := s.DB.SQL()
	if _, err := store.GetCAProfile(ctx, q, caProfileID); err != nil {
		return nil, err
	}
	r, err := store.LatestCAReissue(ctx, q, caProfileID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return s.caReissueView(ctx, r)
}

func (s *Service) caReissueView(ctx context.Context, r store.CAReissue) (*CAReissueView, error) {
	q := s.DB.SQL()
	target, err := store.GetCAProfile(ctx, q, r.TargetCAProfileID)
	if err != nil {
		return nil, err
	}
	out := &CAReissueView{ID: r.ID, TargetID: target.ID, TargetName: target.Name, KeyPolicy: r.KeyPolicy, State: r.State, Note: r.Note,
		StartedAt: r.Created, AtOnce: reissueOrders, Items: []CAReissueProgress{}}
	if !r.Finished.IsZero() {
		out.FinishedAt = &r.Finished
	}
	items, err := store.CAReissueItems(ctx, q, r.ID)
	if err != nil {
		return nil, err
	}
	issued := map[string]string{}
	for _, i := range items {
		c, err := store.GetCertificate(ctx, q, i.CertificateID)
		if err != nil {
			return nil, err
		}
		p := CAReissueProgress{CertificateID: c.ID, Name: store.CertificateDisplayName(c.ID, c.Name), Environment: c.Environment, State: i.State, Reason: i.Reason, JobID: i.JobID}
		if p.Needs, err = s.reissueNeeds(ctx, q, i); err != nil {
			return nil, err
		} else if p.Needs == reissueNeedsApproval {
			p.Reason = reissueApprovalEnded
		} else if p.Needs == "" && i.State == store.ReissueItemWaiting && i.Reason != "" {
			p.Reason = "Another order of this certificate has to end first."
		}
		if i.State == store.ReissueItemOrdered {
			job, err := s.Engine.Job(ctx, i.JobID)
			if err != nil {
				return nil, err
			}
			p.Reason = job.LastError
			switch job.State {
			case engine.JobSucceeded:
				// The cleanup can have removed the version of an old order.
				v, err := store.VersionOfIssueJob(ctx, q, i.JobID)
				if err != nil && !errors.Is(err, store.ErrNotFound) {
					return nil, err
				}
				latest, err := store.LatestVersion(ctx, q, c.ID)
				if err != nil && !errors.Is(err, store.ErrNotFound) {
					return nil, err
				}
				if v.ID != "" && v.ID == latest.ID {
					p.State, p.Reason, issued[c.ID] = "delivering", "", v.ID
				} else {
					p.State, p.Reason = "superseded", "Issued. A later certificate has replaced it since."
				}
			case engine.JobNeedsAttention:
				p.State = "attention"
			case engine.JobQueued, engine.JobRunning:
				p.State = "ordering"
			default:
				p.State = "failed"
			}
		}
		out.Items = append(out.Items, p)
	}
	counts, err := reports.CountBindingsByCertificate(ctx, q, issued, false, s.Adapters)
	if err != nil {
		return nil, err
	}
	for n := range out.Items {
		if p := &out.Items[n]; p.State == "delivering" {
			b := counts[p.CertificateID]
			if p.Bindings, p.Verified = b.Total, b.Verified; p.Verified == p.Bindings {
				p.State = "done"
			}
		}
	}
	return out, nil
}

// runCAReissues places the next orders of every running reissue. Each order is
// stored with the change of its certificate and with the item that asked for
// it, so a crash at any point neither loses nor repeats one.
func (s *Service) runCAReissues(ctx context.Context) error {
	open, err := store.OpenCAReissues(ctx, s.DB.SQL())
	if err != nil {
		return err
	}
	var errs []error
	for _, r := range open {
		if r.State != store.ReissueRunning {
			continue
		}
		if err := s.runCAReissue(ctx, r); err != nil {
			errs = append(errs, fmt.Errorf("reissue %s: %w", r.ID, err))
		}
	}
	return errors.Join(append(errs, s.alertCAReissues(ctx))...)
}

// alertCAReissues keeps one alert for each open reissue that needs a person. It
// closes once the reissue goes on or ends. A person who paused it knows.
func (s *Service) alertCAReissues(ctx context.Context) error {
	q := s.DB.SQL()
	reissues, err := store.OpenCAReissues(ctx, q)
	if err != nil {
		return err
	}
	open, err := store.OpenAlertMessages(ctx, q, "ca_profile", cause.CAReissueWaits)
	if err != nil {
		return err
	}
	for _, r := range reissues {
		waits := r.Note
		if r.State == store.ReissueRunning {
			if waits, err = s.reissueWaits(ctx, q, r); err != nil {
				return err
			}
		}
		if waits == "" {
			continue
		}
		ca, err := store.GetCAProfile(ctx, q, r.CAProfileID)
		if err != nil {
			return err
		}
		facts := map[string]any{"caProfile": ca.Name, "reissueState": r.State, "waits": waits}
		message := cause.Sentence(cause.Cause{Code: cause.CAReissueWaits, Evidence: facts}, false)
		if open[ca.ID] != message {
			if err := s.Audit.RaiseAlertWithEvidence(ctx, q, "ca_profile", ca.ID, cause.CAReissueWaits, message, facts); err != nil {
				return err
			}
		}
		delete(open, ca.ID)
	}
	for id := range open {
		if err := s.Audit.CloseAlert(ctx, q, "ca_profile", id, cause.CAReissueWaits); err != nil {
			return err
		}
	}
	return nil
}

// reissueWaits says what the certificates of a running reissue need.
func (s *Service) reissueWaits(ctx context.Context, q store.Querier, r store.CAReissue) (string, error) {
	items, err := store.CAReissueItems(ctx, q, r.ID)
	if err != nil {
		return "", err
	}
	n := map[string]int{}
	for _, i := range items {
		needs, err := s.reissueNeeds(ctx, q, i)
		if err != nil {
			return "", err
		}
		n[needs]++
	}
	var out []string
	for _, w := range []struct{ needs, one, many string }{
		{reissueNeedsApproval, "1 certificate needs an approval.", "%d certificates need an approval."},
		{reissueNeedsCertificate, "1 certificate cannot be ordered at the moment. Open the reissue to see why.", "%d certificates cannot be ordered at the moment. Open the reissue to see why."},
	} {
		if n[w.needs] == 1 {
			out = append(out, w.one)
		} else if n[w.needs] > 1 {
			out = append(out, fmt.Sprintf(w.many, n[w.needs]))
		}
	}
	return strings.Join(out, " "), nil
}

// sameReissueRun refuses to act for a run that was paused, stopped or resumed.
func sameReissueRun(ctx context.Context, q store.Querier, r store.CAReissue) error {
	now, err := store.GetCAReissue(ctx, q, r.ID)
	if err == nil && (now.State != store.ReissueRunning || now.Run != r.Run) {
		err = errReissueRun
	}
	return err
}

// checkReissueRun loads the target CA if this run may still place orders. stop
// is why a person has to resume it.
func (s *Service) checkReissueRun(ctx context.Context, q store.Querier, r store.CAReissue) (target store.CAProfile, stop string, err error) {
	if err := sameReissueRun(ctx, q, r); err != nil {
		return target, "", err
	}
	if err := requireGlobalAdministrator(ctx, q, r.Actor); errors.Is(err, authz.ErrRole) {
		return target, "The administrator who ran it no longer has that role. Resume it to continue under your account.", nil
	} else if err != nil {
		return target, "", err
	}
	if _, target, err = s.reissuePair(ctx, q, r.CAProfileID, CAReissueInput{TargetCAProfileID: r.TargetCAProfileID, KeyPolicy: r.KeyPolicy}); err != nil {
		stop, err = refusedFor(err)
	}
	return target, stop, err
}

func (s *Service) runCAReissue(ctx context.Context, r store.CAReissue) error {
	q := s.DB.SQL()
	// Only this run is paused or finished, not one that was resumed meanwhile.
	end := func(state, note, action string) error {
		err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
			return s.setReissueState(ctx, tx, r, state, note, r.Actor, "system", action)
		})
		if errors.Is(err, store.ErrConflict) {
			return nil
		}
		return err
	}
	items, err := store.CAReissueItems(ctx, q, r.ID)
	if err != nil {
		return err
	}
	open, waiting, failures := 0, 0, 0
	for _, i := range items {
		switch i.State {
		case store.ReissueItemWaiting:
			waiting++
		case store.ReissueItemOrdered:
			job, err := s.Engine.Job(ctx, i.JobID)
			if err != nil {
				return err
			}
			switch {
			case job.State == engine.JobQueued || job.State == engine.JobRunning:
				open++
			case job.State == engine.JobSucceeded:
				failures = 0
			case i.Run == r.Run:
				failures++
			}
		}
	}
	if waiting == 0 {
		if open > 0 {
			return nil
		}
		return end(store.ReissueFinished, "", "finished")
	}
	_, stop, err := s.checkReissueRun(ctx, q, r)
	if errors.Is(err, errReissueRun) {
		return nil
	} else if err != nil {
		return err
	}
	if stop != "" {
		return end(store.ReissuePaused, stop, "paused")
	}
	if failures >= reissueFailures {
		return end(store.ReissuePaused, fmt.Sprintf("The last %d orders failed. Check the first one before you resume.", failures), "paused")
	}
	for _, i := range items {
		full := open >= reissueOrders
		// Without a free place, only a reason that may be gone is read again.
		if i.State != store.ReissueItemWaiting || full && i.Reason == "" {
			continue
		}
		var state, reason string
		if full {
			if _, _, state, reason, err = s.checkReissueItem(ctx, q, r, i, ""); err == nil && state == store.ReissueItemOrdered {
				state = i.State
			}
		} else {
			state, reason, err = s.orderReissue(ctx, r, i)
		}
		if err == nil && state == store.ReissueItemOrdered {
			open++
		} else if err == nil && (state != i.State || reason != i.Reason) {
			err = s.noteReissueItem(ctx, r, i, state, reason)
		}
		if errors.Is(err, errReissueRun) {
			return nil // the next pass sees why
		} else if err != nil {
			return err
		}
	}
	return nil
}

// noteReissueItem stores why an item was not ordered, if the run that decided
// it still goes on.
func (s *Service) noteReissueItem(ctx context.Context, r store.CAReissue, i store.CAReissueItem, state, reason string) error {
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := sameReissueRun(ctx, tx, r); err != nil {
			return err
		}
		if state == store.ReissueItemWaiting {
			return store.SetCAReissueItem(ctx, tx, i.ID, state, reason)
		}
		return s.settleReissueItem(ctx, tx, i, state, reason, "system")
	})
}

// checkReissueItem decides about one waiting certificate from what q reads now:
// ordered means that it can be ordered exactly as it was reviewed. The scheduler
// asks it to choose, and the transaction that places the order asks it again,
// naming its job. What a person can still fix leaves the certificate waiting.
func (s *Service) checkReissueItem(ctx context.Context, q store.Querier, r store.CAReissue, i store.CAReissueItem, job string) (c store.Certificate, item CAReissueCandidate, state, reason string, err error) {
	target, stop, err := s.checkReissueRun(ctx, q, r)
	if err == nil && stop != "" {
		err = errReissueRun
	}
	if err != nil {
		return c, item, "", "", err
	}
	if now, err := store.GetCAReissueItem(ctx, q, i.ID); err != nil {
		return c, item, "", "", err
	} else if now.State != store.ReissueItemWaiting {
		return c, item, "", "", errReissueRun
	}
	if c, err = store.GetCertificate(ctx, q, i.CertificateID); err != nil {
		return c, item, "", "", err
	}
	if c.Archived || c.CAProfileID != r.CAProfileID {
		return c, item, store.ReissueItemSkipped, "The certificate was archived or changed its CA after the review.", nil
	}
	if s.Engine.Permit != nil {
		var parked *engine.Parked
		if err := s.Engine.Permit(ctx, q, r.Actor, c.ID); errors.As(err, &parked) {
			return c, item, store.ReissueItemWaiting, parked.Reason, nil
		} else if err != nil {
			return c, item, "", "", err
		}
	}
	if item, err = s.reissueCandidate(ctx, q, c, target, r.KeyPolicy, job); err != nil {
		return c, item, "", "", err
	}
	switch {
	case item.version != i.VersionID && target.ID == c.CAProfileID && (r.KeyPolicy == "" || r.KeyPolicy == c.KeyPolicy):
		return c, item, store.ReissueItemRenewed, "It was renewed after the review.", nil
	case item.version != i.VersionID:
		return c, item, store.ReissueItemSkipped, "It was renewed after the review. Start another reissue for the new certificate.", nil
	case item.Blocker != "":
		return c, item, store.ReissueItemWaiting, item.Blocker, nil
	case item.Review != i.Review:
		return c, item, store.ReissueItemSkipped, "Its settings, its bindings or the configuration of the CA changed after the review.", nil
	}
	if item.Production {
		if holds, err := s.Approvals.ReissueHolds(ctx, q, i.ApprovalID); err != nil {
			return c, item, "", "", err
		} else if !holds {
			return c, item, store.ReissueItemWaiting, reissueApprovalEnded, nil
		}
	}
	return c, item, store.ReissueItemOrdered, "", nil
}

// orderReissue places the order for one certificate or says why not.
func (s *Service) orderReissue(ctx context.Context, r store.CAReissue, i store.CAReissueItem) (state, reason string, err error) {
	_, item, state, reason, err := s.checkReissueItem(ctx, s.DB.SQL(), r, i, "")
	if err != nil || state != store.ReissueItemOrdered {
		return state, reason, err
	}
	choice := ReissueChoice{}
	if item.Production {
		choice = ReissueChoice{Delivery: approval.ReissueAfter, ApprovalID: i.ApprovalID, item: reissueItemRef(i)}
	}
	_, _, err = s.forceRenewAs(ctx, r.Actor, item.next, i.ID, choice, func(tx *sql.Tx, job string) error {
		c, item, now, why, err := s.checkReissueItem(ctx, tx, r, i, job)
		if err != nil {
			return err
		}
		if state, reason = now, why; state != store.ReissueItemOrdered {
			return errReissueItem
		}
		if err := store.OrderCAReissueItem(ctx, tx, i.ID, job, r.Run); err != nil {
			return err
		}
		if err := store.SetCertificateDefinition(ctx, tx, c, item.next); err != nil {
			return err
		}
		// Moving back to the old CA must not bring its approval back.
		if item.next.CAProfileID != c.CAProfileID {
			if err := s.Approvals.EndStanding(ctx, tx, r.Actor, c.ID); err != nil {
				return err
			}
		}
		if item.generation != "" {
			if _, err := tx.ExecContext(ctx, `UPDATE jobs SET params=json_set(params,?,?) WHERE id=?`, "$."+issuingca.ParamGeneration, item.generation, job); err != nil {
				return err
			}
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: r.Actor, Action: "certificate.reissue_ordered", ObjectType: "certificate", ObjectID: c.ID,
			Detail: map[string]any{"reissue": r.ID, "job": job, "previousCaProfileId": c.CAProfileID, "caProfileId": item.next.CAProfileID,
				"previousKeyPolicy": c.KeyPolicy, "keyPolicy": item.next.KeyPolicy}})
	})
	if err == nil || errors.Is(err, errReissueItem) {
		return state, reason, nil
	}
	if errors.Is(err, approval.ErrRequired) || errors.Is(err, authz.ErrEnvironment) {
		return i.State, err.Error(), nil
	}
	reason, err = refusedFor(err)
	return i.State, reason, err
}
