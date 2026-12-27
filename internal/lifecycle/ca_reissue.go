package lifecycle

import (
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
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
	// reissueOrders is how many orders may be open at one CA when a reissue asks
	// for a place there. Every open order takes one, also of an ordinary renewal,
	// but only the orders of reissues ask and wait for one.
	reissueOrders = 3
	// reissueFailures in a row, over all reissues, point at the CA or its
	// settings rather than at one certificate. No reissue orders more from it
	// until a person tries again.
	reissueFailures = store.ReissueHoldsAt
)

var (
	// errReissueRun ends a scheduler pass: the run it belongs to is over.
	errReissueRun = errors.New("the reissue was paused, stopped or resumed")
	// errReissueItem means that the certificate no longer matches its review.
	errReissueItem = errors.New("the certificate cannot be ordered as reviewed")
	// errReissuePlace refuses to take up an order of a reissue once more. It names
	// reissueOrders.
	errReissuePlace = errors.New("3 orders are already open at its CA. Try again when one of them has ended, or renew the certificate on its own page: that does not wait")
)

// reissueApprovalEnded is the reason of an item whose approval is gone.
const reissueApprovalEnded = "Its approval has ended."

// reissueSourceFails starts the reason of an item whose CA failed too often,
// while the certificates of other CAs go on.
const reissueSourceFails = "Orders keep failing at "

// What an item needs from a person.
const (
	reissueNeedsApproval    = "approval"
	reissueNeedsCertificate = "certificate"
	reissueNeedsSource      = "source"
	reissueNeedsDelivery    = "delivery"
)

// The certificates of a reissue are those of one CA, or a selection from any CA:
// then the ID of the CA is empty in every function here, and what is refused for
// the CA of one certificate prevents only that one.

// CAReissueInput chooses what issues the new certificates. An empty target is
// the own CA, an empty key policy keeps the key type of each certificate.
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
	// Systems says when each system in the list takes a certificate, Limits what
	// is known of the limits of each CA.
	Systems map[string]CAReissueSystem  `json:"systems"`
	Limits  map[string]*CAReissueLimits `json:"limits"`
}

type CAReissueCandidate struct {
	CertificateID string     `json:"certificateId"`
	Name          string     `json:"name"`
	Names         []string   `json:"names"`
	Environment   string     `json:"environment"`
	KeyPolicy     string     `json:"keyPolicy"`
	CAName        string     `json:"caName"`
	TargetID      string     `json:"targetCaProfileId"`
	NotAfter      *time.Time `json:"notAfter"`
	// Revocation is what became of the request to revoke it: revoked, unknown if
	// the CA did not confirm it, refused if the CA did not get or accept it, or
	// empty without one.
	Revocation string                   `json:"revocation"`
	Limit      CAReissueLimit           `json:"limit"`
	Targets    []approval.ReissueTarget `json:"targets"`
	// Production says that the start has to approve this certificate.
	Production bool `json:"production"`
	// Blocker is why it cannot be reissued. Notes are what else changes.
	Blocker string   `json:"blocker"`
	Notes   []string `json:"notes"`
	// RenewalApproval says when later renewals at the same CA follow an older
	// standing approval with different limits.
	RenewalApproval string `json:"renewalApproval,omitempty"`
	Review          string `json:"review"`

	// version is the ID of the version that is replaced.
	version string
	next    store.Certificate
	// generation is the one of a VERNIMP CA that the review covers.
	generation string
}

// CAReissueHead is a reissue without its certificates. The CA is empty for a
// selection, the target if each certificate stays at its own CA.
type CAReissueHead struct {
	ID         string     `json:"id"`
	CAID       string     `json:"caProfileId"`
	CAName     string     `json:"caName"`
	TargetID   string     `json:"targetCaProfileId"`
	TargetName string     `json:"targetName"`
	KeyPolicy  string     `json:"keyPolicy"`
	State      string     `json:"state"`
	Note       string     `json:"note"`
	StartedAt  time.Time  `json:"startedAt"`
	FinishedAt *time.Time `json:"finishedAt"`
}

type CAReissueView struct {
	CAReissueHead
	Counts CAReissueCounts     `json:"counts"`
	AtOnce int                 `json:"atOnce"`
	Items  []CAReissueProgress `json:"items"`
}

type CAReissueProgress struct {
	CertificateID string `json:"certificateId"`
	Name          string `json:"name"`
	Environment   string `json:"environment"`
	// CAName is the CA of the certificate now.
	CAName string `json:"caName"`
	// State is waiting, ordering, attention, failed, delivering, done,
	// superseded, renewed, skipped or stopped.
	State string `json:"state"`
	// Group is needs, running, waiting, done or left: what CAReissueCounts counts.
	Group  string `json:"group"`
	Reason string `json:"reason"`
	// Needs says what a certificate needs from a person: approval, certificate
	// (a change of the certificate), source (its CA refuses orders), delivery, or
	// nothing.
	Needs    string `json:"needs"`
	JobID    string `json:"jobId"`
	Bindings int    `json:"bindings"`
	Verified int    `json:"verifiedBindings"`
	// OpensAt is when it goes on by itself. For a delivery, the last system that
	// waits for its time may take the certificate then. For a certificate that
	// waits for its order, the rate limit of the CA ends.
	OpensAt *time.Time `json:"opensAt"`
	// Old is the certificate to replace, nil until it is replaced or its
	// revocation was requested.
	Old *CAReissueOld `json:"old"`
}

// CAReissueOld is what is recorded about a replaced certificate. It says nothing
// about where the certificate is still in use.
type CAReissueOld struct {
	VersionID string `json:"versionId"`
	// State is valid, revoked, unknown, rejected, not_sent, ended or deleted.
	State    string     `json:"state"`
	NotAfter *time.Time `json:"notAfter"`
	// Revocable: it is valid and VERNIMP can revoke it.
	Revocable bool `json:"revocable"`
	// UnpublishedCAID is the VERNIMP CA whose published revocation list does not
	// have it yet.
	UnpublishedCAID string `json:"unpublishedCaId"`
}

func reissueOld(v store.ReplacedVersion, now time.Time) *CAReissueOld {
	if v.NotAfter.IsZero() {
		return &CAReissueOld{VersionID: v.ID, State: "deleted"}
	}
	out, ended := &CAReissueOld{VersionID: v.ID, State: v.Revocation, NotAfter: &v.NotAfter}, !now.Before(v.NotAfter)
	switch {
	case v.Revocation == "revoked" && !ended:
		out.UnpublishedCAID = v.UnpublishedCAID
	case v.Revocation == "revoked":
	case ended:
		// Whatever a CA answered, nothing is left to revoke.
		out.State = "ended"
	case v.Revocation == "":
		out.State, out.Revocable = "valid", v.Revocable
	}
	return out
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

// checkReissueScope refuses a CA or a target that nothing can be ordered with.
func (s *Service) checkReissueScope(ctx context.Context, q store.Querier, id string, in CAReissueInput) error {
	if id == "" {
		id = in.TargetCAProfileID
	}
	if id == "" {
		return nil
	}
	_, _, err := s.reissuePair(ctx, q, id, in)
	if errors.Is(err, store.ErrNotFound) && id == in.TargetCAProfileID {
		return invalid("unknown CA profile")
	}
	return err
}

// reissueTargets finds the target for the CA of a certificate, and why that one
// cannot issue for it. Each pair is read once.
type reissueTargets struct {
	s     *Service
	in    CAReissueInput
	known map[string]reissueTarget
}

type reissueTarget struct {
	source, ca store.CAProfile
	refusal    error
}

func (t *reissueTargets) of(ctx context.Context, q store.Querier, caID string) (reissueTarget, error) {
	if out, ok := t.known[caID]; ok {
		return out, nil
	}
	var out reissueTarget
	var err error
	out.source, out.ca, err = t.s.reissuePair(ctx, q, caID, t.in)
	if errors.Is(err, ErrInvalid) || errors.Is(err, ErrConflict) {
		out.refusal, err = err, nil
	}
	if err == nil {
		if t.known == nil {
			t.known = map[string]reissueTarget{}
		}
		t.known[caID] = out
	}
	return out, err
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
	if err == nil {
		err = s.checkIssuerNames(ctx, q, target, next)
	}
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
			return strings.ToUpper(text[:1]) + strings.TrimSuffix(text[1:], ".") + ".", nil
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
// so a later change of any of them is noticed. reissue is the one that already
// has the certificate, job the order being placed; both are empty before.
func (s *Service) reissueCandidate(ctx context.Context, q store.Querier, c store.Certificate, to reissueTarget, key, reissue, job string) (CAReissueCandidate, error) {
	target := to.ca
	out := CAReissueCandidate{CertificateID: c.ID, Name: c.Name, Names: c.Names, Environment: c.Environment, KeyPolicy: c.KeyPolicy,
		CAName: to.source.Name, TargetID: target.ID, Limit: CAReissueLimit{Domains: []string{}}, Notes: []string{}, next: c}
	v, err := store.LatestVersion(ctx, q, c.ID)
	issued := err == nil
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return out, err
	}
	if issued {
		out.NotAfter, out.version = &v.NotAfter, v.ID
		if out.Revocation, err = reissueRevocation(ctx, q, v.Fingerprint); err != nil {
			return out, err
		}
	}
	blocked := func() error {
		source, err := acmeserver.CertificateSource(ctx, q, c.ID)
		if err != nil {
			return err
		}
		if source.Source != "" {
			return invalid("the key is held by the device or client that requested it. Request the new certificate there")
		}
		if custody, err := store.CertificateKeyCustody(ctx, q, c.ID); err != nil {
			return err
		} else if custody.ConnectionID != "" {
			return invalid("its private key is made on the computer that uses it. Add a new certificate with the other CA")
		} else if custody.Elsewhere {
			return invalid("it was signed from a CSR and VERNIMP does not hold its key. Submit a new CSR")
		}
		if to.refusal != nil {
			return to.refusal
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
		if reissue == "" && out.next.KeyPolicy != c.KeyPolicy {
			if err := s.checkBoundKeys(ctx, q, out.next); err != nil {
				return err
			}
		}
		if waits, err := store.WaitsInCAReissue(ctx, q, c.ID, reissue); err != nil {
			return err
		} else if waits {
			return conflictf("it already waits in another replacement. Stop that one first")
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
	if to.refusal != nil {
		return out, nil // nothing to review: this CA may have no settings to issue with
	}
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
	policy, err := store.CurrentIssuingCAPolicy(ctx, q, target.ID)
	if err != nil {
		return out, err
	}
	if out.Blocker == "" && c.CAProfileID == target.ID && target.Source == store.CASourceVernimp && out.Production {
		if out.RenewalApproval, err = s.reissueRenewalApproval(ctx, q, out.next, policy.ID); err != nil {
			return out, err
		}
	}
	out.Review = reviewUnder(fmt.Sprintf("%x", sha256.Sum256([]byte(store.JSONString([]any{out.version, c.CAProfileID, c.KeyPolicy, c.OwnerTeamID, c.Identity,
		plan.Scope, plan.Targets, plan.Production, config})))), policy.ID)
	return out, nil
}

// reissueRenewalApproval says when later unattended renewals at the same
// VERNIMP CA follow an older standing approval with different limits.
func (s *Service) reissueRenewalApproval(ctx context.Context, q store.Querier, c store.Certificate, policyID string) (string, error) {
	grants, err := s.Approvals.StandingFor(ctx, q, c.ID)
	if err != nil {
		return "", err
	}
	var renewal []approval.Approval
	for _, g := range grants {
		if slices.Contains(g.Actions, approval.ActionRenew) {
			if g.CAPolicy == policyID {
				return "", nil
			}
			renewal = append(renewal, g)
		}
	}
	if len(renewal) == 0 {
		return "", nil
	}
	outlook, err := s.IssuingCA.Outlook(ctx, q, c.CAProfileID)
	if err != nil {
		return "", err
	}
	current, err := s.IssuingCA.LeafPolicy(ctx, q, c.CAProfileID)
	if err != nil {
		return "", err
	}
	order, err := issuingca.OrderOf(ctx, q, c, nil)
	if err != nil {
		return "", refusedAlready(err)
	}
	replaced, err := outlook.Sign(ctx, q, current, "", order)
	var refusal *issuingca.Refusal
	if errors.As(err, &refusal) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	repUses, repKeys := replaced.Uses()
	repDays := wholeDays(replaced)
	var limited *issuingca.Leaf
	var refused bool
	for _, g := range renewal {
		leaf, err := outlook.Sign(ctx, q, current, g.CAPolicy, order)
		if errors.As(err, &refusal) {
			refused = refused || refusal.Approval
			continue
		}
		if err != nil {
			return "", err
		}
		uses, keys := leaf.Uses()
		if slices.Equal(repUses, uses) && slices.Equal(repKeys, keys) && repDays == wholeDays(leaf) {
			return "", nil
		}
		if limited == nil {
			copy := leaf
			limited = &copy
		}
	}
	if limited != nil {
		uses, keys := limited.Uses()
		parts := []string{strings.Join(uses, " and "), countOf(wholeDays(*limited), "day", "days")}
		if !slices.Equal(repKeys, keys) {
			parts = append(parts, strings.Join(keys, " and "))
		}
		return fmt.Sprintf("Later renewals follow its older approval: %s.", strings.Join(parts, ", ")), nil
	}
	if refused {
		return "Later renewals wait for a new approval because the older one does not cover these limits.", nil
	}
	return "", nil
}

// The review of a certificate also names the version of the policy of its
// VERNIMP CA. A person approves what they saw, so a start has to repeat all of
// it. The order comes later, under the version that was approved.
func reviewUnder(digest, policy string) string {
	if policy == "" {
		return digest
	}
	return digest + "." + policy
}

func reviewedPolicy(review string) string {
	_, policy, _ := strings.Cut(review, ".")
	return policy
}

// sameReview leaves the policy out.
func sameReview(a, b string) bool {
	a, _, _ = strings.Cut(a, ".")
	b, _, _ = strings.Cut(b, ".")
	return a == b
}

// ReviewCAReissue lists every certificate of a CA, or of all, with what a
// reissue would do to it and what prevents it. only limits the list to these
// certificates: an empty selection is none, nil is all. It changes nothing.
func (a Acting) ReviewCAReissue(ctx context.Context, id string, in CAReissueInput, only []string) (CAReissueReview, error) {
	s := a.s
	out := CAReissueReview{Items: []CAReissueCandidate{}, Systems: map[string]CAReissueSystem{}, Limits: map[string]*CAReissueLimits{}}
	if err := a.allowCAReissue(ctx, nil); err != nil {
		return out, err
	}
	q := s.DB.SQL()
	_, in, approve, err := s.reissueToApprove(ctx, q, id, in)
	if err != nil {
		return out, err
	}
	if err := s.checkReissueScope(ctx, q, id, in); err != nil {
		return out, err
	}
	certs, err := store.ListCertificates(ctx, q)
	if err != nil {
		return out, err
	}
	wanted := map[string]bool{}
	for _, c := range only {
		wanted[c] = true
	}
	targets, timing := reissueTargets{s: s, in: in}, reissueTiming{s: s, out: &out}
	for _, c := range certs {
		if c.Archived || id != "" && c.CAProfileID != id || in.ReissueID != "" && approve[c.ID].ID == "" || only != nil && !wanted[c.ID] {
			continue
		}
		target, err := targets.of(ctx, q, c.CAProfileID)
		if err != nil {
			return out, err
		}
		item, err := s.reissueCandidate(ctx, q, c, target, in.KeyPolicy, in.ReissueID, "")
		if err != nil {
			return out, err
		}
		if err := timing.add(ctx, q, &item, target.ca); err != nil {
			return out, err
		}
		out.Items = append(out.Items, item)
	}
	slices.SortStableFunc(out.Items, soonestRisk)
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
	r, err := store.GetCAReissue(ctx, q, in.ReissueID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return r, in, nil, err
	}
	if r.CAProfileID != id || r.State != store.ReissueRunning && r.State != store.ReissuePaused {
		return r, in, nil, conflictf("this reissue has ended")
	}
	if in.TargetCAProfileID != "" || in.KeyPolicy != "" {
		return r, in, nil, invalid("an open reissue keeps its CA and key type")
	}
	in = reissueInput(r)
	items, err := store.CAReissueItems(ctx, q, r.ID)
	if err != nil {
		return r, in, nil, err
	}
	needs, err := s.reissueNeeds(ctx, q, items)
	if err != nil {
		return r, in, nil, err
	}
	out := map[string]store.CAReissueItem{}
	for _, i := range items {
		if needs[i.ID] == reissueNeedsApproval {
			out[i.CertificateID] = i
		}
	}
	return r, in, out, nil
}

// reissueNeeds is what waiting items need from a person, by their ID. The others
// have no entry.
func (s *Service) reissueNeeds(ctx context.Context, q store.Querier, items []store.CAReissueItem) (map[string]string, error) {
	out := map[string]string{}
	var approvals []string
	reasons := false
	for _, i := range items {
		if i.State == store.ReissueItemWaiting {
			reasons = reasons || i.Reason != ""
			if i.ApprovalID != "" {
				approvals = append(approvals, i.ApprovalID)
			}
		}
	}
	var ordered, holds map[string]bool
	var err error
	if reasons {
		if ordered, err = store.CertificatesOnOrder(ctx, q); err != nil {
			return nil, err
		}
	}
	if len(approvals) != 0 {
		if holds, err = s.Approvals.ReissuesHold(ctx, q, approvals); err != nil {
			return nil, err
		}
	}
	for _, i := range items {
		switch {
		case i.State != store.ReissueItemWaiting:
		case strings.HasPrefix(i.Reason, reissueSourceFails):
			out[i.ID] = reissueNeedsSource
		case i.Reason == approval.OtherLimits:
			out[i.ID] = reissueNeedsApproval
		case i.Reason != "" && i.Reason != reissueApprovalEnded:
			// An order that is under way ends by itself.
			if !ordered[i.CertificateID] {
				out[i.ID] = reissueNeedsCertificate
			}
		case i.ApprovalID != "" && !holds[i.ApprovalID]:
			out[i.ID] = reissueNeedsApproval
		}
	}
	return out, nil
}

func (s *Service) chosenForReissue(ctx context.Context, q store.Querier, id string, in CAReissueInput, choices []CAReissueChoice) ([]CAReissueCandidate, error) {
	_, in, approve, err := s.reissueToApprove(ctx, q, id, in)
	if err != nil {
		return nil, err
	}
	if err := s.checkReissueScope(ctx, q, id, in); err != nil {
		return nil, err
	}
	if in.ReissueID == "" && id != "" {
		open, err := store.LatestCAReissue(ctx, q, id)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		if open.State == store.ReissueRunning || open.State == store.ReissuePaused {
			return nil, conflictf("a reissue of this CA is already open. Open the page again to see it")
		}
	}
	if len(choices) == 0 {
		return nil, invalid("choose at least one certificate")
	}
	var out []CAReissueCandidate
	seen := map[string]bool{}
	targets := reissueTargets{s: s, in: in}
	for _, choice := range choices {
		c, err := store.GetCertificate(ctx, q, choice.CertificateID)
		if err != nil {
			return nil, err
		}
		target, err := targets.of(ctx, q, c.CAProfileID)
		if err != nil {
			return nil, err
		}
		item, err := s.reissueCandidate(ctx, q, c, target, in.KeyPolicy, in.ReissueID, "")
		if err != nil {
			return nil, err
		}
		if seen[c.ID] || id != "" && c.CAProfileID != id || c.Archived || item.Blocker != "" || item.Review != choice.Review ||
			in.ReissueID != "" && !sameReview(approve[c.ID].Review, choice.Review) {
			return nil, conflictf("%s changed since you opened the list. Review it again", c.Name)
		}
		seen[c.ID] = true
		out = append(out, item)
	}
	slices.SortStableFunc(out, soonestRisk)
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
				if err = s.Approvals.GrantReissue(ctx, tx, a.who.ID, item.ApprovalID, c.next, reissueItemRef(item), reviewedPolicy(c.Review)); err != nil {
					return err
				}
			}
			items, names = append(items, item), append(names, c.CertificateID)
		}
		// What failed in replacements that are over says nothing about this one.
		if open, err := store.OpenCAReissues(ctx, tx); err != nil {
			return err
		} else if len(open) == 0 {
			if err := store.ForgiveReissueFailures(ctx, tx, ""); err != nil {
				return err
			}
		}
		if err := store.CreateCAReissue(ctx, tx, r, items); err != nil {
			return err
		}
		detail := map[string]any{"reissue": r.ID, "targetCaProfileId": r.TargetCAProfileID, "keyPolicy": r.KeyPolicy, "certificates": names}
		approval.ConfirmationDetail(ctx, detail)
		typ, object := reissueObject(r)
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "ca_reissue.started", ObjectType: typ, ObjectID: object, Detail: detail})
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
		if err := s.Approvals.GrantReissue(ctx, tx, actor, grant, c.next, reissueItemRef(item), reviewedPolicy(c.Review)); err != nil {
			return r, err
		}
		if err := store.ApproveCAReissueItem(ctx, tx, item.ID, grant); err != nil {
			return r, err
		}
		names = append(names, c.CertificateID)
	}
	detail := map[string]any{"reissue": r.ID, "certificates": names}
	approval.ConfirmationDetail(ctx, detail)
	typ, object := reissueObject(r)
	return r, s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "ca_reissue.approved", ObjectType: typ, ObjectID: object, Detail: detail})
}

// reissueObject is what the history and the alert of a reissue are about: its CA,
// or the reissue itself for a selection.
func reissueObject(r store.CAReissue) (typ, id string) {
	if r.CAProfileID == "" {
		return "ca_reissue", r.ID
	}
	return "ca_profile", r.CAProfileID
}

func reissueInput(r store.CAReissue) CAReissueInput {
	return CAReissueInput{ReissueID: r.ID, TargetCAProfileID: r.TargetCAProfileID, KeyPolicy: r.KeyPolicy}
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
		items, err := store.CAReissueItems(ctx, tx, id)
		if err != nil {
			return err
		}
		switch {
		case action == "":
			return invalid("choose running, paused or stopped")
		case from == state:
			return nil // another administrator did the same
		case from != store.ReissueRunning && from != store.ReissuePaused:
			return conflictf("this reissue has ended")
		}
		if state == store.ReissueStopped {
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

// RetryCAReissue lets every reissue order again at the CAs that this one waits
// for because their orders kept failing. Whoever does it runs this one from
// then on.
func (a Acting) RetryCAReissue(ctx context.Context, id string) error {
	s := a.s
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	if err := s.checkRestore(ctx); err != nil {
		return err
	}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := a.allowCAReissue(ctx, tx); err != nil {
			return err
		}
		r, err := store.GetCAReissue(ctx, tx, id)
		if err != nil {
			return err
		}
		if r.State != store.ReissueRunning {
			return conflictf("this reissue is not running")
		}
		items, err := store.CAReissueItems(ctx, tx, id)
		if err != nil {
			return err
		}
		cas, err := store.CAReissueCAs(ctx, tx, id)
		if err != nil {
			return err
		}
		var tried []string
		for _, i := range items {
			if i.State != store.ReissueItemWaiting || !strings.HasPrefix(i.Reason, reissueSourceFails) {
				continue
			}
			if err := store.SetCAReissueItem(ctx, tx, i.ID, i.State, ""); err != nil {
				return err
			}
			if ca := cmp.Or(r.TargetCAProfileID, cas[i.CertificateID]); !slices.Contains(tried, ca) {
				tried = append(tried, ca)
				if err := store.ForgiveReissueFailures(ctx, tx, ca); err != nil {
					return err
				}
			}
		}
		if len(tried) == 0 {
			return nil // another administrator did the same
		}
		return s.setReissueState(ctx, tx, r, r.State, "", a.who.ID, a.who.ID, "resumed", tried...)
	})
}

// setReissueState records the change. tried are the CAs whose orders failed and
// that are tried again.
func (s *Service) setReissueState(ctx context.Context, tx *sql.Tx, r store.CAReissue, state, note, runs, actor, action string, tried ...string) error {
	if err := store.SetCAReissueState(ctx, tx, r, state, note, runs, s.Clock.Now()); err != nil {
		return err
	}
	detail := map[string]any{"reissue": r.ID}
	if note != "" {
		detail["reason"] = note
	}
	if len(tried) != 0 {
		detail["caProfileIds"] = tried
	}
	typ, object := reissueObject(r)
	return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "ca_reissue." + action, ObjectType: typ, ObjectID: object, Detail: detail})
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
	head, err := reissueHead(ctx, q, r)
	if err != nil {
		return nil, err
	}
	progress, err := s.reissueProgress(ctx, q, r)
	if err != nil {
		return nil, err
	}
	replaced, err := store.ReplacedVersions(ctx, q, r.ID)
	if err != nil {
		return nil, err
	}
	for n := range progress {
		p := &progress[n]
		// A revocation on record stays visible, also while a later version is on its way.
		if v, ok := replaced[p.CertificateID]; ok && (p.Group == "done" || v.Revocation != "") {
			p.Old = reissueOld(v, s.Clock.Now())
		}
	}
	return &CAReissueView{CAReissueHead: head, Counts: countReissue(progress), AtOnce: reissueOrders, Items: progress}, nil
}

func reissueHead(ctx context.Context, q store.Querier, r store.CAReissue) (CAReissueHead, error) {
	out := CAReissueHead{ID: r.ID, CAID: r.CAProfileID, TargetID: r.TargetCAProfileID, KeyPolicy: r.KeyPolicy, State: r.State, Note: r.Note, StartedAt: r.Created}
	if !r.Finished.IsZero() {
		out.FinishedAt = &r.Finished
	}
	for id, name := range map[string]*string{r.CAProfileID: &out.CAName, r.TargetCAProfileID: &out.TargetName} {
		if id == "" {
			continue
		}
		ca, err := store.GetCAProfile(ctx, q, id)
		if err != nil {
			return out, err
		}
		*name = ca.Name
	}
	if r.CAProfileID == r.TargetCAProfileID {
		out.CAName = out.TargetName
	}
	return out, nil
}

// reissueProgress follows each item to its order and its deliveries. It asks
// once for all of them, whatever their number.
func (s *Service) reissueProgress(ctx context.Context, q store.Querier, r store.CAReissue) ([]CAReissueProgress, error) {
	items, err := store.CAReissueItems(ctx, q, r.ID)
	if err != nil {
		return nil, err
	}
	standings, err := store.CAReissueStandings(ctx, q, r.ID)
	if err != nil {
		return nil, err
	}
	needs, err := s.reissueNeeds(ctx, q, items)
	if err != nil {
		return nil, err
	}
	pauses := map[string]*time.Time{}
	// newest is the version whose delivery counts for a certificate.
	out, newest := []CAReissueProgress{}, map[string]string{}
	for _, i := range items {
		now := standings[i.ID]
		p := CAReissueProgress{CertificateID: i.CertificateID, Name: store.CertificateDisplayName(i.CertificateID, now.Name), Environment: now.Environment, CAName: now.CAName,
			State: i.State, Reason: i.Reason, JobID: i.JobID, Needs: needs[i.ID]}
		if p.Needs == reissueNeedsApproval {
			p.Reason = reissueApprovalEnded
		} else if p.Needs == "" && i.State == store.ReissueItemWaiting {
			if i.Reason != "" {
				p.Reason = "Another order of this certificate has to end first."
			}
			if p.OpensAt, err = s.reissuePause(ctx, q, cmp.Or(r.TargetCAProfileID, now.CAProfileID), pauses); err != nil {
				return nil, err
			}
		}
		if i.State == store.ReissueItemOrdered {
			p.Reason = now.JobError
			switch now.JobState {
			case engine.JobSucceeded:
				// The cleanup can have removed the version of an old order.
				if now.IssuedVersionID != "" && now.IssuedVersionID == now.LatestVersionID {
					p.State, p.Reason = "delivering", ""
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
		if p.State == "delivering" || p.State == "superseded" || p.State == store.ReissueItemRenewed {
			newest[p.CertificateID] = now.LatestVersionID
		}
		out = append(out, p)
	}
	counts, err := reports.CountBindingsByCertificate(ctx, q, newest, false, s.Adapters)
	if err != nil {
		return nil, err
	}
	unstarted, err := store.UnstartedDeliveries(ctx, q, newest)
	if err != nil {
		return nil, err
	}
	systems := map[string]store.Consumer{}
	scheduleOf := Schedules(ctx, q)
	if len(unstarted) != 0 {
		all, err := store.ListConsumers(ctx, q)
		if err != nil {
			return nil, err
		}
		for _, c := range all {
			systems[c.ID] = c
		}
	}
	for n := range out {
		p := &out[n]
		if version := newest[p.CertificateID]; version != "" {
			if err := s.reissueDelivery(p, version, counts[p.CertificateID].BindingCounts, unstarted[p.CertificateID], systems, scheduleOf); err != nil {
				return nil, err
			}
		}
		p.Group = reissueGroup(*p)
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
	type object struct{ typ, id string }
	open := map[object]string{}
	for _, typ := range []string{"ca_profile", "ca_reissue"} {
		messages, err := store.OpenAlertMessages(ctx, q, typ, cause.CAReissueWaits)
		if err != nil {
			return err
		}
		for id, message := range messages {
			open[object{typ, id}] = message
		}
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
		facts := map[string]any{"reissueState": r.State, "waits": waits}
		if r.CAProfileID != "" {
			ca, err := store.GetCAProfile(ctx, q, r.CAProfileID)
			if err != nil {
				return err
			}
			facts["caProfile"] = ca.Name
		}
		typ, id := reissueObject(r)
		message := cause.Sentence(cause.Cause{Code: cause.CAReissueWaits, Evidence: facts}, false)
		if open[object{typ, id}] != message {
			if err := s.Audit.RaiseAlertWithEvidence(ctx, q, typ, id, cause.CAReissueWaits, message, facts); err != nil {
				return err
			}
		}
		delete(open, object{typ, id})
	}
	for o := range open {
		if err := s.Audit.CloseAlert(ctx, q, o.typ, o.id, cause.CAReissueWaits); err != nil {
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
	needs, err := s.reissueNeeds(ctx, q, items)
	if err != nil {
		return "", err
	}
	n := map[string]int{}
	for _, what := range needs {
		n[what]++
	}
	var out []string
	for _, w := range []struct{ needs, one, many string }{
		{reissueNeedsApproval, "1 certificate needs an approval.", "%d certificates need an approval."},
		{reissueNeedsCertificate, "1 certificate cannot be ordered at the moment. Open the replacement to see why.", "%d certificates cannot be ordered at the moment. Open the replacement to see why."},
		{reissueNeedsSource, "1 certificate waits because orders keep failing at its CA.", "%d certificates wait because orders keep failing at their CA."},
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

// checkReissueRun says whether this run may still place orders. stop is why a
// person has to resume it.
func (s *Service) checkReissueRun(ctx context.Context, q store.Querier, r store.CAReissue) (stop string, err error) {
	if err := sameReissueRun(ctx, q, r); err != nil {
		return "", err
	}
	if err := requireGlobalAdministrator(ctx, q, r.Actor); errors.Is(err, authz.ErrRole) {
		return "The administrator who ran it no longer has that role. Resume it to continue under your account.", nil
	} else if err != nil {
		return "", err
	}
	if err = s.checkReissueScope(ctx, q, r.CAProfileID, reissueInput(r)); err != nil {
		stop, err = refusedFor(err)
	}
	return stop, err
}

// caPause is the end of the rate limit of an ACME directory, or the zero time.
// It holds at every profile of that directory, however its URL is spelled, and
// is read under the keys of the orders (acme.DirectoryPauseKeys).
func (s *Service) caPause(ctx context.Context, q store.Querier, ca store.CAProfile) (time.Time, error) {
	var end time.Time
	if ca.DirectoryURL == "" {
		return end, nil
	}
	for _, key := range acme.DirectoryPauseKeys(ca.DirectoryURL) {
		at, err := s.Engine.PausedUntilIn(ctx, q, key)
		if err != nil {
			return end, err
		}
		if at.After(end) {
			end = at
		}
	}
	return end, nil
}

// reissuePause is caPause for a page, nil without one. Each CA is read once.
func (s *Service) reissuePause(ctx context.Context, q store.Querier, caProfileID string, known map[string]*time.Time) (*time.Time, error) {
	if at, ok := known[caProfileID]; ok {
		return at, nil
	}
	ca, err := store.GetCAProfile(ctx, q, caProfileID)
	if err != nil {
		return nil, err
	}
	at, err := s.caPause(ctx, q, ca)
	if err != nil {
		return nil, err
	}
	known[caProfileID] = nil
	if !at.IsZero() {
		known[caProfileID] = &at
	}
	return known[caProfileID], nil
}

// reissueRoom is how many further orders of reissues a CA may get now. held says
// why it gets none before a person tries again. The scheduler asks to choose, and
// the transaction that places an order asks once more, without its own job.
func (s *Service) reissueRoom(ctx context.Context, q store.Querier, caProfileID, job string) (room int, held string, err error) {
	ca, err := store.GetCAProfile(ctx, q, caProfileID)
	if err != nil {
		return 0, "", err
	}
	if failures, err := store.ReissueFailures(ctx, q, ca.ID); err != nil {
		return 0, "", err
	} else if failures >= reissueFailures {
		return 0, fmt.Sprintf("%s%s: %d failed in a row. Check one of them under Jobs, then try again.", reissueSourceFails, ca.Name, reissueFailures), nil
	}
	if pause, err := s.caPause(ctx, q, ca); err != nil || !pause.IsZero() {
		return 0, "", err
	}
	open, err := store.OpenOrders(ctx, q, ca.ID, job)
	return max(0, reissueOrders-open), "", err
}

// takeReissuePlace refuses to take up the stopped order of a reissue while no
// place is free. The order of a single certificate asks for none, and neither
// does closing an order: only what queues the order again calls this.
func takeReissuePlace(ctx context.Context, tx *sql.Tx, job engine.Job) error {
	ca, err := store.ReissueOrderCA(ctx, tx, job.ID)
	if err != nil || ca == "" {
		return err
	}
	open, err := store.OpenOrders(ctx, tx, ca, job.ID)
	if err == nil && open >= reissueOrders {
		err = fmt.Errorf("%w: %w", ErrConflict, errReissuePlace)
	}
	return err
}

// runCAReissue places the next orders of one reissue.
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
	cas, err := store.CAReissueCAs(ctx, q, r.ID)
	if err != nil {
		return err
	}
	// issuer is the CA that gets the order of a waiting item.
	issuer := func(i store.CAReissueItem) string { return cmp.Or(r.TargetCAProfileID, cas[i.CertificateID]) }
	open, waiting := 0, map[string]bool{}
	for _, i := range items {
		switch i.State {
		case store.ReissueItemWaiting:
			waiting[issuer(i)] = true
		case store.ReissueItemOrdered:
			job, err := s.Engine.Job(ctx, i.JobID)
			if err != nil {
				return err
			}
			if job.State == engine.JobQueued || job.State == engine.JobRunning {
				open++
			}
		}
	}
	if len(waiting) == 0 {
		if open > 0 {
			return nil
		}
		return end(store.ReissueFinished, "", "finished")
	}
	stop, err := s.checkReissueRun(ctx, q, r)
	if errors.Is(err, errReissueRun) {
		return nil
	} else if err != nil {
		return err
	}
	if stop != "" {
		return end(store.ReissuePaused, stop, "paused")
	}
	// A CA that fails holds up its own certificates, in every reissue.
	room, held := map[string]int{}, map[string]string{}
	for ca := range waiting {
		if room[ca], held[ca], err = s.reissueRoom(ctx, q, ca, ""); err != nil {
			return err
		}
	}
	for _, i := range items {
		ca := issuer(i)
		full := room[ca] == 0
		if why := held[ca]; why != "" && i.State == store.ReissueItemWaiting {
			if i.Reason == why {
				continue
			}
			if err := s.noteReissueItem(ctx, r, i, i.State, why); errors.Is(err, errReissueRun) {
				return nil
			} else if err != nil {
				return err
			}
			continue
		}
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
			room[ca]--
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
	stop, err := s.checkReissueRun(ctx, q, r)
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
	if c.Archived || r.CAProfileID != "" && c.CAProfileID != r.CAProfileID {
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
	targets := reissueTargets{s: s, in: reissueInput(r)}
	to, err := targets.of(ctx, q, c.CAProfileID)
	if err != nil {
		return c, item, "", "", err
	}
	target := to.ca
	if item, err = s.reissueCandidate(ctx, q, c, to, r.KeyPolicy, r.ID, job); err != nil {
		return c, item, "", "", err
	}
	switch {
	case item.version != i.VersionID && target.ID == c.CAProfileID && (r.KeyPolicy == "" || r.KeyPolicy == c.KeyPolicy):
		return c, item, store.ReissueItemRenewed, "It was renewed after the review.", nil
	case item.version != i.VersionID:
		return c, item, store.ReissueItemSkipped, "It was renewed after the review. Start another reissue for the new certificate.", nil
	case item.Blocker != "":
		return c, item, store.ReissueItemWaiting, item.Blocker, nil
	case !sameReview(item.Review, i.Review):
		return c, item, store.ReissueItemSkipped, "Its settings, its places or the configuration of the CA changed after the review.", nil
	}
	if item.Production {
		holds, allows, err := s.Approvals.ReissueHolds(ctx, q, i.ApprovalID, item.next)
		if err != nil {
			return c, item, "", "", err
		}
		if !holds {
			return c, item, store.ReissueItemWaiting, reissueApprovalEnded, nil
		}
		if !allows {
			return c, item, store.ReissueItemWaiting, approval.OtherLimits, nil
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
	choice := ReissueChoice{yields: true}
	if item.Production {
		choice = ReissueChoice{yields: true, Delivery: approval.ReissueAfter, ApprovalID: i.ApprovalID, item: reissueItemRef(i)}
	}
	_, _, err = s.forceRenewAs(ctx, r.Actor, item.next, i.ID, choice, func(tx *sql.Tx, job string) error {
		c, item, now, why, err := s.checkReissueItem(ctx, tx, r, i, job)
		if err != nil {
			return err
		}
		if state, reason = now, why; state != store.ReissueItemOrdered {
			return errReissueItem
		}
		if room, held, err := s.reissueRoom(ctx, tx, item.next.CAProfileID, job); err != nil {
			return err
		} else if room == 0 {
			state, reason = i.State, held
			return errReissueItem
		}
		if err := store.OrderCAReissueItem(ctx, tx, i.ID, job, item.next.CAProfileID); err != nil {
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
