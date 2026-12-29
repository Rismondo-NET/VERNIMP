package lifecycle

import (
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	causes "github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/namepolicy"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// SetupFacts is what a person agrees to. Everything in it is read or worked out
// by the server; nothing is text the author of the plan could choose, except the
// names of objects. Its digest is the revision a confirmation is bound to.
type SetupFacts struct {
	System      string           `json:"system"`
	Host        string           `json:"host"`
	Port        int              `json:"port"`
	Adapter     string           `json:"adapter"`
	Environment string           `json:"environment"`
	OwnerTeam   string           `json:"ownerTeam"`
	Certificate SetupCertificate `json:"certificate"`
	// KeyOnComputer: the computer makes the private key and never sends it.
	KeyOnComputer   bool     `json:"keyOnComputer,omitempty"`
	DeliveryNotices []string `json:"deliveryNotices,omitempty"`
	// MissingNames are in use on the system and not in the certificate.
	MissingNames []string `json:"missingNames"`
	// ValidatedBy are the DNS providers that validate a new certificate.
	ValidatedBy []string          `json:"validatedBy"`
	Places      []SetupPlaceFacts `json:"places"`
	Unattended  bool              `json:"unattended"`
	Standing    *SetupStanding    `json:"standing"`
	// Agents are the Windows agents an approval names for an AD CS authority.
	Agents []EnrollmentAgent `json:"agents"`
	// BeyondTeam says which rules of the owner team the plan does not keep. Only
	// a global administrator can go on with such a plan.
	BeyondTeam []string `json:"beyondTeam"`
}

// SetupPlaceFacts is one place as it is going to be.
type SetupPlaceFacts struct {
	Kind   string            `json:"kind"`
	Params map[string]string `json:"params"`
	// Options are those that differ from the default of the kind, by their label.
	Options   map[string]string `json:"options"`
	Endpoints []store.Endpoint  `json:"endpoints"`
	// Check is wire, target, readback, store or none.
	Check string `json:"check"`
	// Replaces is the certificate there now, if it cannot be brought back.
	Replaces *SetupReplaces `json:"replaces"`
	// Before is the certificate that the services at this place use now, if the
	// person chose it from several.
	Before *store.SetupBefore `json:"before"`
	// Window is the maintenance window that the place gets: the own one that the
	// certificate already has on this system, or the one of the system.
	Window *SwitchWindow `json:"window"`
}

// SetupReplaces is a certificate that VERNIMP has no key for. The fingerprint is
// empty if there is none yet.
type SetupReplaces struct {
	Issuer      string     `json:"issuer"`
	NotAfter    *time.Time `json:"notAfter"`
	Fingerprint string     `json:"fingerprint"`
	Notice      string     `json:"notice"` // empty if nothing at all is there yet
}

func setupReplaces(r *store.Replaced) *SetupReplaces {
	if r == nil {
		return nil
	}
	out := &SetupReplaces{Issuer: r.Issuer, Fingerprint: r.Fingerprint, Notice: r.Notice}
	if !r.NotAfter.IsZero() {
		out.NotAfter = &r.NotAfter
	}
	if r.Fingerprint == "" && len(r.Current) == 0 {
		out.Notice = ""
	}
	return out
}

// SetupStanding is the standing approval as it is after this setup.
type SetupStanding struct {
	Actions   []string       `json:"actions"`
	ExpiresAt *time.Time     `json:"expiresAt"`
	Places    []SetupReached `json:"places"`
	Others    int            `json:"others"` // places the caller may not see
}

// SetupReached is a place a standing approval covers.
type SetupReached struct {
	System string            `json:"system"`
	Kind   string            `json:"kind"`
	Params map[string]string `json:"params"`
}

// SetupReview is the document a person reads before the confirmation.
type SetupReview struct {
	Revision string `json:"revision"`
	SetupFacts
	// Approvals are the ones still missing, in the order they are asked for.
	Approvals  []SetupApproval `json:"approvals"`
	Production []SetupObject   `json:"production"`
	// NewName is the name of the new certificate for a service that names its
	// certificate by issuer and subject, if it is issued already.
	NewName *SetupNewName `json:"newName"`
	// Previous is the standing approval that is replaced, if there is one.
	Previous *SetupPrevious `json:"previous"`
	// Problems keep a draft from starting.
	Problems []store.SetupProblem `json:"problems"`
}

// SetupNewName is the complete issuer and subject of a certificate.
type SetupNewName struct {
	Issuer  string `json:"issuer"`
	Subject string `json:"subject"`
}

// SetupPrevious is what changes of a standing approval that exists.
type SetupPrevious struct {
	Actions []string `json:"actions"`
	Places  int      `json:"places"`
	// AddedAgents are those it did not cover.
	AddedAgents      []EnrollmentAgent `json:"addedAgents"`
	ApproverDisabled bool              `json:"approverDisabled"`
}

// SetupApproval is one approval the setup is going to ask for. Place is -1 if
// it is about the certificate as a whole.
type SetupApproval struct {
	Action string `json:"action"`
	Place  int    `json:"place"`
}

// SetupObject is a production object the setup touches.
type SetupObject struct {
	Type string `json:"type"`
	Name string `json:"name"`
}

// setupCheckTime bounds the DNS questions of one check.
const setupCheckTime = 20 * time.Second

// setupReadTime bounds the reading of a system while a person waits for the
// answer, over all places together. The server closes an answer after a minute.
const setupReadTime = 25 * time.Second

func (a Acting) setupReview(ctx context.Context, n *setupNow) (*SetupReview, error) {
	s := a.s
	r := &SetupReview{Approvals: []SetupApproval{}, Production: []SetupObject{}, Problems: []store.SetupProblem{}}
	r.System, r.Host, r.Port, r.Adapter, r.Environment = n.conn.Name, n.conn.Host, n.conn.Port, n.conn.Adapter, n.conn.Environment
	if n.host.ID != "" {
		r.Host, r.Port = "", 0 // An agent calls in. What is stored for it is no address.
	}
	r.Unattended, r.MissingNames, r.Places, r.BeyondTeam = n.setup.Plan.Unattended, []string{}, []SetupPlaceFacts{}, []string{}
	r.ValidatedBy, r.KeyOnComputer = []string{}, n.keyHere
	if n.setup.Plan.CertificateID == "" {
		for _, d := range n.dns {
			r.ValidatedBy = append(r.ValidatedBy, d.Name)
		}
	}
	r.Certificate = SetupCertificate{ID: n.setup.Plan.CertificateID, Name: n.cert.Name, Names: append([]string{}, n.cert.Names...), Environment: n.cert.Environment, Issuer: n.ca.Name, IssuerEnvironment: n.ca.Environment, SignedByHand: n.ca.Source == store.CASourceManual, ACME: n.ca.Source == store.CASourceACME}
	if n.gone != "" {
		r.Certificate.ID = ""
		if n.setup.State == store.SetupDraft {
			r.Problems = append(r.Problems, setupProblem("", -1, setupGone(n.gone)))
		}
	}
	var used []string
	for _, p := range n.setup.Plan.Places {
		if p.Before != nil {
			used = append(used, p.Before.Names...)
		}
	}
	if n.setup.Plan.CertificateID != "" {
		used = append(used, n.setup.Plan.Names...)
		for _, p := range n.setup.Plan.Places {
			if p.Replaced != nil && !p.Replaced.SelfSigned {
				used = append(used, p.Replaced.Names...)
			}
		}
	}
	slices.Sort(used)
	r.MissingNames = append(r.MissingNames, uncovered(slices.Compact(used), n.cert.Names)...)
	names := deliveryNames(n.cert, "")
	if n.valid {
		names = deliveryNames(n.cert, n.version.LeafPEM)
		if r.Unattended {
			names = append(slices.Clone(names), deliveryNames(n.cert, "")...)
		}
	}
	var delivered string
	if n.valid {
		delivered = n.version.ID
	}
	earlier, err := earlierVersions(ctx, s.DB.SQL(), n.cert.ID, delivered, names)
	if err != nil {
		return r, err
	}
	review := s.deliveryReview(ctx, s.DB.SQL(), n.cert.ID, names, earlier)
	for i, p := range n.places {
		if err := review.add(&r.DeliveryNotices, n.conn.Adapter, n.conn.ID, p.want.Kind, ""); err != nil {
			return r, err
		}
		if p.err != nil {
			r.Problems = append(r.Problems, setupProblem(SetupStepPlace, i, p.err))
		}
		f := SetupPlaceFacts{Kind: p.want.Kind, Params: placeSelector(p.kind, p.want.Params), Options: map[string]string{}, Endpoints: append([]store.Endpoint{}, p.want.Endpoints...),
			Replaces: setupReplaces(n.setup.Plan.Places[i].Replaced), Before: n.setup.Plan.Places[i].Before}
		// What the setup makes itself has no window, so making it changes nothing here.
		consumer := store.Consumer{Config: json.RawMessage(`{}`)}
		if p.consumer != "" {
			var err error
			if consumer, err = store.GetConsumer(ctx, s.DB.SQL(), p.consumer); err != nil {
				return r, err
			}
		}
		rule, err := n.scheduleOf(consumer, n.cert.ID)
		if err != nil {
			return r, err
		}
		n.places[i].window = rule.Shown(s.Clock.Now())
		f.Window = switchWindow(rule)
		for _, o := range p.kind.Options {
			if o.Unlisted && (p.lost == nil || len(p.lost.Current) != 0) {
				continue // it is about a place that is not there
			}
			if o.Certificate && f.Before != nil {
				continue // Before names it
			}
			if v := p.want.Params[o.Name]; v != o.Default {
				f.Options[o.Label] = o.Say(v)
			}
		}
		switch {
		case p.kind.CertificateStore:
			f.Check = "store"
		case p.kind.ReadBackOnly:
			f.Check = "readback"
		case p.kind.EndpointFromTarget:
			f.Check = "target"
		case len(f.Endpoints) == 0:
			f.Check = "none"
		default:
			f.Check = "wire"
		}
		r.Places = append(r.Places, f)
	}
	if n.valid && slices.ContainsFunc(r.Places, func(p SetupPlaceFacts) bool { return p.Before != nil }) {
		leaf, err := pki.ParseCertificatesPEM([]byte(n.version.LeafPEM))
		if err != nil {
			return r, err
		}
		r.NewName = &SetupNewName{Issuer: leaf[0].Issuer.String(), Subject: leaf[0].Subject.String()}
	}
	for _, t := range n.todo {
		if t.approval != "" {
			r.Approvals = append(r.Approvals, SetupApproval{t.approval, t.place})
		}
	}
	production := func(kind, name, env string) {
		if env == store.EnvProduction {
			r.Production = append(r.Production, SetupObject{Type: kind, Name: name})
		}
	}
	production("system", n.conn.Name, n.conn.Environment)
	production("ca", n.ca.Name, n.ca.Environment)
	for _, d := range n.dns {
		production("dns", d.Name, d.Environment)
	}
	if len(r.Production) == 0 {
		production("certificate", n.cert.Name, n.cert.Environment)
	}
	if n.setup.OwnerTeamID != "" {
		if err := s.setupTeamRules(ctx, n, r); err != nil {
			return r, err
		}
	}
	if slices.ContainsFunc(n.todo, func(t setupTodo) bool { return t.approval == setupStanding }) || r.Unattended && len(r.Production) != 0 {
		in, prev, err := s.setupStandingInput(ctx, n)
		if err != nil {
			return r, err
		}
		if err := a.setupStandingFacts(ctx, n, r, in, review); err != nil {
			return r, err
		}
		if prev != nil {
			added, err := s.addedAgents(ctx, prev.ID, n.cert.CAProfileID)
			if err != nil {
				return r, err
			}
			r.Previous = &SetupPrevious{Actions: prev.Actions, Places: len(prev.BindingIDs), AddedAgents: append([]EnrollmentAgent{}, added...), ApproverDisabled: prev.ApproverDisabled}
		}
	}
	agents, err := nameStandingAgents(ctx, s.DB.SQL(), &approval.Approval{}, n.cert.CAProfileID)
	if err != nil {
		return r, err
	}
	r.Agents = append([]EnrollmentAgent{}, agents...)
	if n.setup.State == store.SetupDraft && n.gone == "" {
		if err := a.checkSetupDraft(ctx, n, r); err != nil {
			return r, err
		}
	} else if n.gone == "" {
		r.Problems = []store.SetupProblem{} // the steps say it
	}
	policy, err := store.CurrentIssuingCAPolicy(ctx, s.DB.SQL(), n.setup.Plan.CAProfileID)
	if err != nil {
		return r, err
	}
	n.policy = policy.ID
	facts := struct {
		SetupFacts
		Policy          string `json:",omitempty"`
		Certificate, CA string
		DNS             []string
		Replaced        []string
	}{r.SetupFacts, n.policy, n.setup.Plan.CertificateID, n.setup.Plan.CAProfileID, n.setup.Plan.DNSProfileIDs, setupReplaced(n.setup.Plan)}
	r.Revision = digest(facts) + "." + digest(r.Approvals)
	if !authz.Allow(a.teamScope().Global, authz.Read) {
		r.Agents = []EnrollmentAgent{} // hosts are not the business of a team
		r.DeliveryNotices = review.forTeam(r.DeliveryNotices)
		if r.Previous != nil {
			r.Previous.AddedAgents = r.Agents
		}
	}
	return r, nil
}

func digest(v any) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(store.JSONString(v)))) }

// sameFacts compares two revisions without the approvals, which get fewer while
// a setup goes on. Going on gives none; giving one compares all of it.
func sameFacts(a, b string) bool {
	a, _, _ = strings.Cut(a, ".")
	b, _, _ = strings.Cut(b, ".")
	return a == b
}

// addedAgents are the agents of an AD CS authority that an approval does not cover.
func (s *Service) addedAgents(ctx context.Context, approvalID, caProfileID string) ([]EnrollmentAgent, error) {
	db := s.DB.SQL()
	ids, err := store.ADCSAgents(ctx, db, caProfileID)
	if err != nil {
		return nil, err
	}
	covered, err := s.Approvals.ApprovedAgents(ctx, db, approvalID, caProfileID, ids)
	if err != nil {
		return nil, err
	}
	return enrollmentAgentNames(ctx, db, slices.DeleteFunc(ids, func(id string) bool { return slices.Contains(covered, id) }))
}

// uncovered are the names that none of the others covers.
func uncovered(names, by []string) []string {
	return slices.DeleteFunc(slices.Clone(names), func(n string) bool {
		return slices.ContainsFunc(by, func(have string) bool { return namepolicy.MatchesDNSPattern(n, have) })
	})
}

// placeSelector is what names the place, without its options.
func placeSelector(kind adapters.BindingKind, params map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range params {
		if v != "" && !slices.ContainsFunc(kind.Options, func(o adapters.BindingOption) bool { return o.Name == k }) {
			out[k] = v
		}
	}
	return out
}

func (s *Service) setupTeamRules(ctx context.Context, n *setupNow, r *SetupReview) error {
	db := s.DB.SQL()
	team, err := store.GetTeam(ctx, db, n.setup.OwnerTeamID)
	if err != nil {
		return err
	}
	r.OwnerTeam = team.Name
	rules := []error{}
	if n.setup.Plan.CertificateID == "" {
		rules = append(rules, authz.CheckTeamNames(team, n.cert.Names), authz.CheckTeamProfiles(ctx, db, team.ID, n.cert.CAProfileID, n.cert.DNSProfileIDs))
	}
	if err := authz.CheckTeamConnection(ctx, db, team.ID, n.setup.ConnectionProfileID); errors.Is(err, authz.ErrRole) {
		rules = append(rules, fmt.Errorf("%w: the system is not available to the team", authz.ErrTeamCertificatePolicy))
	} else {
		rules = append(rules, err)
	}
	for _, err := range rules {
		if errors.Is(err, authz.ErrTeamCertificatePolicy) {
			r.BeyondTeam = append(r.BeyondTeam, strings.TrimPrefix(err.Error(), authz.ErrTeamCertificatePolicy.Error()+": "))
		} else if err != nil {
			return err
		}
	}
	return nil
}

// setupStandingInput is the standing approval the setup needs. One that exists
// keeps its end date and its actions; what this setup needs is added.
func (s *Service) setupStandingInput(ctx context.Context, n *setupNow) (approval.CreateInput, *approval.PriorGrant, error) {
	in := approval.CreateInput{Kind: approval.Standing, CertificateID: n.cert.ID, Actions: slices.Clone(approval.StandingActions)}
	var prev *approval.PriorGrant
	if n.cert.ID != "" {
		db := s.DB.SQL()
		var err error
		if in.ScopeHash, prev, err = approval.StandingReplacement(ctx, db, n.cert, s.Clock.Now()); err != nil {
			return in, nil, err
		}
		if prev != nil {
			in.Actions = slices.Clone(prev.Actions)
			for _, action := range []string{approval.ActionRenew, approval.ActionDeliver} {
				if !slices.Contains(in.Actions, action) {
					in.Actions = append(in.Actions, action)
				}
			}
			if prev.ExpiresAt != nil {
				in.End = *prev.ExpiresAt
			}
			current, err := store.ListCertificateBindings(ctx, db, n.cert.ID)
			if err != nil {
				return in, nil, err
			}
			for _, b := range current {
				if slices.Contains(prev.BindingIDs, b.ID) {
					in.BindingIDs = append(in.BindingIDs, b.ID)
				}
			}
		}
	}
	slices.Sort(in.Actions)
	for _, p := range n.places {
		if p.binding.ID != "" && !slices.Contains(in.BindingIDs, p.binding.ID) {
			in.BindingIDs = append(in.BindingIDs, p.binding.ID)
		}
	}
	return in, prev, nil
}

func (a Acting) setupStandingFacts(ctx context.Context, n *setupNow, r *SetupReview, in approval.CreateInput, review deliveryReview) error {
	s, db := a.s, a.s.DB.SQL()
	r.Standing = &SetupStanding{Actions: in.Actions, Places: []SetupReached{}}
	if !in.End.IsZero() {
		r.Standing.ExpiresAt = &in.End
	}
	reach := func(conn store.ConnectionProfile, kind adapters.BindingKind, params map[string]string) {
		r.Standing.Places = append(r.Standing.Places, SetupReached{conn.Name, kind.Kind, placeSelector(kind, params)})
	}
	for _, id := range in.BindingIDs {
		b, err := store.GetBinding(ctx, db, id)
		if err != nil {
			return err
		}
		if _, err := a.teamScope().AuthorizeResources(ctx, db, authz.Read, owned("binding", id)); errors.Is(err, store.ErrNotFound) {
			r.Standing.Others++
			continue
		} else if err != nil {
			return err
		}
		conn, err := store.GetConnectionProfile(ctx, db, b.ConnectionProfileID)
		if err != nil {
			return err
		}
		system := ""
		if conn.ID != n.conn.ID {
			system = conn.Name
		}
		if err := review.add(&r.DeliveryNotices, conn.Adapter, conn.ID, b.Kind, system); err != nil {
			return err
		}
		kind, err := s.setupKind(conn.Adapter, b.Kind, b.Params)
		if err != nil {
			kind.Kind = b.Kind
		}
		reach(conn, kind, b.Params)
	}
	for _, p := range n.places {
		if p.binding.ID == "" {
			reach(n.conn, p.kind, p.want.Params)
		}
	}
	slices.SortFunc(r.Standing.Places, func(a, b SetupReached) int { return strings.Compare(store.JSONString(a), store.JSONString(b)) })
	return nil
}

// checkSetupDraft looks for everything that would stop the plan, before the
// first object is made.
func (a Acting) checkSetupDraft(ctx context.Context, n *setupNow, r *SetupReview) error {
	s, db := a.s, a.s.DB.SQL()
	ctx, cancel := clock.WithTimeout(ctx, setupCheckTime)
	defer cancel()
	refused := func(step string, place int, err error) error {
		if err == nil || !refusedStep(err) {
			return err
		}
		r.Problems = append(r.Problems, setupProblem(step, place, err))
		return nil
	}
	if n.cert.ID == "" {
		team, err := a.teamScope().Authorize(authz.Manage, n.setup.OwnerTeamID)
		if err == nil {
			// The dry run of the ordinary creation, with nothing saved.
			_, err = s.prepareCertificate(ctx, a.who.ID, team, n.newCertificate(), func(context.Context, string, string, string, map[string]any, func(*sql.Tx) error) error { return nil })
		}
		if errors.Is(err, authz.ErrRole) {
			err = nil // a person who only reads learns the rest from the facts
		}
		if err := refused(SetupStepCertificate, -1, err); err != nil {
			return err
		}
	}
	if n.cert.ID != "" {
		if err := refused(SetupStepCertificate, -1, checkKeyReaches(ownerView(ctx, n.setup.OwnerTeamID), db, n.cert.ID, n.conn.ID, "")); err != nil {
			return err
		}
	}
	for i, p := range n.places {
		if p.err == nil && p.binding.ID == "" {
			if err := refused(SetupStepPlace, i, cmp.Or(s.checkSetupPlace(ctx, n, p), checkKeptKey(n, p))); err != nil {
				return err
			}
		}
	}
	var deliver store.Version
	if n.valid {
		deliver = n.version
	}
	for _, p := range n.places {
		err := checkPlaceIssuers(ctx, db, n.adapter, adapters.Binding{Kind: p.want.Kind, Params: p.want.Params}, n.cert, deliver)
		if err == nil {
			continue
		}
		if err := refused(SetupStepCertificate, -1, err); err != nil {
			return err
		}
		break // one sentence about the authority is enough
	}
	others, err := store.ListUnfinishedSetups(ctx, db)
	if err != nil {
		return err
	}
	for _, o := range others {
		if o.State != store.SetupOpen || o.ID == n.setup.ID || o.ConnectionProfileID != n.conn.ID {
			continue
		}
		for i, p := range n.places {
			if !slices.ContainsFunc(o.Plan.Places, func(theirs store.SetupPlace) bool { return coversPlace(n, p, o, theirs) }) {
				continue
			}
			err := refusal(conflictf, causes.SetupAlreadyOpen, map[string]any{"setupId": o.ID})
			if a.setupScope(ctx, authz.Read, o) != nil || n.setup.OwnerTeamID != "" && o.OwnerTeamID != n.setup.OwnerTeamID {
				err = errPlaceUnavailable
			}
			r.Problems = append(r.Problems, setupProblem(SetupStepPlace, i, err))
		}
	}
	return nil
}

// coversPlace says whether the place of another setup is this one.
func coversPlace(n *setupNow, p setupPlace, other store.SystemSetup, theirs store.SetupPlace) bool {
	if p.kind.CertificateStore && theirs.Kind == p.kind.Kind {
		id := setupCertificateID(other)
		return id != "" && id == n.cert.ID // a store takes several certificates
	}
	mine, their := adapters.Binding{Kind: p.kind.Kind, Params: p.want.Params}, adapters.Binding{Kind: theirs.Kind, Params: theirs.Params}
	if checker, ok := n.adapter.(adapters.BindingOverlap); ok && checker.BindingOverlap(mine, their) != "" {
		return true
	}
	return mine.Kind == their.Kind && store.JSONString(placeSelector(p.kind, mine.Params)) == store.JSONString(placeSelector(p.kind, their.Params))
}

// checkSetupPlace applies the checks of a pairing to a place that has none.
func (s *Service) checkSetupPlace(ctx context.Context, n *setupNow, p setupPlace) error {
	if why := workerchan.LocalKeyRefusal(p.want.Kind); n.keyHere && why != "" {
		return conflictf("%s", why)
	}
	place := adapters.Binding{Kind: p.want.Kind, Params: p.want.Params}
	if err := n.adapter.CheckBinding(place); err != nil {
		return invalid("%v", err)
	}
	if checker, ok := n.adapter.(adapters.TargetBindingCheck); ok {
		target := adapters.Target{ConnectionID: n.conn.ID, Config: n.conn.Config}
		if s.Workers != nil {
			target.External = s.Workers
		}
		if err := checker.CheckTargetBinding(ctx, target, place); err != nil {
			why := causes.Of(err)
			return causes.With(conflictf("%v", err), why.Code, why.Evidence)
		}
	}
	if len(n.cert.Names) != 0 {
		if err := checkPlaceCertificate(n.adapter, place, n.cert); err != nil {
			return err
		}
	}
	if len(p.want.Endpoints) == 0 {
		if p.kind.EndpointOptional || p.kind.EndpointFromTarget || p.kind.ReadBackOnly || p.kind.CertificateStore {
			return nil
		}
		return causes.With(invalid("enter the address and port where this service answers"), causes.BindingEndpointRequired, nil)
	}
	if err := checkEndpointSyntax(p.want.Endpoints); err != nil {
		return err
	}
	return s.checkEndpointAddresses(ctx, store.Consumer{Adapter: n.conn.Adapter, ConnectionProfileID: n.conn.ID}, place, p.want.Endpoints)
}

// SetupApprovalInput is the approval a setup waits for, written by the server
// from the review with this revision.
func (a Acting) SetupApprovalInput(ctx context.Context, id, revision string) (in approval.CreateInput, err error) {
	setup, err := a.readSetup(ctx, authz.Manage, id)
	if err != nil {
		return in, err
	}
	n, err := a.s.setupNow(ctx, setup)
	if err != nil {
		return in, err
	}
	review, err := a.setupReview(ctx, n)
	if err != nil {
		return in, err
	}
	if review.Revision != revision {
		return in, errSetupChanged
	}
	if setup.State != store.SetupOpen || !n.waits() || n.gone != "" || len(n.todo) == 0 || !n.todo[0].asks() {
		return in, conflictf("this setup waits for no approval")
	}
	if q := n.todo[0].ask; q != nil {
		_, need, err := a.s.WhatApproval(ctx, *q)
		in = approval.CreateInput{Kind: approval.SingleUse, Action: q.Action, Objects: need.Named}
		if err != nil {
			return in, err
		}
	} else if in, _, err = a.s.setupStandingInput(ctx, n); err != nil {
		return in, err
	}
	in.Reason, in.PolicyVersion = "Secure "+n.conn.Name, n.policy
	return in, nil
}

// setupLapsed is the approval for a waiting step that ended before it was used.
func (s *Service) setupLapsed(ctx context.Context, n *setupNow, t setupTodo) (approval.Approval, error) {
	var named []approval.Ref
	action := ""
	if t.ask != nil {
		_, need, err := s.WhatApproval(ctx, *t.ask)
		if err != nil {
			return approval.Approval{}, err
		}
		action, named = t.ask.Action, need.Named
	}
	return s.Approvals.Lapsed(ctx, s.DB.SQL(), action, named, n.cert.ID, n.setup.Created)
}

// ownerView hides from an answer what the owner team of a setup may not see,
// also while an administrator reads or continues it.
func ownerView(ctx context.Context, team string) context.Context {
	if team == "" {
		return ctx
	}
	return context.WithValue(ctx, teamAuthorizationKey{}, teamAuthorization(func(context.Context, store.Querier) (string, error) { return team, nil }))
}
