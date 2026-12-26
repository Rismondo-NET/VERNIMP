package lifecycle

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsplan"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// SetupInput is a plan as the console sends it.
type SetupInput struct {
	OwnerTeamID         string
	ConnectionProfileID string
	Plan                store.SetupPlan
	Version             string // of the draft this replaces, as it was read
	// DNSChoices are the DNS providers the person chose, by zone. Only a check
	// reads them: the plan then has the providers of all its names.
	DNSChoices map[string]string
	// PlaceKinds is for the early check without complete places. A full plan
	// always decides for itself, as do the pairing and delivery checks.
	PlaceKinds []string
}

// SetupName is one wanted name and how it would be validated.
type SetupName struct {
	Name         string `json:"name"`
	OK           bool   `json:"ok"`
	DNSProfileID string `json:"dnsProfileId,omitempty"`
	DNSProfile   string `json:"dnsProfile,omitempty"`
	Reason       string `json:"reason,omitempty"`
	// Unchecked: the question could not be answered now, for example because a
	// name server did not answer. It is not a refusal of the name.
	Unchecked bool `json:"unchecked,omitempty"`
	// BeyondTeam: the owner team may not use the name. An administrator can allow it.
	BeyondTeam bool `json:"beyondTeam,omitempty"`
	// Zone and Choices are set if several DNS providers list the zone and the
	// person chooses, or has to choose another one. DNSProfileID is the choice.
	Zone    string     `json:"zone,omitempty"`
	Choices []SetupDNS `json:"choices,omitempty"`
}

// SetupDNS is a DNS provider to choose.
type SetupDNS struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// SetupCA is one certificate authority that could issue here.
type SetupCA struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Environment string `json:"environment"`
	Source      string `json:"source"`
	NeedsDNS    bool   `json:"needsDns"`
}

// SetupCertificate is a certificate of a setup or one that would fit. ID is
// empty for one that is not made yet.
type SetupCertificate struct {
	ID                string   `json:"id"`
	Name              string   `json:"name"`
	Names             []string `json:"names"`
	Environment       string   `json:"environment"`
	Issuer            string   `json:"issuer"`
	IssuerEnvironment string   `json:"issuerEnvironment"`
	// IssuerName is the issuer in the current version, only for one that would fit.
	IssuerName string    `json:"issuerName,omitempty"`
	NotAfter   time.Time `json:"notAfter,omitzero"`
	// SignedByHand means that a person requests and uploads every new version.
	SignedByHand bool `json:"signedByHand"`
	// ACME means that the CA issues over ACME. It can change its issuer at any renewal.
	ACME bool `json:"acme"`
}

// SetupCheck helps to make a plan. It decides nothing: the review says what a
// plan does, and each step is checked and admitted by its own action.
type SetupCheck struct {
	Connection SetupConnection    `json:"connection"`
	Names      []SetupName        `json:"names"`
	CAs        []SetupCA          `json:"cas"`
	Existing   []SetupCertificate `json:"existing"`
	// CertificateID is the existing certificate to suggest, if one fits.
	CertificateID string `json:"certificateId"`
	// CAProfileID and DNSProfileIDs are the chosen ones, or the suggestion.
	CAProfileID   string               `json:"caProfileId"`
	DNSProfileIDs []string             `json:"dnsProfileIds"`
	Problems      []store.SetupProblem `json:"problems"` // per place
	// KeyChoice says whether the computer can make the private key itself.
	KeyChoice SetupKeyChoice `json:"keyChoice"`
}

// SetupKeyChoice has the reason if it is not possible.
type SetupKeyChoice struct {
	Possible bool   `json:"possible"`
	Reason   string `json:"reason,omitempty"`
	Hidden   bool   `json:"hidden,omitempty"`
}

// SetupConnection is the system as far as the caller may see it.
type SetupConnection struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Adapter     string `json:"adapter"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Environment string `json:"environment"`
	HostID      string `json:"hostId,omitempty"`
	HostMode    string `json:"hostMode,omitempty"`
}

// CheckSystemSetup says what is possible for a plan and what it still lacks. It
// creates nothing and spends no approval.
func (a Acting) CheckSystemSetup(ctx context.Context, in SetupInput) (SetupCheck, error) {
	if err := a.maySetup(authz.Manage); err != nil {
		return SetupCheck{}, err
	}
	s := a.s
	out := SetupCheck{Names: []SetupName{}, CAs: []SetupCA{}, Existing: []SetupCertificate{}, DNSProfileIDs: []string{}, Problems: []store.SetupProblem{}}
	draft := store.SystemSetup{OwnerTeamID: in.OwnerTeamID, ConnectionProfileID: in.ConnectionProfileID, Plan: in.Plan, State: store.SetupDraft}
	if err := a.setupScope(ctx, authz.Manage, draft); err != nil {
		return out, err
	}
	team, err := a.teamScope().Authorize(authz.Manage, in.OwnerTeamID)
	if err != nil {
		return out, err
	}
	conn, err := store.GetConnectionProfile(ctx, s.DB.SQL(), in.ConnectionProfileID)
	if errors.Is(err, store.ErrNotFound) {
		return out, invalid("unknown connection profile")
	}
	if err != nil {
		return out, err
	}
	host, err := s.setupHost(ctx, conn.ID)
	if err != nil {
		return out, err
	}
	out.Connection = SetupConnection{ID: conn.ID, Name: conn.Name, Adapter: conn.Adapter, Host: conn.Host, Port: conn.Port, Environment: conn.Environment, HostID: host.ID, HostMode: host.Mode}
	if out.KeyChoice.Reason, err = noKeyOn(ctx, s.DB.SQL(), conn.ID); err != nil {
		return out, err
	}
	if len(in.Plan.Places) > 0 {
		in.PlaceKinds = nil
		for _, place := range in.Plan.Places {
			in.PlaceKinds = append(in.PlaceKinds, place.Kind)
		}
	}
	for _, kind := range in.PlaceKinds {
		if why := workerchan.LocalKeyRefusal(kind); why != "" {
			out.KeyChoice.Reason = why
			break
		}
	}
	out.KeyChoice.Possible = out.KeyChoice.Reason == ""
	bounded, cancel := clock.WithTimeout(ctx, setupCheckTime)
	defer cancel()
	if err := s.setupCertificateChoices(bounded, &out, team, conn, in); err != nil {
		return out, err
	}
	if draft.Plan.CertificateID == "" {
		draft.Plan.CAProfileID, draft.Plan.DNSProfileIDs = out.CAProfileID, out.DNSProfileIDs
	}
	if len(in.Plan.Places) == 0 || draft.Plan.CertificateID == "" && (out.CAProfileID == "" || len(in.Plan.Names) == 0) {
		return out, nil
	}
	// The plan is complete: it is refused here as it would be on saving.
	if err := a.checkSetupPlan(ctx, &draft); err != nil {
		return out, err
	}
	n, err := s.setupNow(ctx, draft)
	if err != nil {
		return out, err
	}
	review, err := a.setupReview(ctx, n)
	if err != nil {
		return out, err
	}
	if out.Problems = review.Problems; len(out.Problems) != 0 {
		return out, nil
	}
	place, err := s.readReplaced(ctx, &draft)
	if err != nil && refusedStep(err) {
		out.Problems = append(out.Problems, setupProblem(SetupStepPlace, place, err))
		return out, nil
	}
	if err == nil {
		n, err = s.setupNow(ctx, draft)
	}
	if err != nil {
		return out, err
	}
	for i, p := range n.places {
		if err := checkKeptKey(n, p); err != nil {
			out.Problems = append(out.Problems, setupProblem(SetupStepPlace, i, err))
		}
	}
	return out, nil
}

// setupProfiles lists the authorities and DNS providers a plan may name. A
// global administrator has no team here and may go beyond the owner team.
func (s *Service) setupProfiles(ctx context.Context, team string) (usable []store.CAProfile, allDNS []store.DNSProfile, err error) {
	db := s.DB.SQL()
	allCAs, err := store.ListCAProfiles(ctx, db)
	if err != nil {
		return nil, nil, err
	}
	if allDNS, err = store.ListDNSProfiles(ctx, db); err != nil {
		return nil, nil, err
	}
	if team != "" {
		allowed, err := store.TeamProfileAccess(ctx, db, team)
		if err != nil {
			return nil, nil, err
		}
		allCAs = slices.DeleteFunc(allCAs, func(p store.CAProfile) bool { return !slices.Contains(allowed.CA, p.ID) })
		allDNS = slices.DeleteFunc(allDNS, func(p store.DNSProfile) bool { return !slices.Contains(allowed.DNS, p.ID) })
	}
	for _, ca := range allCAs {
		if ca.Source == store.CASourceManual || ca.Status != store.StatusOK {
			continue
		}
		if ca.Source == store.CASourceVernimp {
			retired, err := store.IssuingCAIsRetired(ctx, db, ca.ID)
			if err != nil {
				return nil, nil, err
			}
			if retired {
				continue
			}
		}
		if s.Environments.CheckCAProfile(ctx, db, ca) != nil {
			continue
		}
		usable = append(usable, ca)
	}
	return usable, allDNS, nil
}

// One answer for a profile that does not exist and for one the caller may not use.
const (
	setupCAUnavailable  = "the certificate authority is not available"
	setupDNSUnavailable = "a DNS provider is not available"
)

// setupCertificateChoices lists the authorities, says per name who validates it
// and suggests what is not chosen yet.
func (s *Service) setupCertificateChoices(ctx context.Context, out *SetupCheck, team string, conn store.ConnectionProfile, in SetupInput) error {
	usable, allDNS, err := s.setupProfiles(ctx, team)
	if err != nil {
		return err
	}
	for _, ca := range usable {
		out.CAs = append(out.CAs, SetupCA{ID: ca.ID, Name: ca.Name, Environment: ca.Environment, Source: ca.Source, NeedsDNS: ca.Source == store.CASourceACME})
	}
	var ca store.CAProfile
	if in.Plan.CAProfileID != "" {
		i := slices.IndexFunc(usable, func(p store.CAProfile) bool { return p.ID == in.Plan.CAProfileID })
		if i < 0 {
			return invalid(setupCAUnavailable)
		}
		ca = usable[i]
	} else {
		ca = suggestedCA(usable, conn.Environment)
	}
	out.CAProfileID = ca.ID
	var owner store.Team
	if team != "" {
		if owner, err = store.GetTeam(ctx, s.DB.SQL(), team); err != nil {
			return err
		}
	}
	names := []string{}
	for _, raw := range in.Plan.Names {
		one, err := certificateNames([]string{raw})
		if err != nil {
			out.Names = append(out.Names, SetupName{Name: raw, Reason: refusalText(err)})
			continue
		}
		if slices.Contains(names, one[0]) {
			continue
		}
		names = append(names, one[0])
		if team != "" && authz.CheckTeamNames(owner, one) != nil {
			reason := owner.Name + " may not use this name"
			if len(owner.AllowedNamePatterns) == 0 {
				reason = owner.Name + " may not use any names yet"
			}
			out.Names = append(out.Names, SetupName{Name: one[0], Reason: reason, BeyondTeam: true})
			continue
		}
		if len(usable) == 0 || ca.ID == "" && slices.ContainsFunc(usable, func(p store.CAProfile) bool { return p.Source != store.CASourceACME }) {
			// Nothing says yet who would validate it, or whether anybody has to. The authority comes first.
			out.Names = append(out.Names, SetupName{Name: one[0], Unchecked: true})
			continue
		}
		if ca.ID != "" && ca.Source != store.CASourceACME {
			view := SetupName{Name: one[0], OK: true}
			if err := s.checkIssuerNames(ctx, s.DB.SQL(), ca, store.Certificate{Names: one}); err != nil {
				if cause.Of(err).Code != cause.CANamesNotAllowed {
					return err
				}
				view.OK = false
				view.Reason = ca.Name + " does not allow this name. Choose another name or certificate authority"
			}
			out.Names = append(out.Names, view)
			continue
		}
		view, err := s.setupName(ctx, one[0], ca, allDNS)
		if err != nil {
			return err
		}
		out.Names = append(out.Names, view)
	}
	if err := s.chooseDNS(ctx, out, allDNS, in); err != nil {
		return err
	}
	out.Existing, err = s.setupExisting(ctx, in.OwnerTeamID, conn, names, &out.KeyChoice)
	// One for another environment is for the person to choose, and so is one of
	// several that no name tells apart.
	if n := len(out.Existing); (n == 1 || n > 1 && len(names) != 0) && len(names) == len(in.Plan.Names) && out.Existing[0].Environment == conn.Environment && !out.Existing[0].SignedByHand {
		out.CertificateID = out.Existing[0].ID
	}
	return err
}

// suggestedCA is the one sensible authority: in a lab the only lab one, else
// the only staging one, else the only one there is. With more than one of a
// rank the person chooses.
func suggestedCA(usable []store.CAProfile, connection string) store.CAProfile {
	ranks := []string{store.EnvStaging, store.EnvLab, store.EnvProduction}
	if connection == store.EnvLab {
		ranks = []string{store.EnvLab, store.EnvStaging, store.EnvProduction}
	}
	for _, env := range ranks {
		var found []store.CAProfile
		for _, ca := range usable {
			if ca.Environment == env {
				found = append(found, ca)
			}
		}
		if len(found) == 1 {
			return found[0]
		}
		if len(found) > 1 {
			break
		}
	}
	return store.CAProfile{}
}

// setupName finds the DNS provider for one name. Providers of the authority's
// own environment come first, so that a test certificate does not turn into a
// production action because a production zone would answer as well. Several that
// list the same zone are Choices for chooseDNS.
func (s *Service) setupName(ctx context.Context, name string, ca store.CAProfile, all []store.DNSProfile) (SetupName, error) {
	out := SetupName{Name: name}
	// Without any profile the resolution says that the name has none.
	var profiles []dnsplan.Profile
	var refusal *dnsplan.Error
	tried := false
	for rank, env := range environmentOrder {
		added := false
		for _, p := range all {
			if p.Environment == env && p.Status == store.StatusOK {
				profiles, added = append(profiles, s.Issuer.DNSPlanProfile(ctx, p)), true
			}
		}
		last := rank == len(environmentOrder)-1
		if rank < slices.Index(environmentOrder, ca.Environment) && !last || !added && (tried || !last) {
			continue
		}
		tried = true
		plan, err := dnsplan.Resolve(ctx, []string{name}, profiles, s.setupCNAMEs())
		if errors.As(err, &refusal) && len(refusal.Owners) != 0 {
			out.Zone, out.Reason = refusal.Zone, "more than one DNS provider covers "+refusal.Zone
			for _, o := range refusal.Owners {
				out.Choices = append(out.Choices, SetupDNS{o.ID, o.Name})
			}
			return out, nil
		}
		if err == nil && len(plan) == 1 {
			out.OK, out.DNSProfileID, out.DNSProfile, out.Reason, out.Unchecked = true, plan[0].Profile.ID, plan[0].Profile.Name, "", false
			return out, nil
		}
		if err != nil && !errors.As(err, &refusal) {
			return out, err
		}
		if refusal != nil {
			out.Reason, out.Unchecked = refusal.Msg, refusal.Lookup
			switch {
			case refusal.Delegated != "":
				out.Reason = "its validation is delegated to " + refusal.Delegated + ", and no DNS provider covers that"
			case len(refusal.Uncovered) != 0:
				out.Reason = "no DNS provider covers it"
			}
		}
	}
	if len(profiles) == 0 {
		out.Reason = "no DNS provider is set up"
	}
	return out, nil
}

// setupCNAMEs is what follows a delegated validation, or nothing.
func (s *Service) setupCNAMEs() dnsplan.CNAMEs {
	if s.Resolver.Configured() {
		return s.Resolver
	}
	return nil
}

// refusalText is a refusal without the class it is wrapped in.
func refusalText(err error) string {
	return strings.TrimPrefix(strings.TrimPrefix(err.Error(), ErrInvalid.Error()+": "), ErrConflict.Error()+": ")
}

// setupExisting lists certificates with their key here that cover every name. While
// no name is known these are the ones another place of the system uses.
func (s *Service) setupExisting(ctx context.Context, owner string, conn store.ConnectionProfile, names []string, choice *SetupKeyChoice) ([]SetupCertificate, error) {
	out := []SetupCertificate{}
	db := s.DB.SQL()
	all, err := store.ListCertificates(ctx, db)
	if err != nil {
		return nil, err
	}
	for _, c := range all {
		if c.Archived || c.Paused || owner != "" && c.OwnerTeamID != owner || c.Identity != nil || len(uncovered(names, c.Names)) != 0 {
			continue
		}
		ca, err := store.GetCAProfile(ctx, db, c.CAProfileID)
		if err != nil {
			return nil, err
		}
		if allowPairing(ctx, db, c.ID) != nil {
			continue
		}
		custody, err := store.CertificateKeyCustody(ctx, db, c.ID)
		if err != nil {
			return nil, err
		} else if !custody.DeliversTo(conn.ID) {
			continue // its key does not get there
		}
		// Only one that is in order now. A failed or expired one needs its own
		// repair first.
		v, err := store.LatestVersion(ctx, db, c.ID)
		if errors.Is(err, store.ErrNotFound) || err == nil && !s.Clock.Now().Before(v.NotAfter) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if len(names) == 0 {
			bindings, err := store.ListCertificateBindings(ctx, db, c.ID)
			if err != nil {
				return nil, err
			}
			if !slices.ContainsFunc(bindings, func(b store.Binding) bool { return b.ConnectionProfileID == conn.ID }) {
				continue
			}
		}
		// Mention only otherwise eligible certificates already visible to this
		// caller, and only on the computer that holds their keys.
		if custody.ConnectionID != "" && !choice.Possible {
			choice.Hidden = true
			continue
		}
		var issuerName string
		if leaf, err := pki.ParseCertificatesPEM([]byte(v.LeafPEM)); err == nil && len(leaf) != 0 {
			issuerName = adapters.IssuerName(leaf[0])
		}
		out = append(out, SetupCertificate{ID: c.ID, Name: c.Name, Names: c.Names, Environment: c.Environment, Issuer: ca.Name, IssuerEnvironment: ca.Environment, IssuerName: issuerName, NotAfter: v.NotAfter, SignedByHand: ca.Source == store.CASourceManual, ACME: ca.Source == store.CASourceACME})
	}
	// One that renews by itself first, then the environment of the system, then
	// the one with just these names.
	rank := func(c SetupCertificate) int {
		r := 0
		if c.SignedByHand {
			r = 4
		}
		if c.Environment != conn.Environment {
			r += 2
		}
		if len(c.Names) != len(names) {
			r++
		}
		return r
	}
	slices.SortFunc(out, func(a, b SetupCertificate) int { return cmp.Or(rank(a)-rank(b), strings.Compare(a.Name, b.Name)) })
	return out[:min(len(out), 20)], nil
}
