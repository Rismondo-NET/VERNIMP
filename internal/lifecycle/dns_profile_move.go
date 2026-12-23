package lifecycle

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsplan"
	"github.com/Rismondo-NET/VERNIMP/internal/processwork"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// DNSReplacements says which other DNS profiles the certificates of a profile
// can use instead of it.
type DNSReplacements struct {
	Providers []DNSReplacement  // those that can take at least one, the most first
	Kept      []KeptCertificate // those that no profile can take
}

// DNSReplacement is what happens if one profile is chosen.
type DNSReplacement struct {
	Profile store.DNSProfile
	Ready   []ReadyCertificate
	Kept    []KeptCertificate
}

// ReadyCertificate can move. Approvals are its standing approvals. They name
// the profile it leaves, so they end with the change.
type ReadyCertificate struct {
	ID, Name  string
	Approvals []string
}

// Reviewed identifies what a person saw. It changes with any certificate,
// reason or approval in it.
func (r DNSReplacement) Reviewed() string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(store.JSONString([]any{r.Profile.ID, r.Profile.Name, r.Ready, r.Kept}))))
}

// What a certificate that stays waits for.
const (
	KeptOrder    = "order"    // an order that has not ended
	KeptApproval = "approval" // a standing approval that has to be confirmed first
	KeptTeam     = "team"     // the profile is not assigned to its team
	KeptProvider = "provider" // no profile fits its names
)

// KeptCertificate stays with its DNS profile for a reason that a person reads.
type KeptCertificate struct {
	ID, Name, Need, Reason string
	covered                bool // the profile fits its names
}

// movingCertificate is a certificate of the profile that is to be replaced.
type movingCertificate struct {
	store.Certificate
	held      *KeptCertificate // what stops any change
	approvals []string
	profiles  []dnsplan.Profile // the ones it has now
}

// ReviewDNSReplacements changes nothing. It asks DNS where challenges are
// delegated.
func (a Acting) ReviewDNSReplacements(ctx context.Context, id string) (DNSReplacements, error) {
	var out DNSReplacements
	if err := a.allow(authz.Manage); err != nil {
		return out, err
	}
	if approval.IsMCP(ctx) {
		return out, authz.ErrRole
	}
	s := a.s
	answers, err := a.challengeAnswers(ctx, id)
	if err != nil {
		return out, err
	}
	tx, err := s.DB.SQL().BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	if err := requireGlobalAdministrator(ctx, tx, a.who.ID); err != nil {
		return out, err
	}
	old, err := store.GetDNSProfile(ctx, tx, id)
	if err != nil {
		return out, err
	}
	certificates, err := s.movingCertificates(ctx, tx, old)
	if err != nil {
		return out, err
	}
	all, err := store.ListDNSProfiles(ctx, tx)
	if err != nil {
		return out, err
	}
	// A reason that names a profile which covers the names is worth more.
	kept := map[string]KeptCertificate{}
	for _, target := range all {
		if target.ID == id || target.Status != store.StatusOK || !target.Retired.IsZero() {
			continue
		}
		found, err := s.replacement(ctx, tx, old, target, certificates, answers)
		if err != nil {
			return out, err
		}
		if len(found.Ready) != 0 {
			out.Providers = append(out.Providers, found)
		}
		for _, k := range found.Kept {
			if k.covered {
				kept[k.ID] = k
			}
		}
	}
	slices.SortStableFunc(out.Providers, func(x, y DNSReplacement) int { return len(y.Ready) - len(x.Ready) })
	if len(out.Providers) != 0 {
		return out, nil
	}
	for _, c := range certificates {
		k, ok := kept[c.ID]
		switch {
		case c.held != nil:
			k = *c.held
		case !ok:
			k = KeptCertificate{ID: c.ID, Name: c.Name, Need: KeptProvider, Reason: fmt.Sprintf("No other working DNS provider can be used for %s.", someOf(c.Names))}
		}
		out.Kept = append(out.Kept, k)
	}
	return out, nil
}

// MoveCertificatesToDNSProfile replaces one DNS profile with another in all
// certificates that can use it, ends their standing approvals and returns how
// many it changed. reviewed is what the person saw; if that is no longer true,
// nothing changes. Nothing is ordered: the next order of each certificate uses
// the new profile.
func (a Acting) MoveCertificatesToDNSProfile(ctx context.Context, id, target, reviewed string) (int, error) {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return 0, err
	}
	if approval.IsMCP(ctx) {
		return 0, authz.ErrRole
	}
	if reviewed == "" || target == "" || target == id {
		return 0, invalid("review the certificates and choose another DNS provider for them")
	}
	s, moved := a.s, 0
	answers, err := a.challengeAnswers(ctx, id)
	if err != nil {
		return 0, err
	}
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := requireGlobalAdministrator(ctx, tx, a.who.ID); err != nil {
			return err
		}
		old, err := store.GetDNSProfile(ctx, tx, id)
		if err != nil {
			return err
		}
		next, err := store.GetDNSProfile(ctx, tx, target)
		if errors.Is(err, store.ErrNotFound) {
			return invalid("unknown DNS provider")
		} else if err != nil {
			return err
		}
		if err := refuseRetired(next.Name, next.Retired); err != nil {
			return err
		}
		if next.Status != store.StatusOK {
			return conflictf("the credential of %s was refused. Replace it first, or choose another DNS provider", next.Name)
		}
		all, err := s.movingCertificates(ctx, tx, old)
		if err != nil {
			return err
		}
		found, err := s.replacement(ctx, tx, old, next, all, answers)
		if err != nil {
			return err
		}
		if found.Reviewed() != reviewed {
			return conflictf("nothing was moved, because the certificates or their approvals changed in the meantime. Review them again")
		}
		for _, ready := range found.Ready {
			c := all[slices.IndexFunc(all, func(c movingCertificate) bool { return c.ID == ready.ID })].Certificate
			changed := c
			changed.DNSProfileIDs = replacedDNSProfile(c.DNSProfileIDs, id, target)
			if err := store.SetCertificateDefinition(ctx, tx, c, changed); err != nil {
				return err
			}
			if err := s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "certificate.dns_profile_changed", ObjectType: "certificate", ObjectID: c.ID,
				Detail: map[string]any{"previousDnsProfileId": id, "dnsProfileId": target}}); err != nil {
				return err
			}
			if err := s.Approvals.EndStanding(ctx, tx, a.who.ID, c.ID); err != nil {
				return err
			}
		}
		moved = len(found.Ready)
		return nil
	})
	if err != nil {
		return 0, err
	}
	return moved, nil
}

func replacedDNSProfile(ids []string, old, next string) []string {
	out := slices.DeleteFunc(slices.Clone(ids), func(id string) bool { return id == old || id == next })
	out = append(out, next)
	slices.Sort(out)
	return out
}

// movingCertificates reads the certificates that use the profile, with what
// stops a change whatever profile is chosen.
func (s *Service) movingCertificates(ctx context.Context, q store.Querier, old store.DNSProfile) ([]movingCertificate, error) {
	use, err := store.GetProfileUse(ctx, q, "dns_profile", old.ID)
	if err != nil {
		return nil, err
	}
	profiles := map[string]dnsplan.Profile{}
	out := make([]movingCertificate, 0, len(use.Certificates))
	for _, u := range use.Certificates {
		c := movingCertificate{}
		if c.Certificate, err = store.GetCertificate(ctx, q, u.ID); err != nil {
			return nil, err
		}
		for _, id := range c.DNSProfileIDs {
			p, ok := profiles[id]
			if !ok {
				one, err := s.dnsProfiles(ctx, q, []string{id})
				if err != nil {
					return nil, err
				}
				p = one[0]
				profiles[id] = p
			}
			c.profiles = append(c.profiles, p)
		}
		open, err := s.orderNotEnded(ctx, q, c.ID)
		if err != nil {
			return nil, err
		}
		if open {
			c.held = &KeptCertificate{ID: c.ID, Name: c.Name, Need: KeptOrder, Reason: "An order for it has not ended. Let it finish, or retry or close it on the page of the certificate."}
		}
		grants, err := s.Approvals.StandingFor(ctx, q, c.ID)
		if err != nil {
			return nil, err
		}
		for _, g := range grants {
			c.approvals = append(c.approvals, g.ID)
		}
		// Such an approval would go on and cover a provider nobody approved.
		if c.held == nil && slices.ContainsFunc(grants, func(a approval.Approval) bool { return !a.RecordsScope() }) {
			c.held = &KeptCertificate{ID: c.ID, Name: c.Name, Need: KeptApproval, Reason: "Its standing approval comes from an older version and does not record the DNS provider. Confirm the approval again on the page of the certificate first."}
		}
		out = append(out, c)
	}
	return out, nil
}

// orderNotEnded reports work at the CA or at the DNS provider that relies on
// the present DNS profiles.
func (s *Service) orderNotEnded(ctx context.Context, q store.Querier, certificateID string) (open bool, err error) {
	if _, err = s.checkIssueOwner(ctx, q, certificateID, ""); errors.Is(err, ErrConflict) {
		return true, nil
	} else if err != nil {
		return false, err
	}
	err = q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM acme_orders WHERE certificate_id=? AND state IN ('creating','open','finalizing'))`, certificateID).Scan(&open)
	return open, err
}

// replacement reviews one profile for all certificates.
func (s *Service) replacement(ctx context.Context, q store.Querier, old, target store.DNSProfile, certificates []movingCertificate, answers *challengeAnswers) (DNSReplacement, error) {
	out := DNSReplacement{Profile: target}
	next, err := s.dnsProfiles(ctx, q, []string{target.ID})
	if err != nil {
		return out, err
	}
	teams := map[string]store.TeamProfiles{}
	for _, c := range certificates {
		keep := func(need, reason string, covered bool) {
			out.Kept = append(out.Kept, KeptCertificate{c.ID, c.Name, need, reason, covered})
		}
		if c.held != nil {
			out.Kept = append(out.Kept, *c.held)
			continue
		}
		reason, covered, err := dnsRefusal(ctx, c, old, next[0], answers)
		if err != nil {
			return out, err
		}
		if reason != "" {
			keep(KeptProvider, reason, covered)
			continue
		}
		if slices.Index(environmentOrder, target.Environment) > slices.Index(environmentOrder, c.Environment) {
			keep(KeptProvider, fmt.Sprintf("It is a %s certificate, and %s is a %s provider.", c.Environment, target.Name, target.Environment), true)
			continue
		}
		if c.OwnerTeamID != "" {
			team, ok := teams[c.OwnerTeamID]
			if !ok {
				if team, err = store.TeamProfileAccess(ctx, q, c.OwnerTeamID); err != nil {
					return out, err
				}
				teams[c.OwnerTeamID] = team
			}
			if !slices.Contains(team.DNS, target.ID) {
				keep(KeptTeam, target.Name+" is not assigned to its team. Assign it in Settings → Teams first.", true)
				continue
			}
		}
		out.Ready = append(out.Ready, ReadyCertificate{c.ID, c.Name, c.approvals})
	}
	return out, nil
}

// dnsRefusal says why the names of a certificate cannot be proven with next
// instead of old, or nothing. Where DNS answered, the challenge is followed as
// the order does it later. Otherwise the zones decide: a name outside all
// present zones is proven through a CNAME into one of them, so next has to
// manage the zones of old. covered says that next has the zone of the name, so
// only the record in DNS is in the way.
func dnsRefusal(ctx context.Context, c movingCertificate, old store.DNSProfile, next dnsplan.Profile, answers *challengeAnswers) (reason string, covered bool, err error) {
	profiles := slices.DeleteFunc(slices.Clone(c.profiles), func(p dnsplan.Profile) bool { return p.ID == old.ID || p.ID == next.ID })
	profiles = append(profiles, next)
	resolve := func(names []string, by []dnsplan.Profile, cnames dnsplan.CNAMEs) (*dnsplan.Error, error) {
		var refusal *dnsplan.Error
		if _, err := dnsplan.Resolve(ctx, names, by, cnames); err != nil && !errors.As(err, &refusal) {
			return nil, err
		}
		return refusal, nil
	}
	delegated := func(name, to string) string {
		return fmt.Sprintf("The challenge of %s is answered in %s through a CNAME, and %s does not manage that zone.", name, to, next.Name)
	}
	domains, names := dnsplan.Domains(c.Names)
	var missing []string
	for _, d := range domains {
		refusal, err := resolve(names[d], profiles, answers)
		if err != nil {
			return "", false, err
		}
		if refusal != nil && refusal.Lookup {
			present, err := resolve(names[d], c.profiles, nil)
			if err != nil {
				return "", false, err
			}
			if present != nil && len(present.Uncovered) != 0 {
				if next.Method != "" || next.Delegation != nil || slices.ContainsFunc(old.Zones, func(z string) bool { return dnsplan.ZoneOf(z, next.Zones) == "" }) {
					return delegated(d, "the zone "+strings.Join(old.Zones, ", ")), dnsplan.ZoneOf(d, next.Zones) != "", nil
				}
				continue
			}
			if refusal, err = resolve(names[d], profiles, nil); err != nil {
				return "", false, err
			}
		}
		switch {
		case refusal == nil:
		case refusal.Delegated != "":
			return delegated(d, refusal.Delegated), dnsplan.ZoneOf(d, next.Zones) != "", nil
		case refusal.Delegation != nil:
			return fmt.Sprintf("%s needs a CNAME record at %s that points to %s. Create it first.", next.Name, refusal.Delegation.Name, refusal.Delegation.Target), true, nil
		case len(refusal.Uncovered) != 0:
			missing = append(missing, refusal.Uncovered...)
		default:
			return strings.ToUpper(refusal.Msg[:1]) + refusal.Msg[1:] + ".", false, nil
		}
	}
	if len(missing) != 0 {
		return fmt.Sprintf("%s does not cover %s.", next.Name, someOf(missing)), false, nil
	}
	return "", false, nil
}

// challengeAnswers holds what DNS said about the challenge names, because
// nobody waits for DNS inside a transaction. A name without an answer is a
// failed lookup.
type challengeAnswers struct {
	mu   sync.Mutex
	ask  dnsplan.CNAMEs // nil once all were asked
	seen map[string]challengeAnswer
}

type challengeAnswer struct {
	target string
	found  bool
}

func (*challengeAnswers) Configured() bool { return true }

func (c *challengeAnswers) CNAME(ctx context.Context, name string) (string, bool, error) {
	c.mu.Lock()
	known, ok := c.seen[name]
	ask := c.ask
	c.mu.Unlock()
	if ok {
		return known.target, known.found, nil
	}
	if ask == nil {
		return "", false, errors.New("DNS gave no answer")
	}
	target, found, err := ask.CNAME(ctx, name)
	if err == nil {
		c.mu.Lock()
		c.seen[name] = challengeAnswer{target, found}
		c.mu.Unlock()
	}
	return target, found, err
}

// challengeAnswers asks DNS where the challenges of all certificates of a
// profile are answered. Without a resolver, or after ten seconds, the rest
// stays unanswered.
func (a Acting) challengeAnswers(ctx context.Context, profileID string) (*challengeAnswers, error) {
	s, out := a.s, &challengeAnswers{seen: map[string]challengeAnswer{}}
	if !s.Resolver.Configured() {
		return out, nil
	}
	if err := requireGlobalAdministrator(ctx, s.DB.SQL(), a.who.ID); err != nil {
		return nil, err
	}
	names, err := store.NamesOfDNSProfile(ctx, s.DB.SQL(), profileID)
	if err != nil {
		return nil, err
	}
	out.ask = s.Resolver
	limited, cancel := clock.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	domains, _ := dnsplan.Domains(names)
	next := make(chan string, len(domains))
	for _, d := range domains {
		next <- d
	}
	close(next)
	var workers sync.WaitGroup
	failed := make([]error, min(16, len(domains)))
	for i := range failed {
		workers.Go(func() {
			defer processwork.Contain(ctx, &failed[i])
			for d := range next {
				// Without a profile this only looks where the challenge leads.
				_, _ = dnsplan.Resolve(limited, []string{d}, nil, out)
			}
		})
	}
	workers.Wait()
	out.ask = nil
	return out, errors.Join(append(failed, ctx.Err())...)
}
