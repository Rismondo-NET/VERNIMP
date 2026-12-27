package lifecycle

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cacatalogue"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/reports"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// endedReissues is how many ended reissues the list shows.
const endedReissues = 20

// CAReissueSystem says when a system takes a certificate that is issued now.
type CAReissueSystem struct {
	Paused bool `json:"paused"`
	// OpensAt is when the system can have taken all certificates of the review,
	// nil when none has to wait.
	OpensAt *time.Time `json:"opensAt"`
	// Opens says for each certificate that has to wait when a delivery may start
	// next.
	Opens map[string]time.Time `json:"certificateOpensAt"`
	// Blocked are the certificates whose maintenance window never opens until
	// somebody corrects it. The system takes those in neither at once.
	Blocked []string `json:"certificatesBlocked"`
}

// CAReissueSummary is one reissue in the list.
type CAReissueSummary struct {
	CAReissueHead
	Counts CAReissueCounts `json:"counts"`
}

// CAReissueCounts says how far a reissue is. Each certificate counts once.
type CAReissueCounts struct {
	Total int `json:"total"`
	// Done are replaced, Needs wait for a person, Left were not replaced.
	Done    int `json:"done"`
	Needs   int `json:"needs"`
	Left    int `json:"left"`
	Running int `json:"running"`
	Waiting int `json:"waiting"`
}

func reissueGroup(p CAReissueProgress) string {
	switch {
	case p.Needs != "" || p.State == "failed" || p.State == "attention":
		return "needs"
	case p.State == store.ReissueItemSkipped || p.State == store.ReissueItemStopped:
		return "left"
	case p.State == store.ReissueItemWaiting || p.OpensAt != nil:
		return "waiting"
	case p.State == "ordering" || p.State == "delivering":
		return "running"
	}
	return "done"
}

func countReissue(items []CAReissueProgress) CAReissueCounts {
	out := CAReissueCounts{Total: len(items)}
	of := map[string]*int{"needs": &out.Needs, "left": &out.Left, "waiting": &out.Waiting, "running": &out.Running, "done": &out.Done}
	for _, i := range items {
		*of[i.Group]++
	}
	return out
}

// CAReissueLimits are the limits a CA publishes, for one CA profile. A CA counts
// by its directory and account and knows no profiles.
type CAReissueLimits struct {
	cacatalogue.Limits
	// Directory and Account are the first CA profile of the review at the same
	// directory and with the same account there. What has the same one counts
	// together: certificates for a domain or a set of names by directory, new
	// orders by account.
	Directory string `json:"directory"`
	Account   string `json:"account"`
}

// CAReissueLimit says whether the limits of the target CA can slow the order of
// a certificate down.
type CAReissueLimit struct {
	// Counts is no, yes, or unknown for a CA that publishes no limits.
	Counts string `json:"counts"`
	// Domains are the registered domains and the IP addresses or networks that
	// it counts for.
	Domains []string `json:"domains"`
	// Again says that the CA issued exactly these names before. Such an order
	// counts for that set of names only.
	Again bool `json:"again"`
}

// reissueRevocation is what became of the request to revoke a certificate. Any
// request keeps it from being delivered, whatever the CA said.
func reissueRevocation(ctx context.Context, q store.Querier, fingerprint string) (string, error) {
	state, err := store.ACMERevocationState(ctx, q, fingerprint)
	if err != nil {
		return "", err
	}
	switch state {
	case "revoked", "unknown":
		return state, nil
	case "":
		// Without a request to another CA, it is one of a VERNIMP CA.
		if blocked, err := store.FingerprintDeliveryBlocked(ctx, q, fingerprint); err != nil || !blocked {
			return "", err
		}
		return "revoked", nil
	}
	return "refused", nil
}

// soonestRisk puts what was to be revoked first and then what expires first.
// Without an issued certificate there is nothing at risk.
func soonestRisk(a, b CAReissueCandidate) int {
	rank := func(c CAReissueCandidate) int64 {
		switch {
		case c.NotAfter == nil:
			return 1<<63 - 1
		case c.Revocation != "":
			return int64(slices.Index([]string{"revoked", "unknown", "refused"}, c.Revocation))
		}
		return store.Ms(*c.NotAfter)
	}
	return cmp.Compare(rank(a), rank(b))
}

// limitDomains are what a CA counts the names for: the registered domain, which
// a public suffix is itself, one IPv4 address or the /64 network of an IPv6 one.
func limitDomains(names []string) []string {
	out := []string{}
	for _, name := range names {
		domain := strings.ToLower(strings.TrimPrefix(name, "*."))
		if ip, err := netip.ParseAddr(domain); err == nil {
			if ip = ip.Unmap(); ip.Is6() {
				domain = netip.PrefixFrom(ip.WithZone(""), 64).Masked().String()
			} else {
				domain = ip.String()
			}
		} else if registered, err := publicsuffix.EffectiveTLDPlusOne(domain); err == nil {
			domain = registered
		}
		out = append(out, domain)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// nameSet is the same for the same names in any order and spelling.
func nameSet(names []string) string {
	set := []string{}
	for _, name := range names {
		set = append(set, strings.ToLower(name))
	}
	slices.Sort(set)
	return strings.Join(slices.Compact(set), " ")
}

// reissueTiming adds to a review what decides how long its certificates take.
type reissueTiming struct {
	s   *Service
	out *CAReissueReview
	// scheduleOf and systems are read once, with the first system.
	scheduleOf ScheduleReader
	systems    map[string]store.Consumer
	// issued are the sets of names that each directory issued before.
	issued map[string]map[string]bool
	// first are the first CA profiles of each directory and account.
	first map[string]string
}

// limits are what the CA of a profile publishes, nil if VERNIMP knows none.
func (t *reissueTiming) limits(ca store.CAProfile) *CAReissueLimits {
	entry, _ := cacatalogue.Default().ByDirectory(ca.DirectoryURL)
	if entry.Limits == nil {
		return nil
	}
	first := func(key string) string {
		if t.first == nil {
			t.first = map[string]string{}
		}
		if _, known := t.first[key]; !known {
			t.first[key] = ca.ID
		}
		return t.first[key]
	}
	out := &CAReissueLimits{Limits: *entry.Limits, Directory: first(entry.ID), Account: ca.ID}
	if ca.AccountURL != "" { // Without one, it registers its own with the first order.
		out.Account = first(entry.ID + " " + ca.AccountURL)
	}
	return out
}

func (t *reissueTiming) add(ctx context.Context, q store.Querier, item *CAReissueCandidate, target store.CAProfile) error {
	s, out := t.s, t.out
	if _, known := out.Limits[target.ID]; !known {
		out.Limits[target.ID] = t.limits(target)
	}
	if item.Blocker == "" {
		if err := t.limit(ctx, q, item, target); err != nil {
			return err
		}
	}
	if len(item.Targets) != 0 && t.scheduleOf == nil {
		t.scheduleOf = Schedules(ctx, q)
		t.systems = map[string]store.Consumer{}
	}
	for _, place := range item.Targets {
		c, known := t.systems[place.ConsumerID]
		if !known {
			var err error
			if c, err = store.GetConsumer(ctx, q, place.ConsumerID); err != nil {
				return err
			}
			t.systems[c.ID], out.Systems[c.ID] = c, CAReissueSystem{Paused: c.Paused, Opens: map[string]time.Time{}, Blocked: []string{}}
		}
		rule, err := t.scheduleOf(c, item.CertificateID)
		if err != nil {
			return err
		}
		opens, _, closed := OutsideDeliveryWindow(rule, s.Clock.Now())
		if !closed {
			continue
		}
		system := out.Systems[c.ID]
		if opens.IsZero() {
			system.Blocked = append(system.Blocked, item.CertificateID)
		} else {
			system.Opens[item.CertificateID] = opens
			if system.OpensAt == nil || opens.After(*system.OpensAt) {
				system.OpensAt = &opens
			}
		}
		out.Systems[c.ID] = system
	}
	return nil
}

// limit asks what the order will say: only one that names the certificate it
// replaces (RFC 9773) is outside the limits, and VERNIMP can name only what the
// same account ordered. Whether the CA takes such a name, only its directory says
// when the order is placed.
func (t *reissueTiming) limit(ctx context.Context, q store.Querier, item *CAReissueCandidate, target store.CAProfile) error {
	if target.Source == store.CASourceVernimp {
		item.Limit.Counts = "no"
		return nil
	}
	if t.out.Limits[target.ID] == nil {
		item.Limit.Counts = "unknown"
		return nil
	}
	v, err := store.GetVersion(ctx, q, item.version)
	if err != nil {
		return err
	}
	if names, err := t.s.Issuer.NamesReplaced(ctx, target, item.Names, v); err != nil {
		return err
	} else if names {
		item.Limit.Counts = "no"
		return nil
	}
	known, ok := t.issued[target.DirectoryURL]
	if !ok {
		leaves, err := store.LeavesOrderedAt(ctx, q, target.DirectoryURL)
		if err != nil {
			return err
		}
		known = map[string]bool{}
		for _, pem := range leaves {
			if certs, err := pki.ParseCertificatesPEM([]byte(pem)); err == nil {
				names := slices.Clone(certs[0].DNSNames)
				for _, ip := range certs[0].IPAddresses {
					names = append(names, ip.String())
				}
				known[nameSet(names)] = true
			}
		}
		if t.issued == nil {
			t.issued = map[string]map[string]bool{}
		}
		t.issued[target.DirectoryURL] = known
	}
	item.Limit = CAReissueLimit{Counts: "yes", Domains: limitDomains(item.Names), Again: known[nameSet(item.Names)]}
	return nil
}

// reissueDelivery says how far the newest version of a certificate got. It is
// delivering only while something goes on by itself. What ended without proof
// needs a person. unstarted are its systems that no delivery was started for;
// scheduleOf is only asked about those.
func (s *Service) reissueDelivery(p *CAReissueProgress, version string, b reports.BindingCounts, unstarted []store.UnstartedDelivery, systems map[string]store.Consumer, scheduleOf ScheduleReader) error {
	p.Bindings, p.Verified = b.Total, b.Verified
	if b.Verified+b.Unprobed == b.Total {
		if p.State == "delivering" {
			p.State = "done"
		}
		if b.Unprobed != 0 {
			p.Reason = strings.TrimSpace(p.Reason + " Delivered. Not every place can be checked live.")
		}
		return nil
	}
	p.State, p.Reason = "delivering", ""
	needs := func(format string, args ...any) {
		p.Needs, p.Reason, p.OpensAt = reissueNeedsDelivery, fmt.Sprintf(format, args...), nil
	}
	if b.Failed != 0 {
		needs("The delivery to %s failed. Open the certificate to see why.", countOf(b.Failed, "place", "places"))
		return nil
	}
	unproven := b.NotVerified
	for _, d := range unstarted {
		c, ok := systems[d.ConsumerID]
		if !ok {
			continue
		}
		if c.Paused {
			needs("Delivery to %s is paused. Resume the system.", c.Name)
			return nil
		}
		unproven -= d.Places
		rule, err := scheduleOf(c, d.CertificateID)
		if err != nil {
			return err
		}
		starts, at := s.startsByItself(rule, version, d)
		if !starts {
			needs("The delivery to %s does not start by itself. Open the certificate to see why.", c.Name)
			return nil
		}
		if at != nil && (p.OpensAt == nil || at.After(*p.OpensAt)) {
			p.OpensAt = at
		}
	}
	if unproven > 0 {
		needs("Nothing proves the new certificate on %s, for example after a rollback. Open the certificate to see why.", countOf(unproven, "place", "places"))
	}
	return nil
}

// startsByItself says whether the scheduler starts the first delivery of a
// version to a system, and when that may be if it has to wait for the time. The
// scheduler decides, and this reads what it found: asking its rule again takes
// some thirty reads for every certificate.
func (s *Service) startsByItself(rule Schedule, version string, d store.UnstartedDelivery) (bool, *time.Time) {
	pair := DeliveryPair{ConsumerID: d.ConsumerID, CertificateID: d.CertificateID}
	if noted := s.refusedDeliveries.Load(); d.Held || d.Paused || noted != nil && (*noted)[pair] == version {
		return false, nil
	}
	now := s.Clock.Now()
	if opens, _, closed := OutsideDeliveryWindow(rule, now); closed {
		return !opens.IsZero(), &opens
	}
	// It starts with the next pass. Whatever else keeps it from starting shows
	// when it should have.
	before := now.Add(-setupStartTime)
	_, _, closed := OutsideDeliveryWindow(rule, before)
	return closed || !d.Since.Before(before), nil
}

// CAReissues lists the open reissues and the last ended ones. They span teams,
// so a person whose teams limit what they see gets none.
func (a Acting) CAReissues(ctx context.Context) ([]CAReissueSummary, error) {
	out := []CAReissueSummary{}
	if err := a.allow(authz.Read); err != nil {
		return nil, err
	}
	if _, limited := authz.ReadableTeams(ctx); limited {
		return out, nil
	}
	q := a.s.DB.SQL()
	all, err := store.ListCAReissues(ctx, q, endedReissues)
	if err != nil {
		return nil, err
	}
	for _, r := range all {
		head, err := reissueHead(ctx, q, r)
		if err != nil {
			return nil, err
		}
		items, err := a.s.reissueProgress(ctx, q, r)
		if err != nil {
			return nil, err
		}
		out = append(out, CAReissueSummary{CAReissueHead: head, Counts: countReissue(items)})
	}
	return out, nil
}

// CAReissueByID shows one reissue to everybody who sees all certificates.
func (a Acting) CAReissueByID(ctx context.Context, id string) (*CAReissueView, error) {
	if err := a.allow(authz.Read); err != nil {
		return nil, err
	}
	if _, limited := authz.ReadableTeams(ctx); limited {
		return nil, store.ErrNotFound
	}
	r, err := store.GetCAReissue(ctx, a.s.DB.SQL(), id)
	if err != nil {
		return nil, err
	}
	return a.s.caReissueView(ctx, r)
}
