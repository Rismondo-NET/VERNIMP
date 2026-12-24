package lifecycle

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsplan"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// chooseDNS decides, once for each zone that several DNS providers list, which
// of them answers: the one the person chose, else one the certificate needs
// anyway, else the one that last issued for the zone, else the one that last
// passed its test, else the person is asked. Then it checks all names with the
// providers of the whole certificate. A choice that does not fit the others is
// refused at the name and never replaced.
func (s *Service) chooseDNS(ctx context.Context, out *SetupCheck, all []store.DNSProfile, in SetupInput) error {
	type contest struct {
		ids, picked []string
		ask         bool
	}
	zones, order, set := map[string]*contest{}, []string{}, []string{}
	add := func(ids ...string) {
		for _, id := range ids {
			if !slices.Contains(set, id) {
				set = append(set, id)
			}
		}
	}
	for _, n := range out.Names {
		if n.DNSProfileID != "" {
			add(n.DNSProfileID)
		} else if len(n.Choices) != 0 && zones[n.Zone] == nil {
			z := &contest{}
			for _, c := range n.Choices {
				z.ids = append(z.ids, c.ID)
			}
			zones[n.Zone], order = z, append(order, n.Zone)
		}
	}
	for _, zone := range order {
		z := zones[zone]
		if id := in.DNSChoices[zone]; slices.Contains(z.ids, id) {
			z.picked, z.ask = []string{id}, true
		} else { // A saved plan has the providers of all its zones in one list.
			z.picked = slices.DeleteFunc(slices.Clone(in.Plan.DNSProfileIDs), func(id string) bool { return !slices.Contains(z.ids, id) })
		}
		add(z.picked...)
	}
	for _, zone := range order {
		z := zones[zone]
		last, err := s.lastDNS(ctx, z.ids, zone)
		if err != nil {
			return err
		}
		z.ask = z.ask || last == ""
		if len(z.picked) != 0 {
			continue
		}
		if i := slices.IndexFunc(set, func(id string) bool { return slices.Contains(z.ids, id) }); i >= 0 {
			last = set[i]
		}
		if last != "" {
			z.picked = []string{last}
			add(last)
		}
	}
	for i := range out.Names {
		n := &out.Names[i]
		if z := zones[n.Zone]; z != nil && len(z.picked) != 0 {
			n.OK, n.DNSProfileID, n.Reason = true, z.picked[0], ""
		}
	}
	conflict, err := s.checkDNSSet(ctx, out.Names, set, all)
	if err != nil {
		return err
	}
	for i := range out.Names {
		n := &out.Names[i]
		if j := slices.IndexFunc(all, func(p store.DNSProfile) bool { return p.ID == n.DNSProfileID }); j >= 0 {
			n.DNSProfile = all[j].Name
		}
		if z := zones[n.Zone]; z != nil && !z.ask && !conflict {
			n.Zone, n.Choices = "", nil
		}
	}
	if out.CAProfileID != "" {
		out.DNSProfileIDs = set
	}
	return nil
}

// checkDNSSet resolves the names with all providers of the certificate, as the
// order will. conflict says that two of them list the same zone.
func (s *Service) checkDNSSet(ctx context.Context, names []SetupName, set []string, all []store.DNSProfile) (conflict bool, err error) {
	if len(set) < 2 && !slices.ContainsFunc(names, func(n SetupName) bool { return n.OK && len(n.Choices) != 0 }) {
		return false, nil // each name was checked with this provider already
	}
	var wanted []string
	for _, n := range names {
		if n.OK {
			wanted = append(wanted, n.Name)
		}
	}
	var profiles []dnsplan.Profile
	for _, p := range all {
		if slices.Contains(set, p.ID) {
			profiles = append(profiles, s.Issuer.DNSPlanProfile(ctx, p))
		}
	}
	plan, err := dnsplan.Resolve(ctx, wanted, profiles, s.setupCNAMEs())
	var refusal *dnsplan.Error
	if err != nil && !errors.As(err, &refusal) {
		return false, err
	}
	for i := range names {
		n := &names[i]
		if refusal == nil {
			if a := slices.IndexFunc(plan, func(a dnsplan.Assignment) bool { return slices.Contains(a.Names, n.Name) }); n.OK && a >= 0 {
				n.DNSProfileID = plan[a].Profile.ID
			}
			continue
		}
		if !slices.Contains(refusal.Names, n.Name) {
			continue
		}
		n.OK, n.Reason, n.Unchecked = false, refusal.Msg, refusal.Lookup
		if len(refusal.Owners) == 0 {
			continue
		}
		var by []string
		for _, o := range refusal.Owners {
			by = append(by, o.Name)
			if !slices.ContainsFunc(n.Choices, func(c SetupDNS) bool { return c.ID == o.ID }) {
				n.Choices = append(n.Choices, SetupDNS{o.ID, o.Name})
			}
		}
		n.Zone, n.Reason = refusal.Zone, "a certificate can use only one of "+strings.Join(by, " and ")+" for "+refusal.Zone
	}
	return refusal != nil && len(refusal.Owners) != 0, nil
}

// lastDNS is the provider that last issued for the zone, else the one that last
// passed its test, or empty.
func (s *Service) lastDNS(ctx context.Context, ids []string, zone string) (string, error) {
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT p.value,
		COALESCE((SELECT max(r.created_ms) FROM dns_records r JOIN acme_orders o ON o.id=r.order_id WHERE r.dns_profile_id=p.value AND o.state='valid'
			AND substr('.'||lower(rtrim(r.name,'.')),-length(?2))=?2),0),
		COALESCE((SELECT CASE WHEN outcome='ok' THEN seq ELSE 0 END FROM audit_log
			WHERE object_id=p.value AND action='dns_profile.test.finished' ORDER BY seq DESC LIMIT 1),0)
		FROM json_each(?1) p`, store.JSONString(ids), "."+zone)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	best, issued, passed := "", int64(0), int64(0)
	for rows.Next() {
		var id string
		var i, p int64
		if err := rows.Scan(&id, &i, &p); err != nil {
			return "", err
		}
		if cmp.Or(cmp.Compare(i, issued), cmp.Compare(p, passed)) > 0 {
			best, issued, passed = id, i, p
		}
	}
	return best, rows.Err()
}
