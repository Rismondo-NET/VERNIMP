package lifecycle

import (
	"cmp"
	"context"
	"database/sql"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/leafnames"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// certificateRules decide which certificates in use VERNIMP warns about.
type certificateRules []store.HostCertificateChoice

// covers reports whether a choice keeps this place of a certificate quiet.
func covers(c store.HostCertificateChoice, host string, u workerchan.CertificateInUse, p workerchan.PlaceInUse) bool {
	if c.HostID != "" && c.HostID != host {
		return false
	}
	switch c.Covers {
	case store.CoversCertificate:
		return c.Value == u.Fingerprint
	case store.CoversComputer:
		return true
	case store.CoversService:
		return c.Value == p.Service
	case store.CoversIssuer:
		return c.Value == u.Issuer
	}
	return false
}

// warned leaves the places that VERNIMP warns about.
func (r certificateRules) warned(host string, u workerchan.CertificateInUse, places []workerchan.PlaceInUse) (left []workerchan.PlaceInUse) {
	for _, p := range places {
		if !p.Unsure() && !slices.ContainsFunc(r, func(c store.HostCertificateChoice) bool { return covers(c, host, u, p) }) {
			left = append(left, p)
		}
	}
	return left
}

// hostWarning is a certificate that VERNIMP warns about now.
type hostWarning struct {
	workerchan.CertificateInUse
	// places are those that VERNIMP warns about.
	places []workerchan.PlaceInUse
}

type hostCondition struct{ host, condition string }

// warningCheck decides what VERNIMP warns about under given rules. The alerts
// follow it, and the console shows with it what a choice would end.
type warningCheck struct {
	q store.Querier
	// until: a certificate that ends before then is due.
	until time.Time
	// open are the alerts that are open.
	open map[hostCondition]store.Alert
	// places are the unmanaged places of a certificate, read once.
	places map[hostCondition][]workerchan.PlaceInUse
}

func newWarningCheck(ctx context.Context, q store.Querier, policy store.Policy, now time.Time) (*warningCheck, error) {
	alerts, err := store.ListAlertsByState(ctx, q, "open")
	// The agent does not report when a certificate began, so the notice is the
	// full one.
	c := &warningCheck{q, now.Add(policy.ExpiryNotice(0, false)), map[hostCondition]store.Alert{}, map[hostCondition][]workerchan.PlaceInUse{}}
	for _, a := range alerts {
		if a.ObjectType == "worker_host" && (strings.HasPrefix(a.Condition, unmanagedExpiring) || a.Condition == cause.RenewalUnseen) {
			c.open[hostCondition{a.ObjectID, a.Condition}] = a
		}
	}
	return c, err
}

func (c *warningCheck) unmanaged(ctx context.Context, h inspectedHost, u workerchan.CertificateInUse) ([]workerchan.PlaceInUse, error) {
	key := hostCondition{h.id, u.Fingerprint}
	if places, ok := c.places[key]; ok {
		return places, nil
	}
	places, err := unmanagedPlaces(ctx, c.q, h, u)
	if err == nil {
		c.places[key] = places
	}
	return places, err
}

// host lists what VERNIMP warns about on one host.
func (c *warningCheck) host(ctx context.Context, h inspectedHost, rules certificateRules) ([]hostWarning, error) {
	last := func(u workerchan.CertificateInUse) int {
		if _, ok := c.open[hostCondition{h.id, unmanagedExpiring + u.Fingerprint}]; ok {
			return 0
		}
		return 1
	}
	slices.SortFunc(h.uses, func(a, b workerchan.CertificateInUse) int {
		return cmp.Or(last(a)-last(b), a.NotAfter.Compare(b.NotAfter), strings.Compare(a.Fingerprint, b.Fingerprint))
	})
	var out []hostWarning
	for _, u := range h.uses {
		if len(out) >= warningsPerHost && last(u) == 1 {
			break
		}
		if !u.NotAfter.Before(c.until) {
			continue
		}
		if len(rules.warned(h.id, u, u.Places)) == 0 {
			continue
		}
		places, err := c.unmanaged(ctx, h, u)
		if err != nil {
			return nil, err
		}
		if places = rules.warned(h.id, u, places); len(places) > 0 {
			out = append(out, hostWarning{u, places})
		}
	}
	return out, nil
}

// unseenRenewal finds the service of a host that renews its certificate by itself
// while the agent cannot tell which one it uses now. It returns the last one that
// was seen, once that is due, and the name of the service. A certificate that is
// known to be in use there has a warning of its own.
func (c *warningCheck) unseenRenewal(ctx context.Context, h inspectedHost, rules certificateRules) (last workerchan.CertificateInUse, service string, err error) {
	var place workerchan.PlaceInUse
	for _, u := range h.uses {
		for _, p := range u.Places {
			if p.Unsure() && (place.Service == "" || u.NotAfter.After(last.NotAfter)) {
				last, place = u, p
			}
		}
	}
	if place.Service == "" || !last.NotAfter.Before(c.until) ||
		slices.ContainsFunc(rules, func(r store.HostCertificateChoice) bool { return covers(r, h.id, last, place) }) ||
		slices.ContainsFunc(h.uses, func(u workerchan.CertificateInUse) bool {
			return slices.ContainsFunc(u.Places, func(p workerchan.PlaceInUse) bool { return p.Service == place.Service && !p.Unsure() })
		}) {
		return last, "", nil
	}
	// A monitored endpoint or VERNIMP itself can already watch this certificate.
	places, err := c.unmanaged(ctx, h, last)
	if err != nil || !slices.Contains(places, place) {
		return last, "", err
	}
	return last, place.Label, nil
}

// CertificateWarningChoice is an entry of the list of what VERNIMP does not
// warn about.
type CertificateWarningChoice struct {
	store.HostCertificateChoice
	// Name is what people call the service or the certificate.
	Name string
	// Count is how many certificates on computers and on the network it covers now.
	Count int
}

// CertificateWarnings lists everything that VERNIMP does not warn about.
func (s *Service) CertificateWarnings(ctx context.Context) ([]CertificateWarningChoice, error) {
	q := s.DB.SQL()
	choices, err := store.HostCertificateChoices(ctx, q)
	if err != nil {
		return nil, err
	}
	hosts, err := inspectedHosts(ctx, q, "")
	if err != nil {
		return nil, err
	}
	var entries []CertificateWarningChoice
	for _, c := range choices {
		entries = append(entries, CertificateWarningChoice{HostCertificateChoice: c, Name: WarningChoiceName(c)})
	}
	// A certificate counts once for a choice, wherever it was seen.
	counted := map[[4]string]bool{}
	count := func(e *CertificateWarningChoice, fingerprint string) {
		if k := [4]string{e.HostID, e.Covers, e.Value, fingerprint}; !counted[k] {
			counted[k] = true
			e.Count++
		}
	}
	for _, h := range hosts {
		for _, u := range h.uses {
			covered := func(p workerchan.PlaceInUse) bool {
				return slices.ContainsFunc(entries, func(e CertificateWarningChoice) bool { return covers(e.HostCertificateChoice, h.id, u, p) })
			}
			if !slices.ContainsFunc(u.Places, covered) {
				continue
			}
			places, err := unmanagedPlaces(ctx, q, h, u)
			if err != nil {
				return nil, err
			}
			for i := range entries {
				e := &entries[i]
				n := slices.IndexFunc(places, func(p workerchan.PlaceInUse) bool { return covers(e.HostCertificateChoice, h.id, u, p) })
				if n < 0 {
					continue
				}
				count(e, u.Fingerprint)
				switch e.Covers {
				case store.CoversService:
					e.Name = places[n].Label
				case store.CoversCertificate:
					e.Name = plainName(u.Name)
				}
			}
		}
	}
	return entries, s.countFound(ctx, q, choices, entries, count)
}

// countFound adds what the scans found.
func (s *Service) countFound(ctx context.Context, q store.Querier, choices []store.HostCertificateChoice, entries []CertificateWarningChoice, count func(*CertificateWarningChoice, string)) error {
	if s.Discovery == nil || !slices.ContainsFunc(choices, coversNetwork) {
		return nil
	}
	var fingerprints []string
	issuer := false
	for _, c := range choices {
		if coversNetwork(c) {
			fingerprints, issuer = append(fingerprints, c.Value), issuer || c.Covers == store.CoversIssuer
		}
	}
	found, err := s.Discovery.Unheld(ctx, issuer, fingerprints)
	if err != nil {
		return err
	}
	covered, err := foundElsewhere(ctx, q, choices, found)
	if err != nil {
		return err
	}
	for _, f := range found {
		for i := range entries {
			if e := &entries[i]; slices.Contains(covered[f.Fingerprint], e.HostCertificateChoice) {
				count(e, f.Fingerprint)
				if e.Covers == store.CoversCertificate {
					e.Name = plainName(f.Name)
				}
			}
		}
	}
	return nil
}

// WarningChoiceName is what a choice covers as far as the choice itself says it.
func WarningChoiceName(c store.HostCertificateChoice) string {
	switch c.Covers {
	case store.CoversService:
		return workerchan.ServiceLabel(c.Value)
	case store.CoversIssuer:
		return c.Value
	}
	return ""
}

// WarningOption is one way not to be warned about a certificate any more.
type WarningOption struct {
	Covers string `json:"covers"`
	Value  string `json:"value"`
	Name   string `json:"name,omitempty"`
	// Remains are the services on this computer that use the same certificate
	// and keep warning about it.
	Remains []string `json:"remains,omitempty"`
	// Here and Everywhere are what the choice does on this computer and on all.
	Here       WarningEffect `json:"here"`
	Everywhere WarningEffect `json:"everywhere"`
}

// WarningEffect is what changes with a choice.
type WarningEffect struct {
	// Ends is how many of the open warnings end.
	Ends int `json:"ends"`
	// Services become quiet. Only an issuer has them: the other choices say it
	// themselves.
	Services []string `json:"services,omitempty"`
}

// WarningOptions are the ways not to be warned about one certificate in use on
// a computer: each service that warns, its issuer, and only itself. None if
// everything about it is quiet already.
func (s *Service) WarningOptions(ctx context.Context, hostID, fingerprint string) ([]WarningOption, error) {
	q := s.DB.SQL()
	if _, err := workerchan.GetHost(ctx, q, hostID); err != nil {
		return nil, err
	}
	hosts, err := inspectedHosts(ctx, q, "")
	if err != nil {
		return nil, err
	}
	rules, err := store.HostCertificateChoices(ctx, q)
	if err != nil {
		return nil, err
	}
	policy, err := s.Policy(ctx)
	if err != nil {
		return nil, err
	}
	check, err := newWarningCheck(ctx, q, policy, s.Clock.Now())
	if err != nil {
		return nil, err
	}
	out := []WarningOption{}
	var use workerchan.CertificateInUse
	var places []workerchan.PlaceInUse
	before := make([][]hostWarning, len(hosts))
	for i, h := range hosts {
		warnings, err := check.host(ctx, h, rules)
		if err != nil {
			return nil, err
		}
		before[i] = warnings
		if h.id != hostID {
			continue
		}
		if n := slices.IndexFunc(h.uses, func(u workerchan.CertificateInUse) bool { return u.Fingerprint == fingerprint }); n >= 0 {
			use = h.uses[n]
			if places, err = check.unmanaged(ctx, h, use); err != nil {
				return nil, err
			}
			places = certificateRules(rules).warned(hostID, use, places)
		}
	}
	if len(places) == 0 {
		return out, nil
	}
	for _, p := range places {
		if !slices.ContainsFunc(out, func(o WarningOption) bool { return o.Value == p.Service }) {
			out = append(out, WarningOption{Covers: store.CoversService, Value: p.Service, Name: p.Label})
		}
	}
	if use.Issuer != "" {
		out = append(out, WarningOption{Covers: store.CoversIssuer, Value: use.Issuer, Name: use.Issuer})
	}
	out = append(out, WarningOption{Covers: store.CoversCertificate, Value: fingerprint, Name: plainName(use.Name)})
	for i := range out {
		o := &out[i]
		with := append(certificateRules(slices.Clone(rules)), store.HostCertificateChoice{Covers: o.Covers, Value: o.Value})
		o.Remains = serviceLabels(with.warned(hostID, use, places))
		for n, h := range hosts {
			var e WarningEffect
			if len(before[n]) > 0 {
				after, err := check.host(ctx, h, with)
				if err != nil {
					return nil, err
				}
				// Another certificate can take the place of one that ends.
				for _, w := range before[n] {
					_, open := check.open[hostCondition{h.id, unmanagedExpiring + w.Fingerprint}]
					if open && !slices.ContainsFunc(after, func(a hostWarning) bool { return a.Fingerprint == w.Fingerprint }) {
						e.Ends++
					}
				}
			}
			if o.Covers == store.CoversIssuer {
				for _, u := range h.uses {
					if u.Issuer != o.Value {
						continue
					}
					quiet, err := check.unmanaged(ctx, h, u)
					if err != nil {
						return nil, err
					}
					e.Services = append(e.Services, serviceLabels(certificateRules(rules).warned(h.id, u, quiet))...)
				}
			}
			if h.id == hostID {
				o.Here = WarningEffect{e.Ends, distinct(e.Services)}
			}
			o.Everywhere.Ends += e.Ends
			o.Everywhere.Services = distinct(append(o.Everywhere.Services, e.Services...))
		}
	}
	return out, nil
}

func distinct(names []string) []string {
	slices.Sort(names)
	return slices.Compact(names)
}

// HostCertificateState is why VERNIMP does not warn about a certificate of a
// computer, or that it cannot know.
type HostCertificateState struct {
	Fingerprint string `json:"fingerprint"`
	// State is elsewhere, or unsure: the inspection could not tell whether the
	// certificate is still in use.
	State string `json:"state"`
}

// HostCertificateStates explains the certificates of a computer that are quiet
// for another reason than a choice about exactly them or the whole computer.
func (s *Service) HostCertificateStates(ctx context.Context, hostID string) ([]HostCertificateState, error) {
	q := s.DB.SQL()
	out := []HostCertificateState{}
	hosts, err := inspectedHosts(ctx, q, hostID)
	if err != nil || len(hosts) == 0 {
		return out, err
	}
	rules, err := store.HostCertificateChoices(ctx, q)
	if err != nil {
		return nil, err
	}
	for _, u := range hosts[0].uses {
		if len(certificateRules(rules).warned(hostID, u, u.Places)) > 0 {
			continue
		}
		state := HostCertificateState{Fingerprint: u.Fingerprint, State: "elsewhere"}
		if slices.ContainsFunc(u.Places, workerchan.PlaceInUse.Unsure) {
			state.State = "unsure"
		}
		out = append(out, state)
	}
	return out, nil
}

// SetCertificateWarnings stops the warnings that a choice covers, or starts
// them again. The alerts follow at once.
func (a Acting) SetCertificateWarnings(ctx context.Context, c store.HostCertificateChoice, elsewhere bool) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	switch c.Covers {
	case store.CoversCertificate:
		if !hexPin.MatchString(c.Value) {
			return invalid("name the certificate by its SHA-256 fingerprint")
		}
	case store.CoversComputer:
		if c.HostID == "" || c.Value != "" {
			return invalid("name the computer, and no value")
		}
	case store.CoversService:
		if c.Value == "" || !leafnames.ValidLabel(c.Value) {
			return invalid("name the service as the inspection does")
		}
	case store.CoversIssuer:
		if !leafnames.ValidIssuer(c.Value) {
			return invalid("name the issuer as its certificate does")
		}
	default:
		return invalid("covers is certificate, computer, service or issuer")
	}
	now := a.s.Clock.Now()
	policy, err := a.s.Policy(ctx)
	if err != nil {
		return err
	}
	c.Actor, c.Created = a.who.ID, now
	err = a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		// The record is about the computer, or about the settings of all of them.
		event := audit.Event{Actor: a.who.ID, Action: "worker.certificate_warnings_changed", ObjectType: "policy", ObjectID: "certificate_warnings",
			Detail: map[string]any{"handled_elsewhere": elsewhere, "covers": c.Covers}}
		if c.HostID != "" {
			h, err := workerchan.GetHost(ctx, tx, c.HostID)
			if err != nil {
				return err
			}
			if elsewhere && h.State != "active" && h.State != "suspended" {
				return conflictf("Only an enrolled computer has certificates to watch.")
			}
			event.ObjectType, event.ObjectID = "worker_host", c.HostID
		}
		changed, err := store.SetHostCertificateChoice(ctx, tx, c, elsewhere)
		if err != nil || !changed {
			return err
		}
		switch c.Covers {
		case store.CoversCertificate:
			event.Detail["fingerprint"] = c.Value
		case store.CoversComputer:
		default:
			event.Detail["value"] = c.Value
		}
		if err := a.s.Audit.AppendTx(ctx, tx, event); err != nil {
			return err
		}
		return a.s.unmanagedExpiry(ctx, tx, policy, now)
	})
	if err != nil {
		return err
	}
	// The choice is saved. If the alerts of the network can't follow now, the
	// next look at them does it, at most foundEvery later.
	if err := a.s.foundExpiry(ctx, policy, now); err != nil && a.s.Log != nil {
		a.s.Log.Error("the alerts about found certificates do not follow a choice yet", "error", err)
	}
	return nil
}

// plainName is the name of a certificate if a person can use it. Devices and
// connectors have an identifier there.
func plainName(name string) string {
	if len(name) == 36 && strings.Count(name, "-") == 4 && strings.Trim(strings.ToLower(name), "0123456789abcdef-") == "" {
		return ""
	}
	return name
}
