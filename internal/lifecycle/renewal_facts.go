package lifecycle

import (
	"context"
	"database/sql"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/templates"
)

// renewalFacts is what the plans of some certificates are calculated from. It is
// read for all of them at once: more certificates need no more statements, more
// CAs do.
type renewalFacts struct {
	cas      map[string]store.CAProfile
	periods  map[string]time.Duration    // by CA, where the template asks for one
	ordered  map[string]time.Time        // by version, see orderedAt
	info     map[string]acme.RenewalInfo // by version
	early    map[string][]time.Time      // early replacements by certificate
	clocks   map[string]acme.ClockCheck  // by certificate
	gains    map[string]renewalGain      // by version
	leaked   map[string]bool             // by certificate
	restored map[string]restoredTiming
}

// readRenewalFacts reads the facts for the certificates that have an entry in
// versions, their newest one. The caller may know cas, ordered and clocks
// already: what is set in f is not read again.
func (s *Service) readRenewalFacts(ctx context.Context, f renewalFacts, certs []store.Certificate, versions map[string]store.VersionHead) (renewalFacts, error) {
	return s.readRenewalFactsIn(ctx, s.DB.SQL(), f, certs, versions)
}

func (s *Service) readRenewalFactsIn(ctx context.Context, q store.Querier, f renewalFacts, certs []store.Certificate, versions map[string]store.VersionHead) (renewalFacts, error) {
	f.periods = map[string]time.Duration{}
	var err error
	if f.cas == nil {
		cas, err := store.CAProfilesOf(ctx, q, certs)
		if err != nil {
			return f, err
		}
		f.cas = map[string]store.CAProfile{}
		for _, ca := range cas {
			f.cas[ca.ID] = ca
		}
	}
	var managed []store.Certificate
	var ids, versionIDs, windows []string // windows: versions that follow the CA's window
	var issued []store.Version
	for _, c := range certs {
		ca, known := f.cas[c.CAProfileID]
		if !known {
			return f, store.ErrNotFound
		}
		head, ok := versions[c.ID]
		if !ok || ca.Source == store.CASourceManual {
			continue // the days before expiry are the whole plan of a manual one
		}
		managed = append(managed, c)
		ids, versionIDs, issued = append(ids, c.ID), append(versionIDs, head.Version.ID), append(issued, head.Version)
		if c.RenewBeforeDays > 0 {
			continue
		}
		if h, ok := s.issuers().bySource(ca.Source).(issuerRenewalPeriod); !ok {
			windows = append(windows, head.Version.ID)
		} else if _, read := f.periods[ca.ID]; !read {
			if f.periods[ca.ID], err = h.RenewalPeriod(ctx, q, ca.ID); err != nil {
				return f, err
			}
		}
	}
	if len(managed) == 0 {
		return f, nil
	}
	if f.restored == nil {
		if f.restored, err = restoredTimings(ctx, q, ids); err != nil {
			return f, err
		}
	}
	if f.ordered == nil {
		if f.ordered, err = orderTimes(ctx, q, issued); err != nil {
			return f, err
		}
	}
	if len(windows) > 0 {
		if f.info, err = acme.CachedRenewalInfos(ctx, q, windows); err != nil {
			return f, err
		}
		if f.early, err = store.EarlyReplacements(ctx, q, ids); err != nil {
			return f, err
		}
	}
	if f.clocks == nil {
		if f.clocks, err = s.Issuer.CheckClocks(ctx, q, managed); err != nil {
			return f, err
		}
	}
	if f.leaked, err = store.LeakedRequests(ctx, q, ids); err != nil {
		return f, err
	}
	if f.gains, err = renewalGains(ctx, q, versionIDs); err != nil {
		return f, err
	}
	// A shorter renewal is judged together with the one before it.
	var before []string
	for _, g := range f.gains {
		if g.shorter() {
			before = append(before, g.previous)
		}
	}
	if len(before) > 0 {
		earlier, err := renewalGains(ctx, q, before)
		if err != nil {
			return f, err
		}
		for id, g := range earlier {
			f.gains[id] = g
		}
	}
	return f, nil
}

// clockEvidence is when a version was ordered and what is known against the
// clock it was ordered on.
type clockEvidence struct {
	ordered           time.Time
	disagree, setback bool
}

// evidence is what observeRenewalClock would find, without storing it.
func (f renewalFacts) evidence(v store.Version, now time.Time) clockEvidence {
	ordered := f.ordered[v.ID]
	return clockEvidence{ordered: ordered,
		disagree: !v.ClockDisagreement.IsZero() || clockDisagrees(ordered, v.NotBefore, v.NotAfter),
		setback:  !v.ClockSetback.IsZero() || now.Before(ordered.Add(-clockStepTolerance))}
}

// plan is the one calculation of a renewal, for a given default renewal time.
func (f renewalFacts) plan(c store.Certificate, v store.Version, share int, e clockEvidence, now time.Time) RenewalPlan {
	if f.cas[c.CAProfileID].Source == store.CASourceManual {
		return manualRenewalPlan(c, v)
	}
	p := f.correctClock(c, v, f.dated(c, v, share, e), now)
	return f.afterRestore(c, v, p, now)
}

// RenewalPlansForReport calculates the plan of every certificate that has a
// newest version in versions. It uses the scheduler's clock correction without
// persisting observations while reading certificates or downloading a report.
func (s *Service) RenewalPlansForReport(ctx context.Context, certs []store.Certificate, versions map[string]store.VersionHead, now time.Time) (map[string]RenewalPlan, error) {
	return s.renewalPlansForReport(ctx, s.DB.SQL(), certs, versions, now)
}

func (s *Service) renewalPlansForReport(ctx context.Context, q store.Querier, certs []store.Certificate, versions map[string]store.VersionHead, now time.Time) (map[string]RenewalPlan, error) {
	policy, err := store.GetPolicy(ctx, q)
	if err != nil {
		return nil, err
	}
	facts, err := s.readRenewalFactsIn(ctx, q, renewalFacts{}, certs, versions)
	if err != nil {
		return nil, err
	}
	out := make(map[string]RenewalPlan, len(versions))
	for _, c := range certs {
		if head, ok := versions[c.ID]; ok {
			v := head.Version
			out[c.ID] = facts.plan(c, v, policy.RenewalShare, facts.evidence(v, now), now)
		}
	}
	return out, nil
}

// RenewalPlanForReport is RenewalPlansForReport for one certificate.
func (s *Service) RenewalPlanForReport(ctx context.Context, c store.Certificate, v store.Version, now time.Time) (RenewalPlan, error) {
	all, err := s.RenewalPlansForReport(ctx, []store.Certificate{c}, map[string]store.VersionHead{c.ID: {Version: v}}, now)
	return all[c.ID], err
}

// renewalGains compares unattended ACME renewals with the version before each,
// from the same account. A version without such a pair has no entry.
func renewalGains(ctx context.Context, q store.Querier, versionIDs []string) (map[string]renewalGain, error) {
	rows, err := q.QueryContext(ctx, `SELECT v.id,o.ca_profile_id,prev.id,prev.not_before_ms,prev.not_after_ms,v.not_before_ms,v.not_after_ms,
			COALESCE(json_extract(j.params,'$.'||?),'')<>COALESCE(json_extract(pj.params,'$.'||?),'')
		FROM versions v
		JOIN acme_orders o ON o.id=v.order_id AND o.certificate_id=v.certificate_id AND o.state='valid'
		JOIN jobs j ON j.id=o.job_id AND json_extract(j.params,'$.action')=?
		JOIN ca_profiles ca ON ca.id=o.ca_profile_id AND ca.source=?
			AND ca.directory_url=o.directory_url AND ca.account_url=o.account_url AND o.account_url<>''
		JOIN versions prev ON prev.id=(SELECT id FROM versions
			WHERE certificate_id=v.certificate_id AND created_ms<v.created_ms ORDER BY created_ms DESC,rowid DESC LIMIT 1)
		JOIN acme_orders prior ON prior.id=prev.order_id AND prior.certificate_id=prev.certificate_id AND prior.state='valid'
			AND prior.ca_profile_id=o.ca_profile_id AND prior.directory_url=o.directory_url AND prior.account_url=o.account_url
		LEFT JOIN jobs pj ON pj.id=prior.job_id
		WHERE v.id IN (SELECT value FROM json_each(?)) AND v.early_replacement=0`,
		templates.JobVersionParam, templates.JobVersionParam, approval.ActionRenew, store.CASourceACME, store.JSONString(versionIDs))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]renewalGain{}
	for rows.Next() {
		var id string
		var g renewalGain
		var began, before, begins, after int64
		if err := rows.Scan(&id, &g.caProfileID, &g.previous, &began, &before, &begins, &after, &g.templateChanged); err != nil {
			return nil, err
		}
		g.began, g.before, g.begins, g.after = store.T(began), store.T(before), store.T(begins), store.T(after)
		out[id] = g
	}
	return out, rows.Err()
}

// renewalCoverage is what the next renewal of a certificate needs an approval
// for, and the bindings it is delivered to.
type renewalCoverage struct {
	checks   []renewalCoverageCheck
	bindings []RenewalBinding
}

// pairing is a consumer with its bindings for one certificate.
type pairing struct {
	consumer store.Consumer
	bindings []store.Binding
}

// certificatePairings lists the consumers of each certificate by name.
func certificatePairings(ctx context.Context, q store.Querier, certificateIDs []string) (map[string][]pairing, error) {
	consumers, err := store.ListCertificateConsumers(ctx, q, certificateIDs...)
	if err != nil {
		return nil, err
	}
	bindings, err := store.BindingsOfCertificates(ctx, q, certificateIDs)
	if err != nil {
		return nil, err
	}
	byConsumer := map[string][]store.Binding{}
	for _, b := range bindings {
		byConsumer[b.ConsumerID] = append(byConsumer[b.ConsumerID], b)
	}
	out := map[string][]pairing{}
	for _, cn := range consumers {
		for _, b := range byConsumer[cn.ID] {
			list := out[b.CertificateID]
			if len(list) == 0 || list[len(list)-1].consumer.ID != cn.ID {
				list = append(list, pairing{consumer: cn})
			}
			list[len(list)-1].bindings = append(list[len(list)-1].bindings, b)
			out[b.CertificateID] = list
		}
	}
	return out, nil
}

// RenewalApprovals says for each certificate with a plan which approval its next
// renewal is missing. One that needs none has no entry.
func (s *Service) RenewalApprovals(ctx context.Context, certs []store.Certificate, plans map[string]RenewalPlan) (map[string]*RenewalApproval, error) {
	var due []store.Certificate
	for _, c := range certs {
		p, planned := plans[c.ID]
		if planned && !c.Paused && !p.Starts.IsZero() && p.Source != store.CASourceManual {
			due = append(due, c)
		}
	}
	out := map[string]*RenewalApproval{}
	if len(due) == 0 {
		return out, nil
	}
	// One snapshot: who is bound, what is production and which approvals exist
	// belong together.
	err := s.DB.Read(ctx, func(tx *sql.Tx) (err error) {
		out, err = s.renewalNeeds(ctx, tx, due, plans)
		return err
	})
	return out, err
}

func (s *Service) renewalNeeds(ctx context.Context, q store.Querier, due []store.Certificate, plans map[string]RenewalPlan) (map[string]*RenewalApproval, error) {
	out := map[string]*RenewalApproval{}
	coverage, err := s.renewalCoverage(ctx, q, due, false)
	if err != nil {
		return nil, err
	}
	var asked []string
	for _, c := range due {
		if len(coverage[c.ID].checks) > 0 {
			asked = append(asked, c.ID)
		}
	}
	if len(asked) == 0 {
		return out, nil
	}
	standing, err := s.Approvals.StandingForAll(ctx, q, asked)
	if err != nil {
		return nil, err
	}
	for _, id := range asked {
		// Standing grants expire on the server clock. Use the same instant
		// as the scheduler, including clock correction and pacing holds.
		at, grants := plans[id].OrderAt(), standing[id]
		missing := missingAt(coverage[id].checks, grants, later(at, s.Clock.Now()))
		if len(missing) == 0 {
			continue
		}
		need := &RenewalApproval{NeededBy: at, Missing: missing, CurrentApproval: len(grants) > 0, OtherLimits: slices.ContainsFunc(grants, approval.Approval.OtherLimits)}
		if need.CurrentApproval && !grants[0].Expires.IsZero() {
			need.CurrentExpiry = &grants[0].Expires
		}
		out[id] = need
	}
	return out, nil
}

// RenewalApproval is RenewalApprovals for one certificate.
func (s *Service) RenewalApproval(ctx context.Context, c store.Certificate, p RenewalPlan) (*RenewalApproval, error) {
	all, err := s.RenewalApprovals(ctx, []store.Certificate{c}, map[string]RenewalPlan{c.ID: p})
	return all[c.ID], err
}
