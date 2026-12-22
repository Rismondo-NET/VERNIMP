package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/discovery"
	"github.com/Rismondo-NET/VERNIMP/internal/retention"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// RetentionActor is who deletes on schedule, as the audit log shows it.
const RetentionActor = "system:retention"

const (
	// cleanupMinimumAge protects what was only just archived or stored, however
	// long ago it expired. It also outlasts the time in which an order counts
	// toward the limits of a public CA.
	cleanupMinimumAge = 14 * 24 * time.Hour
	// maxCleanupObjects bounds one pass. The rest follows an hour later.
	maxCleanupObjects = 100
	maxExpiredItems   = 500
	// An approval names a certificate and up to this many of its versions.
	maxExpiredVersions = 19
)

// What happens to an expired certificate or key next.
const (
	ExpiredScheduled = "scheduled" // its time has not come
	ExpiredDue       = "due"       // the next pass deletes it
	ExpiredHeld      = "held"      // its time has come, but something needs it
	ExpiredUnlimited = "unlimited" // it stays without limit
)

// What goes next.
const (
	GoesKey         = "key"         // the private key of a version
	GoesRecord      = "record"      // the version with its deliveries and orders
	GoesCertificate = "certificate" // an archived certificate, before its last versions
)

// ExpiredItem is one expired version and what is deleted next about it.
type ExpiredItem struct {
	CertificateID   string    `json:"certificateId"`
	CertificateName string    `json:"certificateName"`
	Environment     string    `json:"environment"`
	VersionID       string    `json:"versionId"`
	VersionNumber   int       `json:"versionNumber"`
	Fingerprint     string    `json:"fingerprint"`
	Expired         time.Time `json:"expiredAt"`
	Goes            string    `json:"goes"`
	// Decides is the environment whose period applies. It differs from the
	// certificate's own if its CA or a target belongs to another one.
	Decides string `json:"decidedBy"`
	// After is when it goes, omitted without limit.
	After  *time.Time `json:"goesAfter,omitempty"`
	State  string     `json:"state"`
	Reason string     `json:"reason,omitempty"`
	// Erasable says that a person can erase the private key now, with an
	// approval that names it. Only for production without limit.
	Erasable bool `json:"erasable"`

	version     retention.ExpiredVersion
	recordAfter *time.Time
	recordHeld  bool
	// production rules apply, whichever environment decides the period
	production bool
}

func (i ExpiredItem) recordDue(now time.Time) bool {
	return i.recordAfter != nil && !now.Before(*i.recordAfter)
}

// ExpiredReport previews what goes. It changes nothing.
type ExpiredReport struct {
	CleanupSchedule
	Policy    RetentionPolicy `json:"policy"`
	Generated time.Time       `json:"generatedAt"`
	// Counts by state cover everything. Items are limited to the first ones.
	Counts map[string]int `json:"counts"`
	// Kept counts what has piled up without limit, by the environment that decides.
	Kept  map[string]RetentionEffect `json:"keptWithoutLimit"`
	Items []ExpiredItem              `json:"items"`
}

// ExpiredCertificates previews what the retention of expired certificates
// deletes, when, and what keeps the rest.
func (a Acting) ExpiredCertificates(ctx context.Context) (ExpiredReport, error) {
	out := ExpiredReport{Counts: map[string]int{ExpiredScheduled: 0, ExpiredDue: 0, ExpiredHeld: 0, ExpiredUnlimited: 0}, Items: []ExpiredItem{}}
	if err := a.allow(authz.Manage); err != nil {
		return out, err
	}
	q := a.s.DB.SQL()
	if err := requireGlobalAdministrator(ctx, q, a.who.ID); err != nil {
		return out, err
	}
	policy, err := a.s.retentionPolicy(ctx, q)
	if err != nil {
		return out, err
	}
	if out.CleanupSchedule, err = certificateRetention.read(ctx, q); err != nil {
		return out, err
	}
	if policy.unlimited() {
		out.Next = nil
	}
	out.Policy, out.Generated = policy.RetentionPolicy, a.s.Clock.Now()
	expired, err := a.s.expired(ctx, q, "", policy)
	if err != nil {
		return out, err
	}
	for _, i := range expired.items {
		out.Counts[i.State]++
	}
	out.Kept = expired.kept
	out.Items = append(out.Items, expired.items[:min(len(expired.items), maxExpiredItems)]...)
	return out, nil
}

type expiredCertificates struct {
	items []ExpiredItem
	kept  map[string]RetentionEffect
}

// expired lists every expired version that can go under the policy, the next
// ones first. The newest version of a certificate that is not archived is
// never among them. An empty id means every certificate.
func (s *Service) expired(ctx context.Context, q store.Querier, id string, policy retentionInForce) (expiredCertificates, error) {
	out := expiredCertificates{kept: map[string]RetentionEffect{store.EnvLab: {}, store.EnvStaging: {}, store.EnvProduction: {}}}
	now := s.Clock.Now()
	versions, err := retention.ExpiredVersions(ctx, q, id, now)
	if err != nil || len(versions) == 0 {
		return out, err
	}
	of := map[string][]retention.ExpiredVersion{}
	for _, v := range versions {
		of[v.CertificateID] = append(of[v.CertificateID], v)
	}
	uses, err := retention.ReadUses(ctx, q, now)
	if err != nil {
		return out, err
	}
	archived, err := retention.ArchivedSince(ctx, q)
	if err != nil {
		return out, err
	}
	belongs, err := certificateEnvironments(ctx, q, id)
	if err != nil {
		return out, err
	}
	certs, err := store.ListRecordedCertificates(ctx, q)
	if err != nil {
		return out, err
	}
	var records []string
	for _, c := range certs {
		if len(of[c.ID]) == 0 {
			continue
		}
		in, unknown, err := s.retentionEnvironments(ctx, q, c, belongs[c.ID])
		if err != nil {
			return out, err
		}
		periods := policy.longest(in)
		var items []ExpiredItem
		check := false
		for _, v := range of[c.ID] {
			if v.Newest && !c.Archived {
				continue
			}
			whole := v.Newest && !c.Deleted
			since, last := v.Created, v.NotAfter
			if whole {
				// Its definition goes with it, once everything has expired.
				last = v.LastExpiry
				if at := archived[c.ID]; at.After(since) {
					since = at
				}
			}
			i := ExpiredItem{CertificateID: c.ID, CertificateName: c.Name, Environment: c.Environment, VersionID: v.ID, VersionNumber: v.Number,
				Fingerprint: v.Fingerprint, Expired: v.NotAfter, version: v, production: in&inProduction != 0, recordAfter: goesAfter(last, periods.RecordDays, since)}
			decidesRecord := policy.decides(in, func(p RetentionPeriods) *int { return p.RecordDays })
			switch {
			case v.SecretID != "":
				i.Goes, i.After = GoesKey, goesAfter(v.NotAfter, periods.KeyDays, since)
				i.Decides = policy.decides(in, func(p RetentionPeriods) *int { return p.KeyDays })
			case whole:
				i.Goes, i.After, i.Decides = GoesCertificate, i.recordAfter, decidesRecord
			default:
				i.Goes, i.After, i.Decides = GoesRecord, i.recordAfter, decidesRecord
			}
			if v.SecretID != "" && periods.KeyDays == nil {
				e := out.kept[i.Decides]
				e.Keys++
				out.kept[i.Decides] = e
			}
			if periods.RecordDays == nil {
				e := out.kept[decidesRecord]
				e.Certificates++
				out.kept[decidesRecord] = e
			}
			switch {
			case i.After == nil:
				i.State = ExpiredUnlimited
				i.Erasable = i.Goes == GoesKey && i.production && !now.Before(since.Add(cleanupMinimumAge))
			case now.Before(*i.After):
				i.State = ExpiredScheduled
			default:
				i.State = ExpiredDue
			}
			if i.State == ExpiredDue || i.Erasable {
				check = true
				i.Reason = uses.Of(v.ID, v.Fingerprint)
				if i.Goes == GoesCertificate {
					// Every key of the certificate goes with its definition.
					for _, other := range of[c.ID] {
						if i.Reason == "" {
							i.Reason = uses.Of(other.ID, other.Fingerprint)
						}
					}
				}
				if i.Reason == "" && unknown {
					i.Reason = "VERNIMP cannot tell to which environment its CA belongs."
				}
				if i.State == ExpiredDue && i.Goes != GoesCertificate && i.recordDue(now) {
					records = append(records, v.ID)
				}
			}
			items = append(items, i)
		}
		if check {
			if err := s.holdExpired(ctx, q, c, items); err != nil {
				return out, err
			}
		}
		out.items = append(out.items, items...)
	}
	holds := map[string]string{}
	if len(records) > 0 {
		if holds, err = retention.RecordHolds(ctx, q, s.Adapters, records); err != nil {
			return out, err
		}
	}
	for n := range out.items {
		i := &out.items[n]
		if why := holds[i.VersionID]; why != "" {
			// The private key goes all the same.
			i.recordHeld = true
			if i.Goes == GoesRecord && i.Reason == "" {
				i.Reason = why
			}
		}
		if i.Reason != "" {
			i.Erasable = false
			if i.State == ExpiredDue {
				i.State = ExpiredHeld
			}
		}
	}
	order := map[string]int{ExpiredDue: 0, ExpiredHeld: 1, ExpiredScheduled: 2, ExpiredUnlimited: 3}
	slices.SortStableFunc(out.items, func(a, b ExpiredItem) int {
		if order[a.State] != order[b.State] {
			return order[a.State] - order[b.State]
		}
		if a.After != nil && b.After != nil {
			return a.After.Compare(*b.After)
		}
		return a.Expired.Compare(b.Expired)
	})
	return out, nil
}

// decides names the environment whose period is the longest. Production comes
// first among equals.
func (r retentionInForce) decides(in environments, days func(RetentionPeriods) *int) string {
	longest := days(r.longest(in))
	for _, e := range []struct {
		environments
		name    string
		periods RetentionPeriods
	}{{inProduction, store.EnvProduction, r.Production}, {inStaging, store.EnvStaging, r.Staging}, {inLab, store.EnvLab, r.Lab}} {
		if in&e.environments == 0 {
			continue
		}
		if d := days(e.periods); d == nil && longest == nil || d != nil && longest != nil && *d == *longest {
			return e.name
		}
	}
	return store.EnvProduction
}

func goesAfter(expired time.Time, days *int, since time.Time) *time.Time {
	if days == nil {
		return nil
	}
	at := expired.AddDate(0, 0, *days)
	if earliest := since.Add(cleanupMinimumAge); at.Before(earliest) {
		at = earliest
	}
	return &at
}

// certificateEnvironments collects the environments of everything a
// certificate is or was connected with: its CA and the ones that issued older
// versions, and the targets of its bindings and deliveries.
func certificateEnvironments(ctx context.Context, q store.Querier, id string) (map[string]environments, error) {
	rows, err := q.QueryContext(ctx, `SELECT id,environment FROM certificates WHERE ?1 IN ('',id)
		UNION SELECT c.id,p.environment FROM certificates c JOIN ca_profiles p ON p.id=c.ca_profile_id WHERE ?1 IN ('',c.id)
		UNION SELECT o.certificate_id,p.environment FROM acme_orders o JOIN ca_profiles p ON p.id=o.ca_profile_id WHERE ?1 IN ('',o.certificate_id)
		UNION SELECT v.certificate_id,p.environment FROM versions v JOIN adcs_requests r ON r.job_id=v.order_id JOIN ca_profiles p ON p.id=r.ca_profile_id WHERE ?1 IN ('',v.certificate_id)
		UNION SELECT v.certificate_id,p.environment FROM versions v JOIN issuing_ca_versions i ON i.version_id=v.id JOIN issuing_ca_generations g ON g.id=i.generation_id
			JOIN ca_profiles p ON p.id=g.ca_profile_id WHERE ?1 IN ('',v.certificate_id)
		UNION SELECT t.certificate_id,c.environment FROM (SELECT certificate_id,consumer_id FROM deployments UNION SELECT certificate_id,consumer_id FROM bindings) t
			JOIN consumers c ON c.id=t.consumer_id WHERE ?1 IN ('',t.certificate_id)
		UNION SELECT t.certificate_id,p.environment FROM (SELECT certificate_id,consumer_id FROM deployments UNION SELECT certificate_id,consumer_id FROM bindings) t
			JOIN consumers c ON c.id=t.consumer_id JOIN connection_profiles p ON p.id=c.connection_profile_id WHERE ?1 IN ('',t.certificate_id)`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]environments{}
	for rows.Next() {
		var certificate, environment string
		if err := rows.Scan(&certificate, &environment); err != nil {
			return nil, err
		}
		out[certificate] |= environmentOf(environment)
	}
	return out, rows.Err()
}

// retentionEnvironments adds what only the root of a manual certificate says.
// unknown means that it could not be read. Such a certificate stays.
func (s *Service) retentionEnvironments(ctx context.Context, q store.Querier, c store.Certificate, in environments) (all environments, unknown bool, err error) {
	if in == 0 {
		in = inProduction
	}
	ca, err := store.GetCAProfile(ctx, q, c.CAProfileID)
	if err != nil {
		return in, false, err
	}
	if ca.Source != store.CASourceManual || in&inProduction != 0 {
		return in, false, nil
	}
	scope, err := s.certificateDeletionScope(ctx, q, c)
	if err != nil {
		if ctx.Err() != nil {
			return in, false, ctx.Err()
		}
		return in | inProduction, true, nil
	}
	if scope.CAProduction {
		in |= inProduction
	}
	return in, false, nil
}

// holdExpired keeps the expired versions of a certificate while work on it is
// open. A job can name a version without VERNIMP knowing which one it reads.
func (s *Service) holdExpired(ctx context.Context, q store.Querier, c store.Certificate, items []ExpiredItem) error {
	use, err := store.GetCertificateUse(ctx, q, c.ID, approval.ActionExpiredKeyErase, s.Clock.Now())
	if err != nil {
		return err
	}
	reason := ""
	switch {
	case use.OpenJobs > 0:
		reason = "A job for this certificate is queued, running or waiting for attention."
	case use.OpenOrders > 0:
		reason = "An order at the CA is not settled."
	case use.OpenRequests > 0:
		reason = "A certificate request for it is open."
	case use.PendingCSRs > 0:
		reason = "A signing request waits for its certificate."
	case use.Switches > 0:
		reason = "A binding was switched to another certificate that is not delivered yet."
	default:
		unresolved, err := s.unresolvedIssuance(ctx, q, c.ID)
		if err != nil {
			return err
		}
		if unresolved > 0 {
			reason = "The CA may still hold a certificate of an order that ended."
		}
	}
	for n := range items {
		i := &items[n]
		if i.Reason == "" && i.State != ExpiredScheduled {
			i.Reason = reason
		}
		if i.Reason == "" && i.State == ExpiredDue && i.Goes == GoesCertificate {
			holds, err := s.certificateHolds(ctx, q, c)
			if err != nil {
				return err
			}
			if len(holds) > 0 {
				i.Reason = holds[0].Message
			}
		}
	}
	return nil
}

// erasableVersions are the versions of one production certificate whose keys
// stay without limit and that a person can erase now, as many as one approval
// can name.
func (s *Service) erasableVersions(ctx context.Context, q store.Querier, id string) (store.Certificate, []retention.ExpiredVersion, error) {
	c, err := store.GetCertificate(ctx, q, id)
	if err != nil {
		return c, nil, err
	}
	if c.Deleted {
		return c, nil, errDeleted()
	}
	policy, err := s.retentionPolicy(ctx, q)
	if err != nil {
		return c, nil, err
	}
	expired, err := s.expired(ctx, q, id, policy)
	if err != nil {
		return c, nil, err
	}
	var out []retention.ExpiredVersion
	for _, i := range expired.items {
		if i.Erasable && len(out) < maxExpiredVersions {
			out = append(out, i.version)
		}
	}
	return c, out, nil
}

func versionIDs(versions []retention.ExpiredVersion) []string {
	out := make([]string, len(versions))
	for i, v := range versions {
		out[i] = v.ID
	}
	return out
}

func (s *Service) expiredKeyScope(ctx context.Context, q store.Querier, id string) (approval.Scope, error) {
	c, versions, err := s.erasableVersions(ctx, q, id)
	if errors.Is(err, store.ErrNotFound) {
		return approval.Scope{}, invalid("unknown certificate")
	}
	if err != nil {
		return approval.Scope{}, err
	}
	if len(versions) == 0 {
		return approval.Scope{}, conflictf("no expired key of this certificate can be erased by hand now")
	}
	return s.expiredScope(ctx, q, c, versions)
}

// expiredScope is a production scope: only production keys are erased by hand.
// It names what makes the certificate production, its targets included.
func (s *Service) expiredScope(ctx context.Context, q store.Querier, c store.Certificate, versions []retention.ExpiredVersion) (approval.Scope, error) {
	scope, err := s.certificateDeletionScope(ctx, q, c)
	if err != nil {
		return scope, err
	}
	scope.Action, scope.Versions = approval.ActionExpiredKeyErase, versionIDs(versions)
	production, err := approval.ProductionObjects(ctx, q, scope)
	if err != nil || len(production) > 0 {
		return scope, err
	}
	// It is production through a target or through the CA of an older version.
	rows, err := q.QueryContext(ctx, `SELECT DISTINCT consumer_id FROM (SELECT certificate_id,consumer_id FROM deployments
		UNION SELECT certificate_id,consumer_id FROM bindings) WHERE certificate_id=? ORDER BY consumer_id`, c.ID)
	if err != nil {
		return scope, err
	}
	defer rows.Close()
	for rows.Next() {
		var consumer string
		if err := rows.Scan(&consumer); err != nil {
			return scope, err
		}
		scope.Consumers = append(scope.Consumers, consumer)
	}
	if err := rows.Err(); err != nil {
		return scope, err
	}
	if production, err = approval.ProductionObjects(ctx, q, scope); err == nil && len(production) == 0 {
		scope.CAProduction = true
	}
	return scope, err
}

// EraseExpiredKeys erases the keys of exactly these expired production versions
// now. It spends a single-use approval that names the certificate and each
// version. The versions, their history and the certificate stay.
func (a Acting) EraseExpiredKeys(ctx context.Context, id string, versions []string) (int, error) {
	if err := a.allowCertificateDeletion(ctx); err != nil {
		return 0, err
	}
	s := a.s
	if err := s.checkRestore(ctx); err != nil {
		return 0, err
	}
	if !s.approvalSchedule.mu.TryLock() {
		return 0, conflictf("the renewal scheduler is checking certificates. Try again shortly")
	}
	defer s.approvalSchedule.mu.Unlock()
	intended, erased := false, 0
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := s.checkRestoreIn(ctx, tx); err != nil {
			return err
		}
		if err := requireGlobalAdministrator(ctx, tx, a.who.ID); err != nil {
			return err
		}
		c, now, err := s.erasableVersions(ctx, tx, id)
		if err != nil {
			return err
		}
		have, asked := versionIDs(now), slices.Clone(versions)
		slices.Sort(have)
		slices.Sort(asked)
		if len(asked) == 0 || !slices.Equal(have, asked) {
			return conflictf("the expired keys of %q changed since you opened this. Review them again", c.Name)
		}
		scope, err := s.expiredScope(ctx, tx, c, now)
		if err != nil {
			return err
		}
		if _, err := s.Approvals.Admit(ctx, tx, scope, a.who.ID, "expired-keys:"+c.ID); err != nil {
			return err
		}
		erased = len(now)
		intended, err = s.eraseVersionKeys(ctx, tx, a.who.ID, c.ID, now)
		return err
	})
	if err = s.settleErasure(ctx, intended, err); err != nil {
		return 0, err
	}
	return erased, nil
}

func (s *Service) eraseVersionKeys(ctx context.Context, tx *sql.Tx, actor, certificate string, versions []retention.ExpiredVersion) (intended bool, err error) {
	keys := keyDeletion{CertificateID: certificate}
	for _, v := range versions {
		keys.Keys = append(keys.Keys, deletedKey{SecretID: v.SecretID, SealedFor: v.SealedFor, VersionID: v.ID, Fingerprint: v.Fingerprint})
	}
	if err := s.checkCertificateKeys(ctx, tx, keys); err != nil {
		return false, err
	}
	for _, k := range keys.Keys {
		if err := store.ReleaseKey(ctx, tx, k.SecretID); err != nil {
			return false, err
		}
	}
	return true, s.deleteCertificateKeys(ctx, tx, actor, keys)
}

// CleanupExpired is one pass over expired certificates: private keys first,
// then records. Each object has its own transaction, which reads the policy,
// the approval for production and everything that needs the object again.
func (s *Service) CleanupExpired(ctx context.Context) error {
	if err := s.checkRestore(ctx); err != nil {
		if errors.Is(err, ErrConflict) {
			return nil // while a restore or an update is open nothing is deleted
		}
		return err
	}
	var policy retentionInForce
	planned, err := s.cleanupDue(ctx, certificateRetention, func(ctx context.Context, q store.Querier) (bool, error) {
		var err error
		policy, err = s.retentionPolicy(ctx, q)
		return !policy.unlimited(), err
	})
	if err != nil || planned.IsZero() {
		return err
	}
	result := CleanupRun{At: s.Clock.Now()}
	left, stopped := maxCleanupObjects, false
	more := false
	var errs []error
	for _, records := range []bool{false, true} {
		expired, err := s.expired(ctx, s.DB.SQL(), "", policy)
		if err != nil {
			errs = append(errs, err)
			break
		}
		for _, i := range expired.items {
			if stopped || i.State != ExpiredDue || (i.Goes != GoesKey) != records {
				continue
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if left == 0 {
				more = true
				break
			}
			left--
			done, err := s.deleteExpired(ctx, i, policy)
			if errors.Is(err, errRetentionChanged) {
				stopped = true
				continue
			}
			if err != nil {
				result.Failed++
				errs = append(errs, fmt.Errorf("certificate %s: %w", i.CertificateID, err))
				continue
			}
			if !done {
				continue
			}
			switch i.Goes {
			case GoesKey:
				result.Keys++
			case GoesCertificate:
				more = true // its versions follow
			case GoesRecord:
				result.Certificates++
			}
		}
	}
	return errors.Join(append(errs, certificateRetention.finish(ctx, s.DB.SQL(), result, planned, more && !stopped))...)
}

type retentionError string

func (e retentionError) Error() string { return string(e) }

// errRetentionChanged ends a pass whose policy or approval is not in force any
// more.
const errRetentionChanged = retentionError("the retention policy changed")

// deleteExpired deletes one object in one transaction, if it is still due.
func (s *Service) deleteExpired(ctx context.Context, planned ExpiredItem, policy retentionInForce) (done bool, err error) {
	s.approvalSchedule.mu.Lock()
	defer s.approvalSchedule.mu.Unlock()
	intended := false
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := s.checkRestoreIn(ctx, tx); err != nil {
			return err
		}
		current, err := s.retentionPolicy(ctx, tx)
		if err != nil {
			return err
		}
		if !current.equal(policy) {
			return errRetentionChanged
		}
		expired, err := s.expired(ctx, tx, planned.CertificateID, current)
		if err != nil {
			return err
		}
		n := slices.IndexFunc(expired.items, func(i ExpiredItem) bool { return i.VersionID == planned.VersionID })
		if n < 0 || expired.items[n].State != ExpiredDue || expired.items[n].Goes != planned.Goes {
			return nil
		}
		if planned.Goes == GoesCertificate && slices.ContainsFunc(expired.items, func(i ExpiredItem) bool { return i.version.SecretID != "" }) {
			return nil // each key goes first, by its own rules
		}
		item, grant := expired.items[n], ""
		if item.production {
			grant = current.Grant
			if err := s.Approvals.RecordRetention(ctx, tx, RetentionActor, grant, item.CertificateID, item.VersionID, item.Goes); err != nil {
				return err
			}
		}
		done = true
		switch item.Goes {
		case GoesKey:
			intended, err = s.eraseVersionKeys(ctx, tx, RetentionActor, item.CertificateID, []retention.ExpiredVersion{item.version})
			return err
		case GoesRecord:
			return s.deleteRecord(ctx, tx, item, grant)
		}
		plan, c, err := s.certificateDeletion(ctx, tx, item.CertificateID)
		if err != nil {
			return err
		}
		if len(plan.Holds) > 0 {
			return conflictf("%q is needed again", c.Name)
		}
		intended, err = s.deletePlannedCertificate(ctx, tx, RetentionActor, plan, c, grant)
		return err
	})
	if err = s.settleErasure(ctx, intended, err); err != nil {
		return false, err
	}
	return done, nil
}

// deleteRecord deletes the version and says in the audit log what it was.
func (s *Service) deleteRecord(ctx context.Context, tx *sql.Tx, i ExpiredItem, grant string) error {
	v, err := store.GetVersion(ctx, tx, i.VersionID)
	if err != nil {
		return err
	}
	removed, err := retention.DeleteRecord(ctx, tx, i.version, discovery.CTIdentity(v.LeafPEM))
	if err != nil {
		return err
	}
	return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: RetentionActor, Action: "certificate.version_deleted", ObjectType: "certificate", ObjectID: i.CertificateID,
		Detail: map[string]any{"name": i.CertificateName, "environment": i.Environment, "version": i.VersionID, "number": i.VersionNumber,
			"fingerprint": i.Fingerprint, "serial": i.version.Serial, "not_after": i.Expired.UTC().Format(time.RFC3339),
			"deliveries_deleted": removed.Deliveries, "jobs_deleted": removed.Jobs, "copies_left": removed.Copies, "approval": grant}})
}
