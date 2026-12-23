package lifecycle

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	// CleanupFirstWait is how long after an upgrade or installation nothing is
	// deleted on schedule, so that the preview can be read first.
	CleanupFirstWait = 14 * 24 * time.Hour
	cleanupEvery     = 24 * time.Hour
	// A pass that is later than this follows a long stop or a clock change.
	// What is in use has to be observed again before anything is deleted.
	cleanupStale = 48 * time.Hour

	maxRetentionDays = 36500
	minHistoryDays   = 7
)

// RetentionPeriods say how many days after its expiry a certificate's private
// key is erased and its record is deleted. Without a value it is kept without
// limit. A record never goes before its key.
type RetentionPeriods struct {
	KeyDays    *int `json:"keyDays"`
	RecordDays *int `json:"recordDays"`
}

// RetentionPolicy is what an administrator chose for each environment.
type RetentionPolicy struct {
	Lab        RetentionPeriods `json:"lab"`
	Staging    RetentionPeriods `json:"staging"`
	Production RetentionPeriods `json:"production"`
}

func (p RetentionPeriods) unlimited() bool { return p.KeyDays == nil && p.RecordDays == nil }

func (p RetentionPeriods) valid() bool {
	within := func(d *int) bool { return d == nil || *d >= 1 && *d <= maxRetentionDays }
	return within(p.KeyDays) && within(p.RecordDays) &&
		(p.RecordDays == nil || p.KeyDays != nil && *p.RecordDays >= *p.KeyDays)
}

// String names the periods, as an approval of them does.
func (p RetentionPeriods) String() string {
	days := func(d *int) string {
		if d == nil {
			return "unlimited"
		}
		return fmt.Sprintf("%d days", *d)
	}
	return "private keys " + days(p.KeyDays) + ", certificates " + days(p.RecordDays)
}

func (p RetentionPeriods) equal(o RetentionPeriods) bool { return p.String() == o.String() }

func (p RetentionPolicy) equal(o RetentionPolicy) bool {
	return p.Lab.equal(o.Lab) && p.Staging.equal(o.Staging) && p.Production.equal(o.Production)
}

func (p RetentionPolicy) unlimited() bool {
	return p.Lab.unlimited() && p.Staging.unlimited() && p.Production.unlimited()
}

// reachesProduction says whether the change can delete production certificates
// earlier. A certificate that also belongs to another environment stays for the
// longest period, so a shorter one there counts as well.
func (p RetentionPolicy) reachesProduction(before RetentionPolicy) bool {
	return !p.Production.unlimited() && (!p.Production.equal(before.Production) || p.shorter(before))
}

// shorter says whether anything goes earlier under p than under before.
func (p RetentionPolicy) shorter(before RetentionPolicy) bool {
	less := func(a, b *int) bool { return a != nil && (b == nil || *a < *b) }
	for _, x := range [][2]RetentionPeriods{{p.Lab, before.Lab}, {p.Staging, before.Staging}, {p.Production, before.Production}} {
		if less(x[0].KeyDays, x[1].KeyDays) || less(x[0].RecordDays, x[1].RecordDays) {
			return true
		}
	}
	return false
}

// longest returns the periods for something that belongs to all of these
// environments: for each value the longest one.
func (p RetentionPolicy) longest(in environments) RetentionPeriods {
	var out RetentionPeriods
	first := true
	longer := func(a, b *int) *int {
		if a == nil || b == nil {
			return nil
		}
		return new(max(*a, *b))
	}
	for _, e := range []struct {
		environments
		RetentionPeriods
	}{{inLab, p.Lab}, {inStaging, p.Staging}, {inProduction, p.Production}} {
		if in&e.environments == 0 {
			continue
		}
		if first {
			out, first = e.RetentionPeriods, false
			continue
		}
		out = RetentionPeriods{longer(out.KeyDays, e.KeyDays), longer(out.RecordDays, e.RecordDays)}
	}
	return out
}

// environments is the set of environments something belongs to.
type environments uint8

const (
	inLab environments = 1 << iota
	inStaging
	inProduction
)

// environmentOf counts what it does not know as production.
func environmentOf(name string) environments {
	switch name {
	case store.EnvLab:
		return inLab
	case store.EnvStaging:
		return inStaging
	}
	return inProduction
}

// retentionInForce is the policy that applies now. Production is kept without
// limit unless Grant, a standing approval, names exactly its periods.
type retentionInForce struct {
	RetentionPolicy
	Grant string
}

func (r retentionInForce) equal(o retentionInForce) bool {
	return r.Grant == o.Grant && r.RetentionPolicy.equal(o.RetentionPolicy)
}

// retentionPolicy reads the policy in force. What is missing or cannot be
// right keeps everything of that environment.
func (s *Service) retentionPolicy(ctx context.Context, q store.Querier) (retentionInForce, error) {
	var out retentionInForce
	var values [6]sql.NullInt64
	err := q.QueryRowContext(ctx, `SELECT retention_lab_key_days,retention_lab_record_days,retention_staging_key_days,retention_staging_record_days,
		retention_production_key_days,retention_production_record_days FROM policy WHERE id=1`).
		Scan(&values[0], &values[1], &values[2], &values[3], &values[4], &values[5])
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	periods := func(key, record sql.NullInt64) RetentionPeriods {
		var p RetentionPeriods
		if key.Valid {
			p.KeyDays = new(int(key.Int64))
		}
		if record.Valid {
			p.RecordDays = new(int(record.Int64))
		}
		if !p.valid() {
			return RetentionPeriods{}
		}
		return p
	}
	out.Lab, out.Staging, out.Production = periods(values[0], values[1]), periods(values[2], values[3]), periods(values[4], values[5])
	if out.Production.unlimited() {
		return out, nil
	}
	out.Grant, err = s.Approvals.Retention(ctx, q, out.Production.String())
	if errors.Is(err, approval.ErrUnavailable) {
		out.Production, err = RetentionPeriods{}, nil
	}
	return out, err
}

// CleanupRun is what the last pass did.
type CleanupRun struct {
	At time.Time `json:"at"`
	// Keys erased, and certificates whose record was deleted.
	Keys         int `json:"keys"`
	Certificates int `json:"certificates"`
	Records      int `json:"records"`
	Failed       int `json:"failed"`
}

// CleanupSchedule says when the last and the next pass is.
type CleanupSchedule struct {
	// Next is omitted while nothing has a period, and until the server has
	// planned the first pass.
	Next *time.Time  `json:"nextRunAt,omitempty"`
	Last *CleanupRun `json:"lastRun,omitempty"`
}

// A cleanup names the columns of one schedule in the policy row.
type cleanup string

const (
	certificateRetention cleanup = "retention"
	history              cleanup = "history"
)

func (c cleanup) read(ctx context.Context, q store.Querier) (CleanupSchedule, error) {
	var out CleanupSchedule
	var next sql.NullInt64
	var last string
	err := q.QueryRowContext(ctx, `SELECT `+string(c)+`_next_ms,`+string(c)+`_last FROM policy WHERE id=1`).Scan(&next, &last)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	if next.Valid {
		at := store.T(next.Int64)
		out.Next = &at
	}
	var run CleanupRun
	if err := json.Unmarshal([]byte(last), &run); err != nil {
		return out, fmt.Errorf("the record of the last cleanup is not readable: %w", err)
	}
	if !run.At.IsZero() {
		out.Last = &run
	}
	return out, nil
}

func (c cleanup) plan(ctx context.Context, q store.Querier, at time.Time) error {
	_, err := q.ExecContext(ctx, `UPDATE policy SET `+string(c)+`_next_ms=? WHERE id=1`, store.Ms(at))
	return err
}

// postpone makes sure that a period that became shorter deletes nothing within
// a day. The wait after an upgrade stands if it ends later.
func (c cleanup) postpone(ctx context.Context, q store.Querier, now time.Time) error {
	schedule, err := c.read(ctx, q)
	if err != nil {
		return err
	}
	if at := now.Add(cleanupEvery); schedule.Next != nil && schedule.Next.Before(at) {
		return c.plan(ctx, q, at)
	}
	return nil
}

// cleanupDue plans the next pass and returns when that is, or the zero time if
// this one does not run now. The first pass waits, and so does one that comes
// much later than planned. on says whether anything has a period. The first
// wait counts without one as well.
func (s *Service) cleanupDue(ctx context.Context, c cleanup, on func(context.Context, store.Querier) (bool, error)) (planned time.Time, err error) {
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		schedule, err := c.read(ctx, tx)
		if err != nil {
			return err
		}
		now := s.Clock.Now()
		// A clock that was set back must not suspend the cleanup for long.
		if schedule.Next == nil || schedule.Next.Sub(now) > CleanupFirstWait {
			return c.plan(ctx, tx, now.Add(CleanupFirstWait))
		}
		if now.Before(*schedule.Next) {
			return nil
		}
		active, err := on(ctx, tx)
		if err != nil || !active {
			return err
		}
		next := now.Add(cleanupEvery)
		if now.Sub(*schedule.Next) <= cleanupStale {
			planned = next
		}
		return c.plan(ctx, tx, next)
	})
	if err != nil {
		return time.Time{}, err
	}
	return planned, nil
}

// finish records the pass. If something is left, it goes on after an hour,
// unless a change of the policy has planned the next pass since.
func (c cleanup) finish(ctx context.Context, q store.Querier, run CleanupRun, planned time.Time, more bool) error {
	raw, err := json.Marshal(run)
	if err != nil {
		return err
	}
	again := planned
	if more {
		again = run.At.Add(time.Hour)
	}
	next := string(c) + "_next_ms"
	_, err = q.ExecContext(ctx, `UPDATE policy SET `+string(c)+`_last=?1,`+next+`=CASE WHEN `+next+`=?2 THEN ?3 ELSE `+next+` END WHERE id=1`,
		string(raw), store.Ms(planned), store.Ms(again))
	return err
}

// RetentionReview is what a policy would delete, before it is set. Review binds
// the change to exactly this.
type RetentionReview struct {
	// Now is what the first pass deletes. Whatever belongs to production counts
	// there, also if another environment has the longer period.
	Now map[string]RetentionEffect `json:"now"`
	// Names are the production certificates among them, as many as fit.
	Names []string `json:"names"`
	More  int      `json:"moreNames"`
	// FirstRun is when that happens at the earliest.
	FirstRun time.Time `json:"firstRunAt"`
	Review   string    `json:"review"`
}

// RetentionEffect counts private keys and certificate records.
type RetentionEffect struct {
	Keys         int `json:"keys"`
	Certificates int `json:"certificates"`
}

const maxReviewNames = 200

// ReviewRetention previews SetRetention. It changes nothing.
func (a Acting) ReviewRetention(ctx context.Context, in RetentionPolicy) (RetentionReview, error) {
	if err := a.allowRetention(ctx); err != nil {
		return RetentionReview{}, err
	}
	q := a.s.DB.SQL()
	if err := requireGlobalAdministrator(ctx, q, a.who.ID); err != nil {
		return RetentionReview{}, err
	}
	return a.s.reviewRetention(ctx, q, in)
}

func (a Acting) allowRetention(ctx context.Context) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	if approval.IsMCP(ctx) {
		return authz.ErrRole
	}
	return nil
}

func (s *Service) reviewRetention(ctx context.Context, q store.Querier, in RetentionPolicy) (RetentionReview, error) {
	out := RetentionReview{Now: map[string]RetentionEffect{store.EnvLab: {}, store.EnvStaging: {}, store.EnvProduction: {}}, Names: []string{}}
	for _, p := range []struct {
		name    string
		periods RetentionPeriods
	}{{"Lab", in.Lab}, {"Staging", in.Staging}, {"Production", in.Production}} {
		if !p.periods.valid() {
			return out, invalid("%s: days must be between 1 and %d, and an expired certificate must stay at least as long as its private key", p.name, maxRetentionDays)
		}
	}
	before, err := s.retentionPolicy(ctx, q)
	if err != nil {
		return out, err
	}
	schedule, err := certificateRetention.read(ctx, q)
	if err != nil {
		return out, err
	}
	now := s.Clock.Now()
	switch {
	case schedule.Next == nil:
		out.FirstRun = now.Add(CleanupFirstWait)
	case in.shorter(before.RetentionPolicy) && schedule.Next.Before(now.Add(cleanupEvery)):
		out.FirstRun = now.Add(cleanupEvery)
	default:
		out.FirstRun = *schedule.Next
	}
	// The grant is what this change is about to give.
	expired, err := s.expired(ctx, q, "", retentionInForce{in, "review"})
	if err != nil {
		return out, err
	}
	affected, seen := []string{}, map[string]bool{}
	for _, i := range expired.items {
		if i.State != ExpiredDue {
			continue
		}
		environment := i.Decides
		if i.production {
			environment = store.EnvProduction
		}
		e := out.Now[environment]
		if i.Goes == GoesKey {
			e.Keys++
			// Its record can be due as well and goes right after the key.
			if i.recordDue(now) && !i.recordHeld {
				e.Certificates++
			}
		} else {
			e.Certificates++
		}
		out.Now[environment] = e
		if !i.production {
			continue
		}
		affected = append(affected, i.Goes+" "+i.CertificateID+" "+i.VersionID)
		if !seen[i.CertificateID] {
			seen[i.CertificateID] = true
			if len(out.Names) < maxReviewNames {
				out.Names = append(out.Names, i.CertificateName)
			} else {
				out.More++
			}
		}
	}
	out.Review = fmt.Sprintf("%x", sha256.Sum256([]byte(store.JSONString([]any{before.RetentionPolicy, before.Grant, in, affected}))))
	return out, nil
}

// CheckRetention says whether SetRetention would refuse, so that nobody is
// asked to confirm a change that cannot be made.
func (a Acting) CheckRetention(ctx context.Context, in RetentionPolicy, review string) error {
	got, err := a.ReviewRetention(ctx, in)
	if err != nil {
		return err
	}
	return checkRetentionReview(in, got, review)
}

func checkRetentionReview(in RetentionPolicy, got RetentionReview, review string) error {
	if !in.Production.unlimited() && review != got.Review {
		return conflictf("the retention policy or the certificates it affects changed since you opened this. Review it again")
	}
	return nil
}

// RetentionNeedsConfirmation says whether the change gives the standing
// approval for production or lets it delete earlier. Taking a period away never
// does.
func (a Acting) RetentionNeedsConfirmation(ctx context.Context, in RetentionPolicy) (bool, error) {
	if err := a.allowRetention(ctx); err != nil {
		return false, err
	}
	before, err := a.s.retentionPolicy(ctx, a.s.DB.SQL())
	return in.reachesProduction(before.RetentionPolicy), err
}

// SetRetention changes how long expired certificates and their private keys
// stay. A period for production is the standing approval to delete them on
// schedule: it needs a fresh confirmation of a global administrator and a
// review of what it affects. Taking the period away withdraws the approval,
// also for a pass that is running. Nothing is deleted within a day of a
// shorter period.
func (a Acting) SetRetention(ctx context.Context, in RetentionPolicy, review string) error {
	if err := a.allowRetention(ctx); err != nil {
		return err
	}
	s := a.s
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := requireGlobalAdministrator(ctx, tx, a.who.ID); err != nil {
			return err
		}
		got, err := s.reviewRetention(ctx, tx, in) // refuses what is not valid
		if err != nil {
			return err
		}
		before, err := s.retentionPolicy(ctx, tx)
		if err != nil {
			return err
		}
		grant := before.Grant
		switch {
		case in.Production.unlimited():
			grant = ""
			if err := s.Approvals.WithdrawRetention(ctx, tx, a.who.ID); err != nil {
				return err
			}
		case in.reachesProduction(before.RetentionPolicy):
			if err := s.checkRestoreIn(ctx, tx); err != nil {
				return err
			}
			if err := checkRetentionReview(in, got, review); err != nil {
				return err
			}
			if in.Production.equal(before.Production) {
				// The approval names the same periods and stays.
				if err := approval.RequireConfirmation(ctx, tx, s.Clock.Now(), approval.RetentionChange); err != nil {
					return err
				}
				break
			}
			if grant, err = s.Approvals.GrantRetention(ctx, tx, a.who.ID, in.Production.String()); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE policy SET retention_lab_key_days=?,retention_lab_record_days=?,retention_staging_key_days=?,
			retention_staging_record_days=?,retention_production_key_days=?,retention_production_record_days=? WHERE id=1`,
			in.Lab.KeyDays, in.Lab.RecordDays, in.Staging.KeyDays, in.Staging.RecordDays, in.Production.KeyDays, in.Production.RecordDays); err != nil {
			return err
		}
		if in.equal(before.RetentionPolicy) {
			return nil
		}
		if in.shorter(before.RetentionPolicy) {
			if err := certificateRetention.postpone(ctx, tx, s.Clock.Now()); err != nil {
				return err
			}
		}
		detail := map[string]any{"from": before.RetentionPolicy, "to": in}
		if grant != "" {
			detail["approval"] = grant
		}
		approval.ConfirmationDetail(ctx, detail)
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "retention.policy.changed", ObjectType: "policy", ObjectID: "certificates", Detail: detail})
	})
}

// historyDays returns how long finished background checks stay, nil without
// limit.
func historyDays(ctx context.Context, q store.Querier) (*int, error) {
	var days sql.NullInt64
	err := q.QueryRowContext(ctx, `SELECT history_days FROM policy WHERE id=1`).Scan(&days)
	if errors.Is(err, sql.ErrNoRows) || err == nil && (!days.Valid || days.Int64 < minHistoryDays || days.Int64 > maxRetentionDays) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return new(int(days.Int64)), nil
}

// SetHistoryRetention changes how long finished background checks stay. Without
// a value they stay without limit.
func (a Acting) SetHistoryRetention(ctx context.Context, days *int) error {
	if err := a.allowRetention(ctx); err != nil {
		return err
	}
	if days != nil && (*days < minHistoryDays || *days > maxRetentionDays) {
		return invalid("days must be between %d and %d", minHistoryDays, maxRetentionDays)
	}
	s := a.s
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := requireGlobalAdministrator(ctx, tx, a.who.ID); err != nil {
			return err
		}
		before, err := historyDays(ctx, tx)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE policy SET history_days=? WHERE id=1`, days); err != nil {
			return err
		}
		if before == nil && days == nil || before != nil && days != nil && *before == *days {
			return nil
		}
		if days != nil && (before == nil || *days < *before) {
			if err := history.postpone(ctx, tx, s.Clock.Now()); err != nil {
				return err
			}
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "retention.policy.changed", ObjectType: "policy", ObjectID: "history",
			Detail: map[string]any{"fromDays": before, "toDays": days}})
	})
}
