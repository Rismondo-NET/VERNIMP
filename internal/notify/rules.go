package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"reflect"
	"slices"
	"time"
	_ "time/tzdata" // rule zones work on installations without OS zoneinfo

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	Failure          = "failure"
	Warning          = "warning"
	ApprovalDue      = "approval_due"
	Resolved         = "resolved"
	Success          = "success"
	Summary          = "summary"
	ExpiryDigest     = "expiry_digest"
	RequestSubmitted = "request_submitted"
	RequestUpdated   = "request_updated"
	Test             = "test"
	Immediately      = "immediately"
	Collected        = "summary"
)

type RuleInput struct {
	Name           string   `json:"name"`
	Events         []string `json:"events"`
	CertificateIDs []string `json:"certificate_ids"`
	TeamID         string   `json:"team_id,omitempty"`
	Environment    string   `json:"environment,omitempty"`
	// InstallationWide adds the alerts that have no owner team or no
	// environment to a rule that is limited by them or by certificates.
	InstallationWide bool      `json:"installation_wide,omitempty"`
	ReminderHours    int       `json:"reminder_hours,omitempty"`
	ChannelIDs       []string  `json:"channel_ids"`
	Delivery         string    `json:"delivery"`
	Schedule         *Schedule `json:"schedule,omitempty"`
	ExpiryDays       *int      `json:"expiry_days,omitempty"`
	SendEmpty        bool      `json:"send_empty,omitempty"`
}

type Rule struct {
	ID string `json:"id"`
	RuleInput
	NextAt *time.Time `json:"next_at,omitempty"`
}

type Schedule struct {
	Frequency string `json:"frequency"`
	TimeZone  string `json:"time_zone"`
	Weekday   *int   `json:"weekday,omitempty"`
	Day       *int   `json:"day,omitempty"`
	Hour      int    `json:"hour"`
}

func defaultRules(id string) []RuleInput {
	monday := int(time.Monday)
	return []RuleInput{
		{Name: "Failures and approvals", Events: []string{Failure, ApprovalDue}, ChannelIDs: []string{id}, Delivery: Immediately},
		{Name: "Weekly summary", Events: []string{Summary, Success}, ChannelIDs: []string{id}, Delivery: Collected, Schedule: &Schedule{Frequency: "weekly", TimeZone: "UTC", Weekday: &monday, Hour: 9}},
	}
}

func (s Schedule) Location() (*time.Location, error) {
	if s.TimeZone == "" || s.TimeZone == "Local" {
		return nil, invalid("time_zone", "must be UTC or a named IANA zone")
	}
	z, err := time.LoadLocation(s.TimeZone)
	if err != nil {
		return nil, invalid("time_zone", "must be UTC or a named IANA zone")
	}
	return z, nil
}

func (s Schedule) validate() error {
	if s.Hour < 0 || s.Hour > 23 {
		return invalid("hour", "must be between 0 and 23")
	}
	switch s.Frequency {
	case "daily":
		if s.Weekday != nil || s.Day != nil {
			return invalid("daily schedule", "must not set weekday or day")
		}
	case "weekly":
		if s.Weekday == nil || *s.Weekday < 0 || *s.Weekday > 6 || s.Day != nil {
			return invalid("weekly schedule", "requires weekday 0 (Sunday) through 6 (Saturday), not day")
		}
	case "monthly":
		if s.Day == nil || *s.Day < 1 || *s.Day > 28 || s.Weekday != nil {
			return invalid("monthly schedule", "requires day 1 through 28, not weekday")
		}
	default:
		return invalid("frequency", "must be daily, weekly or monthly")
	}
	_, err := s.Location()
	return err
}

// next returns the first scheduled instant strictly after after. In a repeat
// hour it chooses the first occurrence; in a gap it uses the first available
// wall time after the requested hour. Calendar arithmetic is local, not 168h.
func (s Schedule) next(after time.Time) (time.Time, error) {
	loc, err := s.Location()
	if err != nil {
		return time.Time{}, err
	}
	y, m, d := after.In(loc).Date()
	day := time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
	if s.Frequency == "weekly" {
		day = day.AddDate(0, 0, (*s.Weekday-int(day.Weekday())+7)%7)
	} else if s.Frequency == "monthly" {
		day = time.Date(y, m, *s.Day, 0, 0, 0, 0, time.UTC)
	}
	for {
		at := WallInstant(day.Add(time.Duration(s.Hour)*time.Hour), loc)
		if at.After(after) {
			return at, nil
		}
		switch s.Frequency {
		case "daily":
			day = day.AddDate(0, 0, 1)
		case "weekly":
			day = day.AddDate(0, 0, 7)
		default:
			day = day.AddDate(0, 1, 0)
		}
	}
}

// WallInstant is the instant at which clocks in loc show the civil time given
// in UTC fields. A time skipped by a clock change is the moment of the change,
// a repeated one the first occurrence.
func WallInstant(civil time.Time, loc *time.Location) time.Time {
	// Search offsets on both sides of the day. Between transitions the exact
	// instant is civil minus the offset; a transition itself can fill a gap.
	start, end := civil.Add(-36*time.Hour), civil.Add(36*time.Hour)
	for t := start; t.Before(end); {
		_, off := t.In(loc).Zone()
		_, bound := t.In(loc).ZoneBounds()
		candidate := civil.Add(-time.Duration(off) * time.Second)
		if candidate.Before(t) {
			candidate = t
		}
		if bound.IsZero() || candidate.Before(bound) {
			return candidate
		}
		t = bound
	}
	return end // the search spans every UTC offset and even a skipped civil day
}

// RuleEvents lists the selectable events per delivery mode for both the
// console and validation. Expiry digests always use their own rule.
func RuleEvents() map[string][]string {
	immediate := []string{Failure, Warning, ApprovalDue, Resolved, Success, RequestSubmitted, RequestUpdated}
	return map[string][]string{Immediately: immediate, Collected: append(slices.Clone(immediate), Summary)}
}

func (r RuleInput) validate() error {
	if !label.MatchString(r.Name) {
		return invalid("name", "must be a short object name")
	}
	if len(r.ChannelIDs) < 1 || len(r.ChannelIDs) > 100 || len(r.CertificateIDs) > 100 || len(r.Events) == 0 {
		return invalid("rule", "needs events and 1 to 100 channels, and accepts up to 100 certificates")
	}
	switch r.Environment {
	case "", "lab", "staging", "production":
	default:
		return invalid("environment", "must be lab, staging or production")
	}
	if r.ReminderHours != 0 && (r.ReminderHours < 1 || r.ReminderHours > 168 || r.Delivery != Immediately || !slices.Contains(r.Events, Failure)) {
		return invalid("reminder_hours", "choose 1 to 168 hours for immediate failures, or 0 to turn reminders off")
	}
	for _, set := range [][]string{r.Events, r.ChannelIDs, r.CertificateIDs} {
		seen := map[string]bool{}
		for _, v := range set {
			if seen[v] {
				return invalid("rule", "contains a duplicate selection")
			}
			seen[v] = true
		}
	}
	allowed := RuleEvents()[r.Delivery]
	for _, e := range r.Events {
		if e != ExpiryDigest && !slices.Contains(allowed, e) {
			return invalid("events", "choose events supported by this delivery mode")
		}
	}
	if slices.Contains(r.Events, ExpiryDigest) {
		if len(r.Events) != 1 || r.Delivery != Collected || r.Schedule == nil || r.Schedule.Frequency == "monthly" {
			return invalid("expiry digest", "requires its own rule with a daily or weekly summary schedule")
		}
		if r.InstallationWide {
			return invalid("installation_wide", "does not apply to an expiry digest, which only lists certificates")
		}
		if r.ExpiryDays != nil && (*r.ExpiryDays < 1 || *r.ExpiryDays > 365) {
			return invalid("expiry_days", "must be between 1 and 365")
		}
	} else if r.ExpiryDays != nil || r.SendEmpty {
		return invalid("expiry digest settings", "require the expiry digest event")
	}
	switch r.Delivery {
	case Immediately:
		if r.Schedule != nil {
			return invalid("immediate delivery", "must not have a schedule or a summary event")
		}
	case Collected:
		if r.Schedule == nil {
			return invalid("summary delivery", "needs a schedule")
		}
		return r.Schedule.validate()
	default:
		return invalid("delivery", "must be immediately or summary")
	}
	return nil
}

const selectRule = `SELECT r.id,r.name,r.spec,r.next_ms,
 (SELECT json_group_array(channel_id) FROM notification_rule_channels WHERE rule_id=r.id)
 FROM notification_rules r`

func ruleRow(row rowScanner) (Rule, error) {
	var r Rule
	var spec, channels, name string
	var next sql.NullInt64
	if err := row.Scan(&r.ID, &name, &spec, &next, &channels); err != nil {
		return r, notFound(err)
	}
	if err := json.Unmarshal([]byte(spec), &r.RuleInput); err != nil {
		return r, err
	}
	r.Name = name
	if err := json.Unmarshal([]byte(channels), &r.ChannelIDs); err != nil {
		return r, err
	}
	if r.CertificateIDs == nil {
		r.CertificateIDs = []string{}
	}
	if next.Valid {
		t := store.T(next.Int64)
		r.NextAt = &t
	}
	return r, nil
}

func rules(ctx context.Context, q store.Querier, where string, args ...any) ([]Rule, error) {
	rows, err := q.QueryContext(ctx, selectRule+where, args...)
	if err != nil {
		return nil, err
	}
	return listRows(rows, ruleRow)
}

func (s *Service) Rules(ctx context.Context) ([]Rule, error) {
	return rules(ctx, s.db.SQL(), ` ORDER BY r.name,r.id`)
}

func (s *Service) Rule(ctx context.Context, id string) (Rule, error) {
	return ruleRow(s.db.SQL().QueryRowContext(ctx, selectRule+` WHERE r.id=?`, id))
}

func (s *Service) SaveRule(ctx context.Context, actor, id string, in RuleInput) (Rule, error) {
	var out Rule
	err := s.db.Tx(ctx, func(tx *sql.Tx) error { var err error; out, err = s.saveRuleTx(ctx, tx, actor, id, in); return err })
	return out, err
}

func (s *Service) saveRuleTx(ctx context.Context, tx *sql.Tx, actor, id string, in RuleInput) (Rule, error) {
	var out Rule
	if err := in.validate(); err != nil {
		return out, err
	}
	if in.TeamID != "" {
		var exists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM teams WHERE id=?)`, in.TeamID).Scan(&exists); err != nil {
			return out, err
		}
		if !exists {
			return out, invalid("team_id", "choose an existing team")
		}
	}
	if in.TeamID == "" && in.Environment == "" && len(in.CertificateIDs) == 0 {
		in.InstallationWide = false // a rule without a filter already receives everything
	}
	if slices.Contains(in.Events, ExpiryDigest) && in.ExpiryDays == nil {
		days := 30
		in.ExpiryDays = &days
	}
	for _, c := range in.ChannelIDs {
		if _, err := s.channel(ctx, tx, c); err != nil {
			if err == store.ErrNotFound {
				err = invalid("channel_ids", "contains a channel that does not exist")
			}
			return out, err
		}
	}
	for _, c := range in.CertificateIDs {
		var one int
		err := tx.QueryRowContext(ctx, `SELECT 1 FROM certificates WHERE id=?`, c).Scan(&one)
		if err == sql.ErrNoRows {
			return out, invalid("certificate_ids", "contains a certificate that does not exist")
		}
		if err != nil {
			return out, err
		}
	}
	now := s.clk.Now()
	goesOn := false
	if id != "" {
		old, err := ruleRow(tx.QueryRowContext(ctx, selectRule+` WHERE r.id=?`, id))
		if err != nil {
			return out, err
		}
		goesOn = old.goesOn(in)
		if err := stopSummaries(ctx, tx, now, id, in.ChannelIDs); err != nil {
			return out, err
		}
	}
	channels := in.ChannelIDs
	in.ChannelIDs = nil // membership is normalized for deletion and routing
	payload, err := jsonText(in)
	if err != nil {
		return out, err
	}
	var next time.Time
	if in.Schedule != nil {
		next, err = in.Schedule.next(now)
		if err != nil {
			return out, err
		}
	}
	var res sql.Result
	action := "notification.rule.created"
	if id == "" {
		id = store.NewID("nrule")
		res, err = tx.ExecContext(ctx, `INSERT INTO notification_rules(id,name,spec,next_ms,since_ms) VALUES(?,?,?,?,?)`, id, in.Name, payload, store.NullMs(next), store.Ms(now))
	} else {
		action = "notification.rule.updated"
		res, err = tx.ExecContext(ctx, `UPDATE notification_rules SET name=?,spec=?,next_ms=?,since_ms=CASE WHEN ? THEN since_ms ELSE ? END WHERE id=?`, in.Name, payload, store.NullMs(next), goesOn, store.Ms(now), id)
	}
	if err != nil {
		return out, conflict(err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		if err == nil {
			err = store.ErrNotFound
		}
		return out, err
	}
	if goesOn { // what was collected, and until when each channel has it, stays
		if _, err := tx.ExecContext(ctx, `DELETE FROM notification_rule_channels WHERE rule_id=? AND channel_id NOT IN (SELECT value FROM json_each(?))`, id, store.JSONString(channels)); err != nil {
			return out, err
		}
		if err := s.change(ctx, tx, actor, action, "notification_rule", id); err != nil {
			return out, err
		}
		return ruleRow(tx.QueryRowContext(ctx, selectRule+` WHERE r.id=?`, id))
	}
	for _, stmt := range []string{`DELETE FROM notification_rule_channels WHERE rule_id=?`, `DELETE FROM notification_collected WHERE rule_id=?`} {
		if _, err := tx.ExecContext(ctx, stmt, id); err != nil {
			return out, err
		}
	}
	for _, c := range channels {
		if _, err := tx.ExecContext(ctx, `INSERT INTO notification_rule_channels(rule_id,channel_id) VALUES(?,?)`, id, c); err != nil {
			return out, err
		}
		if in.ReminderHours > 0 {
			if _, err := tx.ExecContext(ctx, `UPDATE notification_reminders SET due_ms=? WHERE channel_id=?
				AND EXISTS(SELECT 1 FROM notification_outbox o WHERE o.id=notification_reminders.message_id AND o.state='sent')`, store.Ms(now), c); err != nil {
				return out, err
			}
		}
	}
	if err := s.change(ctx, tx, actor, action, "notification_rule", id); err != nil {
		return out, err
	}
	return ruleRow(tx.QueryRowContext(ctx, selectRule+` WHERE r.id=?`, id))
}

// goesOn reports a summary that says the same as before, at another time or
// through fewer channels. The others then have a next one without a gap.
func (r Rule) goesOn(in RuleInput) bool {
	old := r.RuleInput
	if old.Delivery != Collected || in.Delivery != Collected ||
		slices.ContainsFunc(in.ChannelIDs, func(id string) bool { return !slices.Contains(old.ChannelIDs, id) }) {
		return false
	}
	old.Name, old.Schedule, old.ChannelIDs = in.Name, in.Schedule, in.ChannelIDs
	for _, v := range []*RuleInput{&old, &in} {
		for _, list := range []*[]string{&v.Events, &v.CertificateIDs} {
			*list = append([]string{}, *list...)
			slices.Sort(*list)
		}
	}
	return reflect.DeepEqual(old, in)
}

func (s *Service) DeleteRule(ctx context.Context, actor, id string) error {
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM notification_rules WHERE id=?`, id)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return store.ErrNotFound
		}
		if err := stopSummaries(ctx, tx, s.clk.Now(), id, []string{}); err != nil {
			return err
		}
		return s.change(ctx, tx, actor, "notification.rule.deleted", "notification_rule", id)
	})
}
