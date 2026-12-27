package lifecycle

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

const (
	// blackoutLead is how long before a period starts VERNIMP warns about a
	// certificate that ends because of it. A weekly maintenance window opens at
	// least once in that time.
	blackoutLead = 14 * 24 * time.Hour
	// renewalLate is when a due renewal or delivery no longer counts as one
	// that is about to happen by itself.
	renewalLate = time.Hour
	// maximumBlackout catches a mistyped year.
	maximumBlackout = 366 * 24 * time.Hour
	civilTime       = "2006-01-02T15:04"
)

// nextDelivery is OutsideDeliveryWindow with the period that keeps automatic
// deliveries from starting. Periods and the maintenance window apply together:
// a delivery starts in the window and in no period.
func nextDelivery(s Schedule, at time.Time) (opens time.Time, period *store.Blackout, short, closed bool) {
	c := s.c
	opens = at
	// Every period is passed at most once, with one step to the next window each.
	for range 2*len(c.Blackouts) + 2 {
		next, tooShort, shut := outsideWindow(c, opens)
		if shut && next.IsZero() {
			return next, period, tooShort, true
		}
		if shut {
			opens, closed = next, true
		}
		p := c.BlackoutAt(opens, workerchan.LeaseDuration)
		if p == nil {
			break
		}
		if period == nil {
			period = p
		}
		opens, closed = p.Ends, true
	}
	if !closed {
		opens = time.Time{}
	}
	return opens, period, false, closed
}

// DeliveryHold says until when automatic deliveries to a consumer do not start,
// and which period holds them, if one does. Closed is false when they start now.
type DeliveryHold struct {
	Closed bool
	Until  time.Time // zero when the maintenance window has to be corrected
	Period *store.Blackout
}

// ConsumerDeliveryHold is what a page shows about the time of a delivery.
func ConsumerDeliveryHold(s Schedule, at time.Time) DeliveryHold {
	opens, period, _, closed := nextDelivery(s, at)
	return DeliveryHold{Closed: closed, Until: opens, Period: period}
}

// ProposedDelivery is when an automatic delivery may start with a window that
// is not saved yet, by the rule that decides it later, and when that opening
// closes, nil when nothing does. period is what puts it off, if one does.
func ProposedDelivery(c store.Consumer, w DeliveryWindow, at time.Time) (starts time.Time, closes *time.Time, period *store.Blackout, err error) {
	if _, _, err = w.AdmissionInterval(at); err != nil {
		return time.Time{}, nil, nil, err
	}
	cfg := map[string]any{}
	if !w.anyTime() {
		cfg["deliveryWindow"] = w
	}
	c.Config = json.RawMessage(store.JSONString(cfg))
	return SavedDelivery(c, at)
}

// SavedDelivery is the same with the window that the system has. It can be
// shorter than a new one may be: one from before the minimum still opens.
func SavedDelivery(c store.Consumer, at time.Time) (starts time.Time, closes *time.Time, period *store.Blackout, err error) {
	rule := SystemSchedule(c)
	starts = at.UTC()
	opens, period, _, closed := nextDelivery(rule, starts)
	if closed && opens.IsZero() {
		return starts, nil, nil, conflictf("the maintenance window of the system never opens. Until it is corrected, nothing that follows it is delivered by itself")
	}
	if closed {
		starts = opens
	}
	if w := rule.Window(starts); w != nil {
		closes = w.ClosesAt
	}
	return starts, closes, period, nil
}

// blackoutGap says whether a period keeps a certificate that ends at end from
// being replaced in time. due is when VERNIMP next replaces it by itself, zero
// when it does not. Only periods that start within lead count, unless lead is
// zero. from is when the delivery would have started without the rule.
func blackoutGap(s Schedule, end, due, now time.Time, lead time.Duration) (from, opens time.Time, period *store.Blackout) {
	for _, p := range s.c.Blackouts {
		if !p.Ends.After(now) {
			continue
		}
		from = later(due, now)
		if due.IsZero() || now.Sub(due) > renewalLate {
			// Nothing says that it is replaced before the period starts.
			if !end.After(p.Starts) {
				continue
			}
			from = later(p.Starts, now)
		}
		opens, held, _, closed := nextDelivery(s, from)
		if closed && held != nil && !opens.IsZero() && !opens.Before(end) && (lead == 0 || !held.Starts.After(now.Add(lead))) {
			return from, opens, held
		}
	}
	return time.Time{}, time.Time{}, nil
}

// replacement is when a certificate is renewed by itself, zero when it is not.
// shift moves the dates of its CA onto the clock of this server.
type replacement struct {
	at    time.Time
	shift time.Duration
}

// plannedRenewals says that for each certificate of a CA that VERNIMP asks. It is
// read outside a transaction.
func (s *Service) plannedRenewals(ctx context.Context, now time.Time) (map[string]replacement, error) {
	certs, err := store.ListCertificates(ctx, s.DB.SQL())
	if err != nil {
		return nil, err
	}
	profiles, err := store.ListCAProfiles(ctx, s.DB.SQL())
	if err != nil {
		return nil, err
	}
	manual := map[string]bool{}
	for _, p := range profiles {
		manual[p.ID] = p.Source == store.CASourceManual
	}
	certs = slices.DeleteFunc(certs, func(c store.Certificate) bool { return c.Archived || manual[c.CAProfileID] })
	ids := make([]string, len(certs))
	for i, c := range certs {
		ids[i] = c.ID
	}
	heads, err := store.CertificateVersionHeads(ctx, s.DB.SQL(), ids)
	if err != nil {
		return nil, err
	}
	plans, err := s.RenewalPlansForReport(ctx, certs, heads, now)
	if err != nil {
		return nil, err
	}
	out := make(map[string]replacement, len(plans))
	for _, c := range certs {
		if p, ok := plans[c.ID]; ok {
			r := replacement{shift: p.shift}
			if !c.Paused {
				r.at = p.OrderAt()
			}
			out[c.ID] = r
		}
	}
	return out, nil
}

// replaced is when VERNIMP next replaces what this place serves: a newer version
// that has not arrived there was due when it was issued.
func (b bindingDates) replaced(renewals map[string]replacement) time.Time {
	if end, _ := b.ends(); end.Before(b.newest) {
		return b.issued
	}
	return renewals[b.certificate].at
}

// ends is when the certificate of this place ends, and what says so. Without an
// observation it is the one that was last put in place there, not a newer one
// that still has to arrive.
func (b bindingDates) ends() (time.Time, string) {
	if !b.served.IsZero() && (b.newest.IsZero() || !b.served.After(b.newest)) {
		return b.served, "The certificate last observed on " + b.endpoint
	}
	if b.served.IsZero() && !b.placed.IsZero() {
		return b.placed, "The certificate last put in place, which was not checked live,"
	}
	return b.newest, "The newest certificate"
}

// BlackoutEffect is a certificate on a consumer that a period concerns.
type BlackoutEffect struct {
	BlackoutID, CertificateID, ConsumerID string
	Ends                                  time.Time
	Renews                                time.Time // zero when VERNIMP does not renew it by itself
	Resumes                               time.Time
	// TooLate says that the certificate ends before Resumes. Otherwise its
	// delivery waits until then.
	TooLate bool
}

// BlackoutEffects says which certificates wait for the end of a period and which
// end before it. With a draft from DraftBlackout it answers for the periods as they would be then.
// The caller decides who may see which certificate and consumer.
func (s *Service) BlackoutEffects(ctx context.Context, consumers []store.Consumer, draft *store.Blackout) ([]BlackoutEffect, error) {
	now := s.Clock.Now()
	byID := map[string]store.Consumer{}
	for _, c := range consumers {
		if c.Paused {
			continue // nothing is delivered there by itself, period or not
		}
		if draft != nil {
			c.Blackouts = slices.DeleteFunc(slices.Clone(c.Blackouts), func(p *store.Blackout) bool { return p.ID == draft.ID })
			if _, chosen := slices.BinarySearch(draft.ConsumerIDs, c.ID); chosen || draft.AllSystems {
				c.Blackouts = append(c.Blackouts, draft)
				store.SortBlackouts(c.Blackouts)
			}
		}
		if slices.ContainsFunc(c.Blackouts, func(p *store.Blackout) bool { return p.Ends.After(now) }) {
			byID[c.ID] = c
		}
	}
	if len(byID) == 0 {
		return nil, nil
	}
	policy, err := s.Policy(ctx)
	if err != nil {
		return nil, err
	}
	renewals, err := s.plannedRenewals(ctx, now)
	if err != nil {
		return nil, err
	}
	dates, err := s.bindingDates(ctx, s.DB.SQL(), policy, now, false)
	if err != nil {
		return nil, err
	}
	scheduleOf := Schedules(ctx, s.DB.SQL())
	var out []BlackoutEffect
	known := map[[3]string]int{}
	for _, b := range dates {
		c, ok := byID[b.consumer]
		end, _ := b.ends()
		due, renewal := b.replaced(renewals), renewals[b.certificate]
		here := end.Add(renewal.shift)
		if !ok || end.IsZero() || !here.After(now) {
			continue
		}
		e := BlackoutEffect{CertificateID: b.certificate, ConsumerID: c.ID, Ends: end, Renews: renewal.at}
		rule, err := scheduleOf(c, b.certificate)
		if err != nil {
			return nil, err
		}
		from, opens, p := blackoutGap(rule, here, due, now, 0)
		if e.TooLate = p != nil; !e.TooLate && !due.IsZero() {
			from = later(due, now)
			opens, p, _, _ = nextDelivery(rule, from)
		}
		if p == nil {
			continue
		}
		if draft != nil {
			if !slices.Contains(c.Blackouts, draft) || !draft.Starts.Before(opens) || !from.Before(draft.Ends) {
				continue // the draft has no part in it
			}
			p = draft
		}
		e.BlackoutID, e.Resumes = p.ID, opens
		key := [3]string{e.CertificateID, e.ConsumerID, e.BlackoutID}
		if i, seen := known[key]; !seen {
			known[key] = len(out)
			out = append(out, e)
		} else if e.Ends.Before(out[i].Ends) {
			out[i] = e
		}
	}
	slices.SortStableFunc(out, func(a, b BlackoutEffect) int { return a.Ends.Compare(b.Ends) })
	return out, nil
}

// BlackoutInput is what an administrator enters. Starts and Ends are on the
// clock of TimeZone.
type BlackoutInput struct {
	Name        string   `json:"name"`
	Reason      string   `json:"reason"`
	Starts      string   `json:"starts"`
	Ends        string   `json:"ends"`
	TimeZone    string   `json:"timeZone"`
	AllSystems  bool     `json:"allSystems"`
	ConsumerIDs []string `json:"consumerIds"`
}

// CivilTimes are the two times of a period as they are entered.
func CivilTimes(p store.Blackout) (starts, ends string) {
	loc, err := DeliveryWindow{TimeZone: p.TimeZone}.location()
	if err != nil {
		loc = time.UTC
	}
	return p.Starts.In(loc).Format(civilTime), p.Ends.In(loc).Format(civilTime)
}

func plainText(s string, most int) (string, bool) {
	s = strings.TrimSpace(s)
	return s, s != "" && len([]rune(s)) <= most && !strings.ContainsFunc(s, unicode.IsControl)
}

func (in BlackoutInput) toSave(ctx context.Context, q store.Querier, id string, now time.Time) (store.Blackout, error) {
	p := store.Blackout{ID: id, AllSystems: in.AllSystems, TimeZone: in.TimeZone, Revision: 1}
	var ok bool
	if p.Name, ok = plainText(in.Name, 100); !ok {
		return p, invalid("give the period a name of at most 100 characters")
	}
	if p.Reason, ok = plainText(in.Reason, 500); !ok {
		return p, invalid("give a reason of at most 500 characters")
	}
	if p.TimeZone == "UTC" {
		p.TimeZone = ""
	}
	loc, err := DeliveryWindow{TimeZone: p.TimeZone}.location()
	if err != nil {
		return p, invalid("choose a time zone such as UTC or Europe/Vienna")
	}
	starts, e1 := time.Parse(civilTime, in.Starts)
	ends, e2 := time.Parse(civilTime, in.Ends)
	if e1 != nil || e2 != nil {
		return p, invalid("choose a date and a time for the start and the end")
	}
	p.Starts, p.Ends = notify.WallInstant(starts, loc).UTC(), notify.WallInstant(ends, loc).UTC()
	switch {
	case !p.Ends.After(p.Starts):
		return p, invalid("the period has to end after it starts")
	case !p.Ends.After(now):
		return p, invalid("the end of the period has passed. Choose a later end")
	case p.Ends.Sub(p.Starts) > maximumBlackout:
		return p, invalid("a period lasts at most one year")
	}
	if in.AllSystems {
		return p, nil
	}
	consumers, err := store.ListConsumers(ctx, q)
	if err != nil {
		return p, err
	}
	p.ConsumerIDs = slices.Compact(slices.Sorted(slices.Values(in.ConsumerIDs)))
	consumers = slices.DeleteFunc(consumers, func(c store.Consumer) bool {
		_, chosen := slices.BinarySearch(p.ConsumerIDs, c.ID)
		return !chosen
	})
	if len(p.ConsumerIDs) != len(consumers) {
		return p, conflictf("a chosen system no longer exists. Choose the systems again")
	}
	if len(p.ConsumerIDs) == 0 {
		return p, invalid("choose at least one system, or all systems")
	}
	return p, nil
}

// DraftBlackout checks a period without saving it.
func (s *Service) DraftBlackout(ctx context.Context, id string, in BlackoutInput) (store.Blackout, error) {
	return in.toSave(ctx, s.DB.SQL(), id, s.Clock.Now())
}

// changeBlackout runs a change of the periods with the rights that a
// maintenance window needs.
func (a Acting) changeBlackout(ctx context.Context, change func(*sql.Tx) (audit.Event, error)) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	if approval.IsMCP(ctx) {
		return authz.ErrRole
	}
	held, err := a.s.UpdatePending()
	if err != nil {
		return err
	}
	check, err := a.s.expiryCheck(ctx, held)
	if err != nil {
		return err
	}
	return a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := requireGlobalAdministrator(ctx, tx, a.who.ID); err != nil {
			return err
		}
		if err := a.s.checkRestoreIn(ctx, tx); err != nil {
			return err
		}
		event, err := change(tx)
		if err != nil {
			return err
		}
		event.Actor, event.ObjectType = a.who.ID, "blackout"
		if err := a.s.Audit.AppendTx(ctx, tx, event); err != nil {
			return err
		}
		return check(ctx, tx) // no warning keeps a date that no longer counts
	})
}

func blackoutDetail(p store.Blackout) map[string]any {
	detail := map[string]any{"name": p.Name, "reason": p.Reason, "starts": p.Starts.UTC().Format(time.RFC3339), "ends": p.Ends.UTC().Format(time.RFC3339), "allSystems": p.AllSystems}
	if !p.AllSystems {
		detail["consumers"] = p.ConsumerIDs
	}
	return detail
}

// SaveBlackout adds a period, or changes the one with this id if it still has
// the revision that the administrator saw.
func (a Acting) SaveBlackout(ctx context.Context, id string, revision int64, in BlackoutInput) (store.Blackout, error) {
	var p store.Blackout
	err := a.changeBlackout(ctx, func(tx *sql.Tx) (audit.Event, error) {
		event := audit.Event{Action: "blackout.created", ObjectID: id}
		if id == "" {
			event.ObjectID = store.NewID("blk")
		}
		var err error
		if p, err = in.toSave(ctx, tx, event.ObjectID, a.s.Clock.Now()); err != nil {
			return event, err
		}
		event.Detail = blackoutDetail(p)
		if id != "" {
			previous, err := currentBlackout(ctx, tx, id, revision)
			if err != nil {
				return event, err
			}
			p.Revision = previous.Revision + 1
			event.Action = "blackout.changed"
			event.Detail["previous"] = blackoutDetail(previous)
		}
		return event, store.SaveBlackout(ctx, tx, p)
	})
	return p, err
}

// DeleteBlackout ends or cancels a period. Deliveries that wait for it start at
// the next pass, in their maintenance window.
func (a Acting) DeleteBlackout(ctx context.Context, id string, revision int64) error {
	return a.changeBlackout(ctx, func(tx *sql.Tx) (audit.Event, error) {
		event := audit.Event{Action: "blackout.deleted", ObjectID: id}
		p, err := currentBlackout(ctx, tx, id, revision)
		if err != nil {
			return event, err
		}
		event.Detail = blackoutDetail(p)
		return event, store.DeleteBlackout(ctx, tx, id)
	})
}

func currentBlackout(ctx context.Context, tx *sql.Tx, id string, revision int64) (store.Blackout, error) {
	p, err := store.GetBlackout(ctx, tx, id)
	if err == nil && p.Revision != revision {
		err = conflictf("the period changed. Reload the page and review it again")
	}
	return p, err
}

// blackoutWarning says that a certificate ends because of a period, and the ways
// out of it. The text changes only with the facts, not with the time of day.
func blackoutWarning(what string, end, opens time.Time, p store.Blackout) (string, map[string]any) {
	at := func(t time.Time) string { return t.UTC().Format(time.RFC3339) }
	return what + " expires at " + at(end) + ". Because of the blackout period “" + p.Name + "”, automatic deliveries start again only at " + at(opens) + ".",
		map[string]any{"blackout": p.Name, "startsAt": at(p.Starts), "opensAt": at(opens), "endsAt": at(end)}
}
