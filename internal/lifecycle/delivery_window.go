package lifecycle

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// MinimumWindow is the shortest maintenance window that can be saved. A host
// needs part of it for one change.
const MinimumWindow = 15 * time.Minute

var errOutsideWindow = errors.New("automatic delivery is waiting for its maintenance window")

// DeliveryWindow names the days on which the interval starts. Days and times
// are those of TimeZone, UTC when it is empty. The names of the two times
// predate the time zone and stay as they are stored.
type DeliveryWindow struct {
	Days     string `json:"days"`
	StartUTC string `json:"startUtc"`
	EndUTC   string `json:"endUtc"`
	TimeZone string `json:"timeZone,omitempty"`
}

func (w DeliveryWindow) location() (*time.Location, error) {
	switch w.TimeZone {
	case "":
		return time.UTC, nil
	case "Local": // the zone of the server, which the console cannot show
		return nil, errors.New("not a named time zone")
	}
	return time.LoadLocation(w.TimeZone)
}

// DeliveryWindowStatus describes only the scheduling constraint. It does not
// assert that a version is pending, approved or ready for delivery.
type DeliveryWindowStatus struct {
	DeliveryWindow
	Revision  string     `json:"revision"`
	State     string     `json:"state"`
	CheckedAt time.Time  `json:"checkedAt"`
	OpensAt   *time.Time `json:"opensAt,omitempty"`
	ClosesAt  *time.Time `json:"closesAt,omitempty"`
}

func (w DeliveryWindow) matches(day time.Weekday) bool {
	switch w.Days {
	case "daily":
		return true
	case "weekdays":
		return day >= time.Monday && day <= time.Friday
	case "weekends":
		return day == time.Saturday || day == time.Sunday
	default:
		return w.Days == day.String()
	}
}

// length is the time from the start to the end on the clock of the zone.
func (w DeliveryWindow) length() time.Duration {
	start, _ := time.Parse("15:04", w.StartUTC)
	end, _ := time.Parse("15:04", w.EndUTC)
	return (end.Sub(start) + 24*time.Hour) % (24 * time.Hour)
}

// toSave is the status of a window that somebody wants to have.
func (w DeliveryWindow) toSave(at time.Time) (*DeliveryWindowStatus, error) {
	v := w.status(at)
	if v.State == "invalid" {
		return nil, errWindow()
	}
	if w.length() < MinimumWindow {
		return nil, invalid("a maintenance window needs at least 15 minutes. Choose a later end time")
	}
	return v, nil
}

func (w DeliveryWindow) status(at time.Time) *DeliveryWindowStatus {
	at = at.UTC()
	bad := &DeliveryWindowStatus{State: "invalid", Revision: "invalid", CheckedAt: at}
	start, e1 := time.Parse("15:04", w.StartUTC)
	_, e2 := time.Parse("15:04", w.EndUTC)
	loc, e3 := w.location()
	length := w.length()
	if e1 != nil || e2 != nil || e3 != nil || len(w.StartUTC) != 5 || len(w.EndUTC) != 5 || length == 0 {
		return bad
	}
	// Include yesterday's overnight interval and next week's same weekday.
	revision := w.Days + " " + w.StartUTC + "-" + w.EndUTC
	if w.TimeZone != "" {
		revision += " " + w.TimeZone
	}
	year, month, day := at.In(loc).Date()
	first := time.Date(year, month, day, start.Hour(), start.Minute(), 0, 0, time.UTC)
	for i := -1; i <= 7; i++ {
		civil := first.AddDate(0, 0, i)
		opens, closes := notify.WallInstant(civil, loc).UTC(), notify.WallInstant(civil.Add(length), loc).UTC()
		if !closes.After(opens) {
			closes = opens.Add(length) // the clock change skips the whole window
		}
		if !w.matches(civil.Weekday()) || !at.Before(closes) {
			continue
		}
		state := "outside_window"
		if !at.Before(opens) {
			state = "open"
		}
		return &DeliveryWindowStatus{
			DeliveryWindow: w, Revision: revision,
			State: state, CheckedAt: at, OpensAt: &opens, ClosesAt: &closes,
		}
	}
	return bad
}

func errWindow() error {
	return invalid("choose a schedule, two different times in HH:MM format and a time zone such as UTC or Europe/Vienna")
}

// AdmissionInterval previews the proposed time constraint alone. An open or
// unrestricted window admits work from the observation time, never in the past.
func (w DeliveryWindow) AdmissionInterval(at time.Time) (earliest time.Time, closes *time.Time, err error) {
	if w == (DeliveryWindow{Days: "off"}) {
		return at.UTC(), nil, nil
	}
	v, err := w.toSave(at)
	switch {
	case err != nil:
		return time.Time{}, nil, err
	case v.State == "open":
		return v.CheckedAt, v.ClosesAt, nil
	}
	return *v.OpensAt, v.ClosesAt, nil
}

// ConsumerDeliveryWindow returns nil only for an unconfigured consumer.
// Never expose arbitrary stored configuration in the view or audit log.
func ConsumerDeliveryWindow(c store.Consumer, at time.Time) *DeliveryWindowStatus {
	var cfg map[string]json.RawMessage
	var w DeliveryWindow
	if json.Unmarshal(c.Config, &cfg) != nil || cfg == nil {
		return DeliveryWindow{}.status(at)
	}
	raw, ok := cfg["deliveryWindow"]
	if !ok {
		return nil
	}
	if json.Unmarshal(raw, &w) != nil {
		return DeliveryWindow{}.status(at)
	}
	return w.status(at)
}

// SetDeliveryWindow changes only admission policy. The revision is the
// schedule the administrator saw, independent of the current time.
func (a Acting) SetDeliveryWindow(ctx context.Context, id, current string, w DeliveryWindow) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	if approval.IsMCP(ctx) {
		return authz.ErrRole
	}
	if w.TimeZone == "UTC" {
		w.TimeZone = "" // one stored form, as before time zones
	}
	s := a.s
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := requireGlobalAdministrator(ctx, tx, a.who.ID); err != nil {
			return err
		}
		if err := s.checkRestoreIn(ctx, tx); err != nil {
			return err
		}
		c, err := store.GetConsumer(ctx, tx, id)
		if err != nil {
			return err
		}
		adapter, err := s.Adapters.Get(c.Adapter)
		if err != nil {
			return err
		}
		if adapter.Manifest().Capabilities.InProcess {
			return conflictf("the console manages scheduling for this consumer")
		}
		at := s.Clock.Now()
		previous := "off"
		if v := ConsumerDeliveryWindow(c, at); v != nil {
			previous = v.Revision
		}
		if current != previous {
			return conflictf("the maintenance window changed. Reload the consumer and review the current schedule")
		}
		next := "off"
		if w != (DeliveryWindow{Days: "off"}) {
			v, err := w.toSave(at)
			if err != nil {
				return err
			}
			next = v.Revision
		}
		if next == previous {
			return nil
		}
		var cfg map[string]json.RawMessage
		if json.Unmarshal(c.Config, &cfg) != nil || cfg == nil {
			return conflictf("consumer settings are unreadable. Automatic delivery remains blocked")
		}
		if next == "off" {
			delete(cfg, "deliveryWindow")
		} else {
			cfg["deliveryWindow"] = json.RawMessage(store.JSONString(w))
		}
		if _, err := tx.ExecContext(ctx, `UPDATE consumers SET config=? WHERE id=? AND removed_name IS NULL`, store.JSONString(cfg), id); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{
			Actor: a.who.ID, Action: "consumer.delivery_window_changed", ObjectType: "consumer", ObjectID: id,
			Detail: map[string]any{"previous": previous, "schedule": next, "ownerTeamId": c.OwnerTeamID},
		})
	})
}

// SystemWindow is the own window of a system as one that could be proposed:
// Days "off" when it has none.
func SystemWindow(c store.Consumer) DeliveryWindow {
	var cfg map[string]json.RawMessage
	if json.Unmarshal(c.Config, &cfg) != nil || cfg == nil {
		return DeliveryWindow{} // invalid, as the rule reads it
	}
	raw, ok := cfg["deliveryWindow"]
	if !ok {
		return DeliveryWindow{Days: "off"}
	}
	var w DeliveryWindow
	if json.Unmarshal(raw, &w) != nil {
		return DeliveryWindow{}
	}
	return w
}

// placeRevision is the schedule of a place as its page shows it.
func placeRevision(b store.Binding, at time.Time) string {
	if v := PlaceWindow(b, at); v != nil {
		return v.Revision
	}
	return FollowSystem
}

// SetPlaceWindow gives a place its own maintenance window, which then applies
// instead of the one of its system, or lets it follow its system again with Days
// "system". Days "off" lets deliveries there start at any time. The places of the
// same certificate on that system are delivered in one change, so they all get
// it. Blackout periods apply as before.
func (a Acting) SetPlaceWindow(ctx context.Context, consumerID, placeID, current string, w DeliveryWindow) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	if approval.IsMCP(ctx) {
		return authz.ErrRole
	}
	if w.TimeZone == "UTC" {
		w.TimeZone = ""
	}
	s := a.s
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := requireGlobalAdministrator(ctx, tx, a.who.ID); err != nil {
			return err
		}
		if err := s.checkRestoreIn(ctx, tx); err != nil {
			return err
		}
		c, err := store.GetConsumer(ctx, tx, consumerID)
		if err != nil {
			return err
		}
		b, err := store.GetBinding(ctx, tx, placeID)
		if err != nil {
			return err
		}
		if b.ConsumerID != c.ID {
			return store.ErrNotFound
		}
		adapter, err := s.Adapters.Get(c.Adapter)
		if err != nil {
			return err
		}
		if adapter.Manifest().Capabilities.InProcess {
			return conflictf("the console manages scheduling for this consumer")
		}
		places, err := store.ListBindings(ctx, tx, c.ID, b.CertificateID)
		if err != nil {
			return err
		}
		// The page shows the window of the place that decides.
		at, previous := s.Clock.Now(), FollowSystem
		if rule := ScheduleOf(c, places); rule.Place != "" {
			owner := places[slices.IndexFunc(places, func(p store.Binding) bool { return p.ID == rule.Place })]
			previous = placeRevision(owner, at)
		}
		if current != previous {
			return conflictf("the maintenance window of this place changed. Reload the system and review the current schedule")
		}
		stored, next := "", FollowSystem
		switch {
		case w == (DeliveryWindow{Days: FollowSystem}):
		case w == (DeliveryWindow{Days: "off"}):
			stored, next = store.JSONString(w), "off"
		default:
			v, err := w.toSave(at)
			if err != nil {
				return err
			}
			stored, next = store.JSONString(w), v.Revision
		}
		ids := []string{}
		for _, p := range places {
			if p.DeliveryWindow != stored {
				ids = append(ids, p.ID)
			}
		}
		if len(ids) == 0 {
			return nil
		}
		if _, err := tx.ExecContext(ctx, `UPDATE bindings SET delivery_window=? WHERE id IN (SELECT value FROM json_each(?))`, stored, store.JSONString(ids)); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{
			Actor: a.who.ID, Action: "binding.delivery_window_changed", ObjectType: "binding", ObjectID: b.ID,
			Detail: map[string]any{"consumer": c.ID, "certificate": b.CertificateID, "places": ids, "previous": previous, "schedule": next, "ownerTeamId": c.OwnerTeamID},
		})
	})
}
