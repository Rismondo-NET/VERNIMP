package lifecycle

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// FollowSystem is the Days of a place that keeps to the window of its system.
const FollowSystem = "system"

// Schedule is the time rule for the deliveries of one certificate to one system:
// the blackout periods of the system and the maintenance window that applies,
// which is the own window of its places or else the system's. Every reader of a
// window takes one, so nothing reads the window of a system where a place has
// its own.
type Schedule struct {
	c store.Consumer // the system, with the window that applies in its settings
	// Place is the place whose own window applies, empty for the system's.
	Place string
}

// SystemSchedule is the rule of a system as a whole, for what concerns no one
// certificate: its own window and its periods.
func SystemSchedule(c store.Consumer) Schedule { return Schedule{c: c} }

// ScheduleOf is the rule for the deliveries of one certificate to a system.
// places are the places of that certificate there; others are left out. They
// are delivered in one change, so they share one window. Should two of them
// differ anyway, the place created first decides.
func ScheduleOf(c store.Consumer, places []store.Binding) Schedule {
	var own *store.Binding
	for i := range places {
		p := &places[i]
		if p.ConsumerID != c.ID || p.DeliveryWindow == "" {
			continue
		}
		if own == nil || p.Created.Before(own.Created) || p.Created.Equal(own.Created) && p.ID < own.ID {
			own = p
		}
	}
	if own == nil {
		return Schedule{c: c}
	}
	var cfg map[string]json.RawMessage
	if json.Unmarshal(c.Config, &cfg) != nil || cfg == nil {
		return Schedule{c: c} // unreadable settings block automatic delivery
	}
	next := map[string]json.RawMessage{}
	for k, v := range cfg {
		next[k] = v
	}
	switch w, ok := placeWindow(own.DeliveryWindow); {
	case !ok:
		next["deliveryWindow"] = json.RawMessage(`{}`) // unreadable: invalid, so nothing starts by itself
	case w == (DeliveryWindow{Days: "off"}):
		delete(next, "deliveryWindow")
	default:
		next["deliveryWindow"] = json.RawMessage(store.JSONString(w))
	}
	c.Config = json.RawMessage(store.JSONString(next))
	return Schedule{c: c, Place: own.ID}
}

// CertificateSchedule is ScheduleOf with the places of a certificate taken from
// all places of a system.
func CertificateSchedule(c store.Consumer, all []store.Binding, certificateID string) Schedule {
	return ScheduleOf(c, slices.DeleteFunc(slices.Clone(all), func(b store.Binding) bool { return b.CertificateID != certificateID }))
}

// System is the system of the rule, with the window that applies.
func (s Schedule) System() store.Consumer { return s.c }

// Window is the status of the window that applies, nil when none does.
func (s Schedule) Window(at time.Time) *DeliveryWindowStatus { return ConsumerDeliveryWindow(s.c, at) }

func placeWindow(stored string) (DeliveryWindow, bool) {
	var w DeliveryWindow
	if strings.TrimSpace(stored) == "" || json.Unmarshal([]byte(stored), &w) != nil {
		return w, false
	}
	return w, true
}

// PlaceWindow is the own window of a place for its page: nil when it follows
// its system, Days "off" when deliveries there may start at any time.
func PlaceWindow(b store.Binding, at time.Time) *DeliveryWindowStatus {
	if b.DeliveryWindow == "" {
		return nil
	}
	w, ok := placeWindow(b.DeliveryWindow)
	switch {
	case !ok:
		return DeliveryWindow{}.status(at)
	case w == (DeliveryWindow{Days: "off"}):
		return &DeliveryWindowStatus{DeliveryWindow: w, Revision: "off", State: "open", CheckedAt: at.UTC()}
	}
	return w.status(at)
}

// Schedules reads the places of every system once, for readers that go through
// many certificates.
func Schedules(ctx context.Context, q store.Querier) (func(c store.Consumer, certificateID string) Schedule, error) {
	all, err := store.ListAllBindings(ctx, q)
	if err != nil {
		return nil, err
	}
	byPair := map[[2]string][]store.Binding{}
	for _, b := range all {
		if b.DeliveryWindow != "" {
			key := [2]string{b.ConsumerID, b.CertificateID}
			byPair[key] = append(byPair[key], b)
		}
	}
	return func(c store.Consumer, certificateID string) Schedule {
		return ScheduleOf(c, byPair[[2]string{c.ID, certificateID}])
	}, nil
}

// ScheduleIn reads the places of one certificate on a system.
func ScheduleIn(ctx context.Context, q store.Querier, c store.Consumer, certificateID string) (Schedule, error) {
	places, err := store.ListBindings(ctx, q, c.ID, certificateID)
	return ScheduleOf(c, places), err
}
