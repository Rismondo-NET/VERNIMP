package lifecycle

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// FollowSystem is the Days of a place that keeps to the window of its system.
const FollowSystem = "system"

// anyTime says that deliveries of the place may start at any time.
func (w DeliveryWindow) anyTime() bool { return w == DeliveryWindow{Days: "off"} }

// Schedule is the time rule for the deliveries of one certificate to one system:
// the blackout periods of the system and the maintenance window that applies,
// which is the own one of the certificate there or else the system's. Every
// reader of a window takes one, so nothing reads the window of a system where a
// certificate has its own.
type Schedule struct {
	c store.Consumer // the system, with the window that applies in its settings
	// own is the window of the certificate there as stored, empty for the system's.
	own string
	// system is the window of the system itself, whichever applies.
	system DeliveryWindow
}

// SystemSchedule is the rule of a system as a whole, for what concerns no one
// certificate: its own window and its periods.
func SystemSchedule(c store.Consumer) Schedule { return ScheduleOf(c, "") }

// ScheduleOf is the rule for the deliveries of one certificate to a system. own
// is its own window there as store.PairWindow reads it.
func ScheduleOf(c store.Consumer, own string) Schedule {
	system := SystemWindow(c)
	if own == "" {
		return Schedule{c: c, system: system}
	}
	var cfg map[string]json.RawMessage
	if json.Unmarshal(c.Config, &cfg) != nil || cfg == nil {
		return Schedule{c: c, own: own, system: system} // unreadable settings block automatic delivery
	}
	switch w, ok := storedWindow(own); {
	case !ok:
		cfg["deliveryWindow"] = json.RawMessage(`{}`) // invalid, so nothing starts by itself
	case w.anyTime():
		delete(cfg, "deliveryWindow")
	default:
		cfg["deliveryWindow"] = json.RawMessage(store.JSONString(w))
	}
	c.Config = json.RawMessage(store.JSONString(cfg))
	return Schedule{c: c, own: own, system: system}
}

// ScheduleIn reads the rule of one certificate on a system.
func ScheduleIn(ctx context.Context, q store.Querier, c store.Consumer, certificateID string) (Schedule, error) {
	own, err := store.PairWindow(ctx, q, DeliveryPair{ConsumerID: c.ID, CertificateID: certificateID})
	return ScheduleOf(c, own), err
}

// ScheduleReader answers with the rule of a certificate on a system.
type ScheduleReader func(c store.Consumer, certificateID string) (Schedule, error)

// Schedules reads the own windows of all pairs once, with the first question.
// Everything that one answer says about many certificates takes the same reader,
// so that its parts agree. A transaction that writes asks ScheduleIn.
func Schedules(ctx context.Context, q store.Querier) ScheduleReader {
	read := sync.OnceValues(func() (map[DeliveryPair]string, error) { return store.PairWindows(ctx, q) })
	return func(c store.Consumer, certificateID string) (Schedule, error) {
		own, err := read()
		return ScheduleOf(c, own[DeliveryPair{ConsumerID: c.ID, CertificateID: certificateID}]), err
	}
}

// eachSchedule reads the rule of the one certificate that is asked about.
func eachSchedule(ctx context.Context, q store.Querier) ScheduleReader {
	return func(c store.Consumer, certificateID string) (Schedule, error) {
		return ScheduleIn(ctx, q, c, certificateID)
	}
}

// System is the system of the rule, with the window that applies.
func (s Schedule) System() store.Consumer { return s.c }

// Own says that the certificate has a window of its own there.
func (s Schedule) Own() bool { return s.own != "" }

// Window is the status of the window that applies, nil when none does.
func (s Schedule) Window(at time.Time) *DeliveryWindowStatus { return ConsumerDeliveryWindow(s.c, at) }

// OwnWindow is the own window for the page of a place: nil when it follows its
// system, Days "off" when deliveries there may start at any time.
func (s Schedule) OwnWindow(at time.Time) *DeliveryWindowStatus {
	if s.own == "" {
		return nil
	}
	w, ok := storedWindow(s.own)
	switch {
	case !ok:
		return DeliveryWindow{}.status(at)
	case w.anyTime():
		return &DeliveryWindowStatus{DeliveryWindow: w, Revision: "off", State: "open", CheckedAt: at.UTC()}
	}
	return w.status(at)
}

// Revision names the own window: FollowSystem without one, "off" for any time.
func (s Schedule) Revision(at time.Time) string {
	if v := s.OwnWindow(at); v != nil {
		return v.Revision
	}
	return FollowSystem
}

// Shown names the window that a review shows for a new place: whose it is and
// its hours. A place that follows its system gets the hours of the system, so a
// change of them counts too.
func (s Schedule) Shown(at time.Time) string {
	if s.Own() {
		return s.Revision(at)
	}
	hours := "off"
	if v := s.Window(at); v != nil {
		hours = v.Revision
	}
	return FollowSystem + ":" + hours
}

// allows says whether a place may be made for the window that was shown.
// FollowSystem alone stands for the system's window, whatever its hours are.
func (s Schedule) allows(shown string, at time.Time) bool {
	return shown == s.Shown(at) || shown == FollowSystem && !s.Own()
}

func storedWindow(stored string) (w DeliveryWindow, ok bool) {
	return w, json.Unmarshal([]byte(stored), &w) == nil
}

// PlaceWindowReview identifies what a person sees before changing the window of
// a certificate on a system: the certificate, the places that get the window,
// their own window and the one of the system. The dialog shows that one also
// while it does not apply, because "Same as the system" chooses it. places are
// those of the certificate there.
func PlaceWindowReview(rule Schedule, certificateID string, places []store.Binding) string {
	ids := []string{}
	for _, b := range places {
		if b.CertificateID == certificateID {
			ids = append(ids, b.ID)
		}
	}
	slices.Sort(ids)
	sum := sha256.Sum256([]byte(store.JSONString([]any{certificateID, ids, rule.own, rule.system})))
	return hex.EncodeToString(sum[:])
}
