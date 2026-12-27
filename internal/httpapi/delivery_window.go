package httpapi

import (
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// placeWindow is the window of one certificate on a system, for its places there.
type placeWindow struct {
	own    *lifecycle.DeliveryWindowStatus
	held   *deliveryHoldView // only with an own window
	review string
}

// schedules are the time rules for everything that one answer says. They are
// read once, with the first question.
func (s *Server) schedules(c *call) lifecycle.ScheduleReader {
	if c.scheduleOf == nil {
		c.scheduleOf = lifecycle.Schedules(c.r.Context(), s.db())
	}
	return c.scheduleOf
}

// placeWindows are those of a system by certificate.
func (sn *snapshot) placeWindows(consumer store.Consumer, bindings []store.Binding) (map[string]placeWindow, error) {
	places := map[string][]store.Binding{}
	for _, b := range bindings {
		places[b.CertificateID] = append(places[b.CertificateID], b)
	}
	out := map[string]placeWindow{}
	for certificate, of := range places {
		rule, err := sn.scheduleOf(consumer, certificate)
		if err != nil {
			return nil, err
		}
		w := placeWindow{own: rule.OwnWindow(sn.now), review: lifecycle.PlaceWindowReview(rule, certificate, of)}
		if rule.Own() {
			_, w.held = deliveryRules(rule, sn.now)
		}
		out[certificate] = w
	}
	return out, nil
}

func (s *Server) setDeliveryWindow(c *call) (int, any, error) {
	var in struct {
		Current  *string `json:"current"`
		Days     *string `json:"days"`
		StartUTC *string `json:"startUtc"`
		EndUTC   *string `json:"endUtc"`
		TimeZone string  `json:"timeZone"`
		// Place gives one place its own window; Days "system" lets it follow its system.
		Place string `json:"place"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if in.Current == nil || in.Days == nil || in.StartUTC == nil || in.EndUTC == nil {
		return failed(errBadRequest)
	}
	window := lifecycle.DeliveryWindow{Days: *in.Days, StartUTC: *in.StartUTC, EndUTC: *in.EndUTC, TimeZone: in.TimeZone}
	if in.Place != "" {
		if err := s.as(c).SetPlaceWindow(c.r.Context(), c.id(), in.Place, *in.Current, window); err != nil {
			return failed(err)
		}
		return nothing()
	}
	if err := s.as(c).SetDeliveryWindow(c.r.Context(), c.id(), *in.Current, window); err != nil {
		return failed(err)
	}
	return nothing()
}
