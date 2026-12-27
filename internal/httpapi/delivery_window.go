package httpapi

import (
	"context"

	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// placeWindow is the window of one certificate on a system, for its places there.
type placeWindow struct {
	own    *lifecycle.DeliveryWindowStatus
	held   *deliveryHoldView // only with an own window
	review string
}

// loadSchedules reads the time rules once, for everything that one answer says.
func (sn *snapshot) loadSchedules(ctx context.Context, q store.Querier) (err error) {
	if sn.scheduleOf == nil {
		sn.scheduleOf, err = lifecycle.Schedules(ctx, q)
	}
	return err
}

// placeWindows are those of a system by certificate.
func (s *Server) placeWindows(ctx context.Context, sn *snapshot, consumer store.Consumer, bindings []store.Binding) (map[string]placeWindow, error) {
	if err := sn.loadSchedules(ctx, s.db()); err != nil {
		return nil, err
	}
	places := map[string][]store.Binding{}
	for _, b := range bindings {
		places[b.CertificateID] = append(places[b.CertificateID], b)
	}
	out := map[string]placeWindow{}
	for certificate, of := range places {
		rule := sn.scheduleOf(consumer, certificate)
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
