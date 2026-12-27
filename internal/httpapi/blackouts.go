package httpapi

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// blackoutBrief is a period where a system is shown.
type blackoutBrief struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Reason   string `json:"reason"`
	StartsAt string `json:"startsAt"`
	EndsAt   string `json:"endsAt"`
}

// deliveryHoldView says that automatic deliveries do not start now, until when,
// and because of which period. Without one it is the maintenance window.
type deliveryHoldView struct {
	Until    *string        `json:"until"`
	Blackout *blackoutBrief `json:"blackout,omitempty"`
}

func briefBlackout(p store.Blackout) blackoutBrief {
	return blackoutBrief{ID: p.ID, Name: p.Name, Reason: p.Reason, StartsAt: *stamp(p.Starts), EndsAt: *stamp(p.Ends)}
}

// deliveryRules are the periods of a consumer that have not ended, and what holds
// automatic deliveries under this rule now.
func deliveryRules(rule lifecycle.Schedule, now time.Time) (periods []blackoutBrief, hold *deliveryHoldView) {
	for _, p := range rule.System().Blackouts {
		if p.Ends.After(now) {
			periods = append(periods, briefBlackout(*p))
		}
	}
	if h := lifecycle.ConsumerDeliveryHold(rule, now); h.Closed {
		hold = &deliveryHoldView{Until: stamp(h.Until)}
		if h.Period != nil {
			brief := briefBlackout(*h.Period)
			hold.Blackout = &brief
		}
	}
	return periods, hold
}

type blackoutEffectView struct {
	Certificate nameRef `json:"certificate"`
	System      nameRef `json:"system"`
	EndsAt      *string `json:"endsAt"`
	RenewsAt    *string `json:"renewsAt"`
	ResumesAt   *string `json:"resumesAt"`
	TooLate     bool    `json:"tooLate"`
}

type blackoutView struct {
	blackoutBrief
	// Starts and Ends are the two times on the clock of TimeZone, for editing.
	Starts     string               `json:"starts"`
	Ends       string               `json:"ends"`
	TimeZone   string               `json:"timeZone"`
	AllSystems bool                 `json:"allSystems"`
	Systems    []nameRef            `json:"systems"`
	Revision   int64                `json:"revision"`
	State      string               `json:"state"` // upcoming, active or ended
	Effects    []blackoutEffectView `json:"effects"`
}

func viewBlackout(p store.Blackout, now time.Time) blackoutView {
	v := blackoutView{blackoutBrief: briefBlackout(p), TimeZone: p.TimeZone, AllSystems: p.AllSystems, Revision: p.Revision,
		State: "active", Systems: []nameRef{}, Effects: []blackoutEffectView{}}
	if v.TimeZone == "" {
		v.TimeZone = "UTC"
	}
	v.Starts, v.Ends = lifecycle.CivilTimes(p)
	if now.Before(p.Starts) {
		v.State = "upcoming"
	} else if !now.Before(p.Ends) {
		v.State = "ended"
	}
	return v
}

// blackoutEffects are the effects of each period on what the caller may see.
// systems are the names of the systems among them.
func (s *Server) blackoutEffects(ctx context.Context, draft *store.Blackout) (out map[string][]blackoutEffectView, systems map[string]string, err error) {
	consumers, err := store.ListConsumers(ctx, s.db())
	if err != nil {
		return nil, nil, err
	}
	systems = map[string]string{}
	for _, c := range consumers {
		if authz.VisibleOwner(ctx, c.OwnerTeamID) {
			systems[c.ID] = c.Name
		}
	}
	effects, err := s.Service.BlackoutEffects(ctx, consumers, draft)
	if err != nil || len(effects) == 0 {
		return nil, systems, err
	}
	certs, err := store.ListCertificates(ctx, s.db())
	if err != nil {
		return nil, nil, err
	}
	certificates := map[string]string{}
	for _, c := range certs {
		if authz.VisibleOwner(ctx, c.OwnerTeamID) {
			certificates[c.ID] = c.Name
		}
	}
	out = map[string][]blackoutEffectView{}
	for _, e := range effects {
		certificate, seen := certificates[e.CertificateID]
		system, also := systems[e.ConsumerID]
		if !seen || !also {
			continue
		}
		out[e.BlackoutID] = append(out[e.BlackoutID], blackoutEffectView{Certificate: nameRef{e.CertificateID, certificate}, System: nameRef{e.ConsumerID, system},
			EndsAt: stamp(e.Ends), RenewsAt: stamp(e.Renews), ResumesAt: stamp(e.Resumes), TooLate: e.TooLate})
	}
	return out, systems, nil
}

// listBlackouts lists the periods that concern a system the caller may see.
func (s *Server) listBlackouts(c *call) (int, any, error) {
	ctx, now := c.r.Context(), s.Service.Clock.Now()
	periods, err := store.ListBlackouts(ctx, s.db())
	if err != nil {
		return failed(err)
	}
	effects, names, err := s.blackoutEffects(ctx, nil)
	if err != nil {
		return failed(err)
	}
	out := []blackoutView{}
	for _, p := range periods {
		v := viewBlackout(p, now)
		for _, id := range p.ConsumerIDs {
			if name, ok := names[id]; ok {
				v.Systems = append(v.Systems, nameRef{id, name})
			}
		}
		if !authz.VisibleOwner(ctx, "") && len(v.Systems) == 0 && (!p.AllSystems || len(names) == 0) {
			continue
		}
		if rows := effects[p.ID]; rows != nil {
			v.Effects = rows
		}
		out = append(out, v)
	}
	return ok(map[string]any{"blackouts": out})
}

// previewBlackout says what a period would mean for the certificates, before it
// is saved. An id names the period that is being changed.
func (s *Server) previewBlackout(c *call) (int, any, error) {
	var in struct {
		lifecycle.BlackoutInput
		ID string `json:"id"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if in.ID == "" {
		in.ID = "draft"
	}
	ctx := c.r.Context()
	p, err := s.Service.DraftBlackout(ctx, in.ID, in.BlackoutInput)
	if err != nil {
		return failed(err)
	}
	effects, _, err := s.blackoutEffects(ctx, &p)
	if err != nil {
		return failed(err)
	}
	v := viewBlackout(p, s.Service.Clock.Now())
	if rows := effects[p.ID]; rows != nil {
		v.Effects = rows
	}
	return ok(v)
}

func (s *Server) createBlackout(c *call) (int, any, error) {
	var in lifecycle.BlackoutInput
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	p, err := s.as(c).SaveBlackout(c.r.Context(), "", 0, in)
	if err != nil {
		return failed(err)
	}
	return made(map[string]string{"id": p.ID})
}

func (s *Server) changeBlackout(c *call) (int, any, error) {
	var in struct {
		lifecycle.BlackoutInput
		Revision int64 `json:"revision"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if _, err := s.as(c).SaveBlackout(c.r.Context(), c.id(), in.Revision, in.BlackoutInput); err != nil {
		return failed(err)
	}
	return nothing()
}

func (s *Server) deleteBlackout(c *call) (int, any, error) {
	q, err := url.ParseQuery(c.r.URL.RawQuery)
	revision, bad := strconv.ParseInt(q.Get("revision"), 10, 64)
	if err != nil || bad != nil || len(q) != 1 {
		return failed(fmt.Errorf("%w: revision is required", errBadRequest))
	}
	if err := s.as(c).DeleteBlackout(c.r.Context(), c.id(), revision); err != nil {
		return failed(err)
	}
	return nothing()
}
