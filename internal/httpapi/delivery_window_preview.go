package httpapi

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type windowReview struct {
	Name     string     `json:"name"`
	Reason   string     `json:"reason"`
	NotAfter *time.Time `json:"notAfter,omitempty"`
}

type windowPreview struct {
	CheckedAt        time.Time      `json:"checkedAt"`
	EarliestAt       time.Time      `json:"earliestAt"`
	ClosesAt         *time.Time     `json:"closesAt,omitempty"`
	Blackout         string         `json:"blackout,omitempty"` // the period that puts EarliestAt off
	Paused           bool           `json:"paused"`
	CertificateCount int            `json:"certificateCount"`
	Review           []windowReview `json:"review"`
}

// previewDeliveryWindow reads current bindings and the same newest version as
// the certificate list. The delivery picker may omit an expired current version.
// With place it previews the window of that place, which concerns its
// certificate only; without, that of the system, which concerns the
// certificates whose places follow it.
func (s *Server) previewDeliveryWindow(c *call) (int, any, error) {
	q, err := url.ParseQuery(c.r.URL.RawQuery)
	known := 3 + len(q["timeZone"]) + len(q["place"])
	if err != nil || known > 5 || len(q) != known || len(q["days"]) != 1 || len(q["startUtc"]) != 1 || len(q["endUtc"]) != 1 || len(q["place"]) > 1 {
		return failed(errBadRequest)
	}
	ctx := c.r.Context()
	db := s.db()
	consumer, err := store.GetConsumer(ctx, db, c.id())
	if err != nil {
		return failed(err)
	}
	if !authz.VisibleOwner(ctx, consumer.OwnerTeamID) {
		return failed(store.ErrNotFound)
	}
	adapter, err := s.Service.Adapters.Get(consumer.Adapter)
	if err != nil {
		return failed(err)
	}
	if adapter.Manifest().Capabilities.InProcess {
		return failed(fmt.Errorf("%w: the console manages scheduling for this consumer", lifecycle.ErrConflict))
	}
	w := lifecycle.DeliveryWindow{Days: q.Get("days"), StartUTC: q.Get("startUtc"), EndUTC: q.Get("endUtc"), TimeZone: q.Get("timeZone")}
	bindings, err := store.ListConsumerBindings(ctx, db, consumer.ID)
	if err != nil {
		return failed(err)
	}
	place := store.Binding{}
	if id := q.Get("place"); id != "" {
		i := slices.IndexFunc(bindings, func(b store.Binding) bool { return b.ID == id })
		if i < 0 {
			return failed(store.ErrNotFound)
		}
		place = bindings[i]
	}
	out := windowPreview{CheckedAt: s.Service.Clock.Now().UTC(), Paused: consumer.Paused, Review: []windowReview{}}
	var period *store.Blackout
	if place.ID != "" && w.Days == lifecycle.FollowSystem {
		out.EarliestAt, out.ClosesAt, period, err = lifecycle.SavedDelivery(consumer, out.CheckedAt)
	} else {
		out.EarliestAt, out.ClosesAt, period, err = lifecycle.ProposedDelivery(consumer, w, out.CheckedAt)
	}
	if err != nil {
		return failed(err)
	}
	if period != nil {
		out.Blackout = period.Name
	}
	scheduleOf := s.schedules(c)
	seen := map[string]bool{}
	for _, b := range bindings {
		if seen[b.CertificateID] {
			continue
		}
		seen[b.CertificateID] = true
		// Only the certificates that keep to the window asked about.
		if place.ID == "" {
			if rule, err := scheduleOf(consumer, b.CertificateID); err != nil {
				return failed(err)
			} else if rule.Own() {
				continue
			}
		} else if b.CertificateID != place.CertificateID {
			continue
		}
		cert, err := store.GetCertificate(ctx, db, b.CertificateID)
		if err != nil {
			return failed(err)
		}
		if !authz.VisibleOwner(ctx, cert.OwnerTeamID) {
			continue
		}
		out.CertificateCount++
		row := windowReview{Name: cert.Name}
		v, err := store.LatestVersion(ctx, db, cert.ID)
		switch {
		case errors.Is(err, store.ErrNotFound):
			row.Reason = "no_version"
		case err != nil:
			return failed(err)
		case v.NotAfter.IsZero() || v.NotAfter.Year() < 1 || v.NotAfter.Year() > 9999 || !v.NotAfter.After(v.NotBefore):
			row.Reason = "unknown_expiry"
		case !v.NotAfter.After(out.CheckedAt):
			row.Reason, row.NotAfter = "expired", &v.NotAfter
		case !v.NotAfter.After(out.EarliestAt):
			row.Reason, row.NotAfter = "expires_by_start", &v.NotAfter
		default:
			continue
		}
		out.Review = append(out.Review, row)
	}
	slices.SortFunc(out.Review, func(a, b windowReview) int { return strings.Compare(a.Name, b.Name) })
	return ok(out)
}
