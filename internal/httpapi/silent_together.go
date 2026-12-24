package httpapi

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// joinSilent makes one row of the rows of computers that went silent together,
// by the same rule as the messages. It works on what the caller may see, so it
// counts nothing else. The page of one computer keeps the row of its own, see
// fleet.single.
//
// Where a certificate ends within a week, the outage has a date. Those rows do
// not disappear in the crowd: up to three stand for themselves, more share a
// second, red row.
func (s *Server) joinSilent(ctx context.Context, admin bool, f *fleet) error {
	f.single = slices.Clone(f.incidents)
	var silent []*incidentView
	var opened []time.Time
	for _, row := range f.incidents {
		// An identity that expired, or a computer that was paused, needs a step on each of them.
		if row.shown.kind == workerchan.SilentCondition && !row.has(cause.HostIdentityExpired, cause.HostSuspended) {
			silent, opened = append(silent, row), append(opened, row.shown.since)
		}
	}
	gone := map[*incidentView]bool{}
	for _, crowd := range notify.SilentTogether(opened) {
		var soon, rest []*incidentView
		for _, i := range crowd {
			if f.endsWithinAWeek(instant(silent[i].FirstEnd)) {
				soon = append(soon, silent[i])
			} else {
				rest = append(rest, silent[i])
			}
		}
		id := fmt.Sprintf("computers:silent:%d", opened[crowd[0]].UnixMilli())
		for _, i := range crowd {
			part := silent[i]
			part.Summary += fmt.Sprintf(" %d more computers went silent at about the same time.", len(crowd)-1)
		}
		if len(rest) > 1 {
			row, err := s.silentRow(ctx, admin, f, id, rest)
			if err != nil {
				return err
			}
			switch n := len(soon); {
			case n == 1:
				row.Summary += " 1 more is listed separately, because a certificate on it ends within a week."
			case n > 1:
				row.Summary += fmt.Sprintf(" %d more are listed separately, because a certificate on them ends within a week.", n)
			}
			for _, part := range rest {
				gone[part] = true
			}
			f.incidents = append(f.incidents, row)
		}
		if len(soon) > 3 {
			row, err := s.silentRow(ctx, admin, f, id+":soon", soon)
			if err != nil {
				return err
			}
			row.Title = fmt.Sprintf("%d silent computers have a certificate that ends within a week", len(soon))
			for _, part := range soon {
				gone[part] = true
			}
			f.incidents = append(f.incidents, row)
		}
	}
	f.incidents = slices.DeleteFunc(f.incidents, func(row *incidentView) bool { return gone[row] })
	return nil
}

// silentRow is the row for all of these rows of one computer each.
func (s *Server) silentRow(ctx context.Context, admin bool, f *fleet, id string, parts []*incidentView) (*incidentView, error) {
	row := &incidentView{ID: id}
	var hosts []string
	for _, part := range parts {
		row.members = append(row.members, part.members...)
		hosts = append(hosts, part.Object.ID)
	}
	what, err := s.Service.Notifications.Silence(ctx, s.db(), hosts, admin, f.limited)
	if err != nil {
		return nil, err
	}
	f.finish(row)
	// Computers without a system of their own yet are named as well.
	row.Systems = []nameRef{}
	known := map[string]bool{}
	for _, part := range parts {
		refs := part.Systems
		if _, ok := f.host[part.Object.ID]; ok && len(refs) == 0 {
			refs = []nameRef{f.systemRef(part.Object.ID)}
		}
		for _, ref := range refs {
			if !known[ref.ID] {
				known[ref.ID] = true
				row.Systems = append(row.Systems, ref)
			}
		}
	}
	slices.SortFunc(row.Systems, func(a, b nameRef) int { return strings.Compare(a.Name+"\x00"+a.ID, b.Name+"\x00"+b.ID) })
	row.Title, row.Summary, row.NextStep, row.Page, row.PageName = what.Title, what.Summary, what.NextStep, what.Page, what.PageName
	row.Cause = &causeView{Code: "computers_silent", Summary: what.Summary, Severity: "warning", Evidence: map[string]any{}}
	row.Object = incidentObject{"system", "computers", ""}
	if !what.Since.IsZero() {
		row.Since = stamp(what.Since)
	}
	return row, nil
}

// readsServer says whether this person can open the settings of the server.
func (c *call) readsServer() bool { return authz.Allow(authz.Role(c.user.Role), authz.Manage) }
