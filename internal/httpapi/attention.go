package httpapi

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// certificateNeeds is what a certificate needs somebody for although no alert
// says it: the scheduler has not looked yet, or it raises none. The title
// follows the name of the certificate.
var certificateNeeds = map[string]struct{ title, summary, next string }{
	"revoked":              {"is revoked", "It is revoked and still in use.", "Issue a replacement and deliver it to the places that use this one."},
	"approval":             {"waits for an approval", "Its renewal needs an approval.", "Open the certificate and give the approval."},
	"ended":                {"has ended", "Clients no longer trust it.", "Issue a new version and deliver it, or archive the certificate."},
	"not_right":            {"is not served", "The last live check saw it.", "Open the certificate and deliver its newest version."},
	cause.LeakedKey:        {"needs a new key", "Its private key was reported as leaked.", "Open the certificate and follow the steps under Replace the leaked key."},
	cause.ClockOffset:      {"is not renewed for now", "The clock of its certificate authority differs from the clock of this server.", "Check the time synchronisation of the server."},
	"renewal_not_extended": {"is not renewed for now", "The last renewal did not give it a later end.", "Check the subscription at its certificate authority."},
	"renewal_too_soon":     {"is not replaced early", "Its certificate authority asked for another early replacement.", "Open the certificate and decide whether to reissue it now."},
	"not_accepted":         {"can be refused by clients", "Its newest version is served, but its chain or its names do not fit.", "Open the certificate and read what the last live check says."},
	"not_seen":             {"has no current live check", "Nobody can say what its systems serve now.", "Check it now. If the check fails, read what it says."},
	"not_delivered":        {"is not delivered", "Its newest version has not reached all its systems, and nothing is on its way.", "Open the certificate and deliver its newest version."},
	"ca_decides":           {"waits for its certificate authority", "The authority keeps its order until somebody there decides.", "Ask a certificate manager of the authority to decide on the request."},
	"not_issued":           {"is not issued yet", "Its first certificate is missing.", "Issue it, then deliver it to its systems."},
	"by_hand":              {"is due for its renewal by hand", "VERNIMP does not renew it.", "Take its request to your certificate authority and upload the answer."},
	"paused":               {"is paused and will not be renewed", "Less than a third of its lifetime is left.", "Resume its renewal, or replace it before it ends."},
	"overdue":              {"is overdue for its renewal", "VERNIMP should have renewed it by now, and nothing is running for it.", "Open the certificate and renew it now."},
	"by_client":            {"is not renewed by its client", "The client that asked for it renews it, and has not done so yet.", "Check the client on the system that uses it."},
	"on_hold":              {"is not renewed for now", "Nothing is renewed until the restore is reviewed.", "Review the restore."},
	"no_renewal":           {"has no renewal planned", "VERNIMP does not renew it.", "Check its certificate authority and its renewal settings."},
	"needs_attention":      {"needs attention", "Something is wrong with it.", "Open the certificate and read its status."},
}

// wrong says what a place serves instead of the newest version, or nothing.
func (p *usedPlace) wrong() string {
	switch p.Seen {
	case seenOld:
		return p.System.Name + " still serves an older version"
	case seenOther:
		return p.System.Name + " serves another certificate"
	}
	return ""
}

// overdue is how long after its planned start a renewal or a job may still begin.
const overdue = time.Hour

// saidBy lists the conditions that are about a need, beside the one of its own
// name. A fault is that of its order, or of the delivery to its system.
var saidBy = map[string][]string{
	"revoked":       {cause.RevokedInUse, cause.LeakedKey},
	"approval":      {lifecycle.ConditionApproval, lifecycle.ConditionApprovalDue},
	"ended":         {"fault"},
	"overdue":       {"fault"},
	"by_hand":       {"fault", cause.ManualCSRReady},
	"not_issued":    {"fault", cause.ManualCSRReady, lifecycle.ConditionApproval, lifecycle.ConditionApprovalDue},
	"not_right":     {"fault", "not_serving"},
	"not_accepted":  {"fault", cause.ChainProblem, cause.NameMismatch},
	"not_seen":      {"fault", "live_stale"},
	"not_delivered": {"fault", lifecycle.ConditionApproval, lifecycle.ConditionApprovalDue},
}

// need is one thing a certificate needs somebody for.
type need struct {
	code string
	ends time.Time
	// place is where the wrong thing is, nil for the certificate itself.
	place     *usedPlace
	consumers []string // all such places
	next      string   // the repair, if the words of the code do not name it
}

// needs is what a certificate needs somebody for although no alert may say it.
// Its renewal and what its places serve are judged apart: a delivery renews
// nothing, and an order delivers nothing. A near end is no need by itself.
func (f *fleet) needs(v certificateView) (out []need) {
	if v.Archived {
		return nil
	}
	newest, places := f.newest(v.ID), f.placesOf[v.ID]
	ordered, decision, deliveries := false, false, map[string]time.Time{}
	for _, w := range f.work {
		switch {
		case w.certificate != v.ID || w.blocked || w.late && !w.decision:
		case w.consumer != "":
			deliveries[w.consumer] = w.attempt
		case newest.number == 0 || w.attempt.Before(newest.notAfter): // later saves nothing
			ordered, decision = true, decision || w.decision
		}
	}
	switch code := f.renewalNeed(v, ordered); {
	case f.revoked[newest.fingerprint], f.status(condition{places: places}).Code == "revoked":
		return []need{{code: "revoked", ends: f.ends(v.ID, places)}}
	case decision:
		out = append(out, need{code: "ca_decides", ends: newest.notAfter})
	case newest.number > 0 && !f.now.Before(newest.notAfter) && code != "approval":
		out = append(out, need{code: "ended", ends: newest.notAfter, next: certificateNeeds[code].next})
	case code != "":
		out = append(out, need{code: code, ends: newest.notAfter})
	}
	nowhere := newest.number > 0
	for _, i := range places {
		p := &f.places[i]
		attempt, comes := deliveries[p.ConsumerID]
		nowhere = nowhere && !comes && p.delivered.number == 0 && p.checked.IsZero()
		n := need{ends: p.ends, place: p}
		status := f.status(condition{places: []int{i}})
		switch {
		case p.ends.Before(newest.notAfter) && !p.ends.IsZero() && !f.now.Before(p.ends):
			n.code = "ended"
		case comes && (p.ends.IsZero() || attempt.Before(p.ends)):
		case status.Level == levelAmber:
			if n.code = status.Code; certificateNeeds[n.code].title == "" {
				n.code = "needs_attention"
			}
		case p.Seen == seenRight:
		case p.delivered.number > 0 && p.delivered.number < newest.number && p.delivered.notAfter.Sub(f.now) < p.delivered.life/3:
			n.code, n.ends = "not_delivered", p.delivered.notAfter
		case p.ends.Before(newest.notAfter) && f.endsWithinAWeek(p.ends) && p.ends.Sub(f.now) < newest.life/3:
			n.code = "not_seen" // an older version was served last, and no later check answered
		}
		if n.code != "" {
			out = addPlace(out, n)
		}
	}
	if nowhere && len(places) > 0 {
		for _, i := range places {
			out = addPlace(out, need{code: "not_delivered", ends: newest.notAfter, place: &f.places[i]})
		}
	}
	return out
}

// addPlace makes one need of all places with the same.
func addPlace(out []need, n need) []need {
	i := slices.IndexFunc(out, func(o need) bool { return o.place != nil && o.code == n.code })
	if i < 0 {
		i, out = len(out), append(out, n)
	} else if !n.ends.IsZero() && (out[i].ends.IsZero() || n.ends.Before(out[i].ends)) {
		out[i].ends = n.ends
	}
	out[i].consumers = append(out[i].consumers, n.place.ConsumerID)
	return out
}

// renewalNeed is why a certificate is not replaced without somebody, or nothing.
func (f *fleet) renewalNeed(v certificateView, ordered bool) string {
	newest := f.newest(v.ID)
	left := newest.notAfter.Sub(f.now)
	late, starts := left < newest.life/3, instant(v.RenewalStartsAt)
	_, stopped := certificateNeeds[v.RenewalProblem] // with any other problem it renews, only on another date
	unless := func(fine bool, code string) string {
		if fine {
			return ""
		}
		return code
	}
	switch client := v.InventorySource.Source != ""; {
	case newest.number == 0:
		return unless(client || ordered, "not_issued")
	case client: // it has its own plan
		return unless(!late || left > endsSoon, "by_client")
	case v.Paused:
		return unless(!late, "paused")
	case v.ApprovalNeededBy != nil && instant(v.ApprovalNeededBy).Sub(f.now) <= f.notice:
		return "approval"
	case stopped:
		return v.RenewalProblem
	case v.Renewal == "by_hand":
		return unless(starts.After(f.now), "by_hand")
	case f.held: // the restore has a row
		return unless(!late || left > endsSoon, "on_hold")
	case v.Renewal == "renew" || v.Renewal == "approve":
		return unless(ordered || f.now.Sub(starts) <= overdue, "overdue")
	}
	return "no_renewal"
}

// says reports whether a row already is about this need of v, at this consumer
// if it is one of a place.
func (row *incidentView) says(n need, v certificateView, consumer string) bool {
	return slices.ContainsFunc(row.members, func(m member) bool {
		if n.code == cause.ClockOffset && m.kind == n.code && m.object.ID == v.CAProfileID {
			return true // one clock is one repair for all its certificates
		}
		about := member{certificate: v.ID, consumer: consumer}
		return m.certificate == v.ID && (m.kind == n.code || slices.Contains(saidBy[n.code], m.kind) ||
			slices.Contains(saidBy[n.code], "fault") && m.fault == about.pair() && !m.change)
	})
}

// onlyEnds reports a row that says no more than that the certificate ends,
// there where the need is.
func (row *incidentView) onlyEnds(n need, v certificateView) bool {
	return !slices.ContainsFunc(row.members, func(m member) bool {
		here := m.kind == lifecycle.ConditionExpiring && n.place == nil || m.kind == "live_expiring" && (n.place == nil || slices.Contains(n.consumers, m.consumer))
		return m.certificate != v.ID || !here
	})
}

// holds adds a certificate to a row that says its need for more than this one.
func (row *incidentView) holds(v certificateView, n need, red bool) {
	if slices.ContainsFunc(row.Certificates, func(c incidentCertificate) bool { return c.ID == v.ID }) {
		return
	}
	ends := stamp(n.ends)
	row.Certificates = append(row.Certificates, incidentCertificate{v.ID, v.Name, ends, false})
	if slices.SortStableFunc(row.Certificates, func(a, b incidentCertificate) int { return byEnd(a.EndsAt, b.EndsAt) }); byEnd(ends, row.FirstEnd) < 0 {
		row.FirstEnd = ends
	}
	if red {
		row.Level = levelRed
	}
}

// said completes a row that no alert and no job stands behind.
func said(code string, row incidentView) *incidentView {
	severity := "warning"
	if row.Level == levelRed {
		severity = "error"
	}
	row.Level, row.shown = cmp.Or(row.Level, levelAmber), member{kind: code}
	row.Cause = &causeView{Code: code, Summary: row.Summary, Severity: severity, Evidence: map[string]any{}}
	row.Object.Type = cmp.Or(row.Object.Type, "system")
	row.Certificates, row.Systems, row.Alerts, row.Jobs = list(row.Certificates), list(row.Systems), []incidentAlert{}, []incidentJob{}
	return &row
}

// row says a need that no alert and no job says.
func (n need) row(v certificateView, red, over bool) *incidentView {
	words, level := certificateNeeds[n.code], ""
	if red {
		level = levelRed
	}
	title, ends := v.Name+" "+words.title, stamp(n.ends)
	if n.code == "not_right" {
		if title = n.place.wrong() + " of " + v.Name; n.place.Seen == seenOther {
			title = n.place.wrong() + " than " + v.Name
		}
	}
	return said("certificate_"+n.code, incidentView{ID: "certificate:" + v.ID + ":" + n.code, Level: level, Failed: over, Urgent: n.code == "revoked",
		Title: title, Summary: words.summary, NextStep: cmp.Or(n.next, words.next), Page: "certificates/" + v.ID, PageName: "certificate",
		Object: incidentObject{"certificate", v.ID, v.Name}, Systems: v.Systems, FirstEnd: ends,
		Certificates: []incidentCertificate{{v.ID, v.Name, ends, over}}})
}

// needSomebody are the incidents and a row for every need of a certificate that
// none of them says. An alert that only repeats that the certificate ends joins
// the row that says why. A restore that the caller may not see is said as well:
// nothing renews until it is reviewed.
func (f *fleet) needSomebody(certificates []certificateView) []*incidentView {
	rows := slices.Clone(f.incidents)
	for _, v := range certificates {
		for _, n := range f.needs(v) {
			over := n.code == "ended" || n.code == "revoked"
			red := over || f.endsWithinAWeek(n.ends)
			var row *incidentView
			for _, consumer := range append(n.consumers, "")[:max(len(n.consumers), 1)] {
				i := slices.IndexFunc(f.incidents, func(row *incidentView) bool { return row.says(n, v, consumer) })
				if row = nil; i < 0 {
					break
				}
				row = f.incidents[i]
			}
			if row != nil {
				row.holds(v, n, red)
			} else {
				row = n.row(v, red, over)
				rows = append(rows, row)
			}
			rows = slices.DeleteFunc(rows, func(other *incidentView) bool {
				if other == row || len(other.members) == 0 || !other.onlyEnds(n, v) {
					return false
				}
				row.Alerts, row.Since = append(row.Alerts, other.Alerts...), cmp.Or(row.Since, other.Since)
				return true
			})
		}
	}
	if f.held && !slices.ContainsFunc(rows, func(row *incidentView) bool { return row.has(cause.Restored) }) {
		rows = append(rows, said(cause.Restored, incidentView{ID: "system:restore", Urgent: true, Title: "The restore waits for its review",
			Summary: "This instance was restored from a backup. Nothing is renewed or delivered until an administrator has reviewed it."}))
	}
	return rows
}

// newComputers are those whose agent waits until somebody confirms it.
func (f *fleet) newComputers() (out []nameRef) {
	for id, h := range f.host {
		if h.state == "pending" {
			out = append(out, nameRef{ID: id, Name: h.name})
		}
	}
	return out
}

// serverMatters are what needs somebody beside the certificates and the alerts:
// requests that this person decides, new computers, the backup, channels that nobody hears
// and, for a platform administrator, the alerts of the installation.
func (s *Server) serverMatters(c *call, f *fleet) (rows []*incidentView, err error) {
	ctx := c.r.Context()
	n, err := s.as(c).WaitingRequests(ctx)
	if err != nil {
		return nil, err
	}
	if n > 0 {
		title := "1 request waits for a decision"
		if n > 1 {
			title = fmt.Sprintf("%d requests wait for a decision", n)
		}
		rows = append(rows, said("requests_waiting", incidentView{ID: "requests", Title: title,
			Summary: "Nothing is issued before somebody decides.", NextStep: "Approve or reject each request.", Page: "requests", PageName: "requests"}))
	}
	if waiting := f.newComputers(); len(waiting) > 0 && authz.Allow(authz.Role(c.user.Role), authz.Manage) {
		row := incidentView{ID: "computers", Title: waiting[0].Name + " asks to join", Summary: "It gets no certificate and no key before somebody confirms it.",
			NextStep: "Compare its name and match code with its own screen, then confirm it.", Page: "systems/" + waiting[0].ID, PageName: "computer"}
		if n := len(waiting); n > 1 {
			row.Title, row.Summary = fmt.Sprintf("%d computers ask to join", n), "They get no certificate and no key before somebody confirms them."
			row.NextStep, row.Page, row.PageName = "Compare the name and match code of each with its own screen, then confirm it.", "systems?show=agents", "agents"
		}
		rows = append(rows, said("computers_waiting", row))
	}
	if c.edge == nil && !f.limited && !slices.ContainsFunc(f.incidents, func(row *incidentView) bool { return row.has(cause.BackupStale) }) {
		title, summary := "", ""
		status, err := backup.ReadStatus(ctx, s.db(), s.Service.Clock)
		if err != nil {
			return nil, err
		}
		if status.LastBackup != nil && !status.LastBackup.Authenticated {
			title, summary = "The last backup is not verified", "Nothing proves that its archive was not changed."
		}
		manual, err := s.as(c).ConsoleBackupStatus(ctx)
		if err != nil && !errors.Is(err, authz.ErrRole) {
			return nil, err
		}
		if manual.LastResult != nil && manual.LastResult.Outcome == "unconfirmed" {
			title, summary = "The last manual backup is not confirmed", "It is not known whether its archive is complete."
		}
		if title != "" {
			rows = append(rows, said("backup_unconfirmed", incidentView{ID: "backup", Title: title, Summary: summary,
				NextStep: "Check the archive, or make a new backup.", Page: "settings/backup", PageName: "backup"}))
		}
	}
	if !f.limited {
		channels, err := s.Service.Notifications.Channels(ctx)
		if err != nil {
			return nil, err
		}
		channels = slices.DeleteFunc(channels, func(ch notify.Channel) bool {
			return !ch.PrivateAddressesUnusable || slices.ContainsFunc(f.incidents, func(row *incidentView) bool { return row.Object.ID == ch.ID })
		})
		if n := len(channels); n > 0 {
			title := "1 notification channel cannot be used"
			if n > 1 {
				title = fmt.Sprintf("%d notification channels cannot be used", n)
			}
			rows = append(rows, said("channels_unusable", incidentView{ID: "channels", Title: title, Summary: "Its address is private and not allowed.",
				NextStep: "Allow the address, or change it.", Page: "settings/notifications", PageName: "notifications"}))
		}
	}
	if c.edge == nil || c.edge.Installation == nil || !c.platformAdmin() {
		return rows, nil
	}
	alerts, err := c.edge.Installation.installationAlertViews(c, "open")
	if err != nil {
		return nil, err
	}
	for _, a := range alerts {
		row := said(a.Condition, incidentView{ID: "installation:" + a.ID, Title: a.Title, Summary: a.Cause.Summary, NextStep: a.NextStep, Page: a.Page, PageName: a.PageName,
			Object: incidentObject{a.ObjectType, a.ObjectID, a.ObjectName}, Since: a.OpenedAt, Installation: true})
		if row.Cause = a.Cause; a.Severity == "error" {
			row.Level, row.Urgent = levelRed, true
		}
		row.Alerts = append(row.Alerts, incidentAlert{a.ID, a.Condition, a.Title, a.ObjectType, a.ObjectID})
		rows = append(rows, row)
	}
	return rows, nil
}

// addSetups adds the setups of a system that wait for a person. A row about a
// job of the setup says it already, and the setup says why its certificate is
// not issued.
func (s *Server) addSetups(c *call, f *fleet, rows []*incidentView) ([]*incidentView, error) {
	setups, err := s.as(c).SystemSetups(c.r.Context())
	if err != nil {
		return nil, err
	}
	for _, setup := range setups {
		added := setupMatter(setup, f.systemRef(setup.ConnectionProfileID))
		if i := slices.IndexFunc(rows, func(row *incidentView) bool { return row.Object.Type == "system_setup" && row.Object.ID == setup.ID }); i >= 0 {
			// Its alert says the same, and who waits.
			if added != nil {
				added.Summary, added.Alerts = rows[i].Summary, rows[i].Alerts
			}
			rows = slices.Delete(rows, i, i+1)
		}
		if added == nil || slices.ContainsFunc(rows, func(row *incidentView) bool {
			return slices.ContainsFunc(row.Jobs, func(j incidentJob) bool {
				return slices.ContainsFunc(setup.Steps, func(st lifecycle.SetupStep) bool { return st.JobID == j.ID })
			})
		}) {
			continue
		}
		rows = slices.DeleteFunc(rows, func(row *incidentView) bool {
			return row.ID == "certificate:"+setup.CertificateID+":not_issued" || row.ID == "certificate:"+setup.CertificateID+":not_delivered"
		})
		rows = append(rows, added)
	}
	return rows, nil
}

// setupMatter is what a setup needs a person for, or nil. Whatever is not known
// needs one too: only the setup itself says that it goes on without anybody.
func setupMatter(setup lifecycle.SetupStatus, system nameRef) *incidentView {
	name := cmp.Or(system.Name, setup.Connection.Name, "a system")
	row := incidentView{ID: "setup:" + setup.ID, Page: "secure/" + setup.ID, PageName: "setup", Object: incidentObject{"system_setup", setup.ID, name}, Since: stamp(setup.Updated)}
	if system.Name != "" {
		row.Systems = []nameRef{system}
	}
	switch setup.Needs {
	case "":
		return nil
	case "approval":
		row.Title, row.Summary, row.NextStep = "Securing "+name+" waits for an approval", "Nothing is issued or delivered for it before that.", "Open the setup and give the approval."
	default:
		row.Title, row.Summary, row.NextStep = "Securing "+name+" cannot go on", "One of its steps needs a person.", "Open the setup and follow the step that stopped."
		for _, st := range setup.Steps {
			if st.Problem != nil && st.Problem.Message != "" {
				row.Summary = st.Problem.Message
				break
			}
		}
	}
	return said("setup_waits", row)
}

// markHidden finds the warnings about unknown issuances, the only ones a person
// can hide from their own list, and those that this person has hidden.
func (s *Server) markHidden(c *call, rows []*incidentView) error {
	var cleared map[string]string
	for _, row := range rows {
		m := row.shown
		if m.alert == nil || m.kind != cause.DiscoveryCTExternal || row.Cause.Severity != "warning" || row.Level == levelRed {
			continue
		}
		if cleared == nil {
			var err error
			if cleared, err = store.ClearedAlerts(c.r.Context(), s.db(), c.user.ID); err != nil {
				return err
			}
		}
		row.ClearToken = store.AlertRevision(c.user.ID, *m.alert)
		row.Hidden = cleared[m.alert.ID] == row.ClearToken
	}
	return nil
}

// withoutSettledApprovals drops the alerts that ask for an approval of a
// certificate that needs none now: it was given, or the renewal is paused. The
// scheduler closes such an alert a little later.
func (s *Server) withoutSettledApprovals(ctx context.Context, f *fleet, alerts []store.Alert) ([]store.Alert, error) {
	asks := func(a store.Alert) bool {
		return a.ObjectType == "certificate" && (a.Condition == lifecycle.ConditionApproval || a.Condition == lifecycle.ConditionApprovalDue)
	}
	var certificates []store.Certificate
	var ids []string
	for _, a := range alerts {
		if v, known := f.certificates[a.ObjectID]; known && asks(a) && !slices.Contains(ids, a.ObjectID) {
			certificates, ids = append(certificates, v), append(ids, a.ObjectID)
		}
	}
	if len(ids) == 0 {
		return alerts, nil
	}
	heads, err := store.CertificateVersionHeads(ctx, s.db(), ids)
	if err != nil {
		return nil, err
	}
	plans, err := s.Service.RenewalPlansForReport(ctx, certificates, heads, f.now)
	if err != nil {
		return nil, err
	}
	needs, err := s.Service.RenewalApprovals(ctx, certificates, plans)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(alerts, func(a store.Alert) bool { return asks(a) && heads[a.ObjectID].Number > 0 && needs[a.ObjectID] == nil }), nil
}
