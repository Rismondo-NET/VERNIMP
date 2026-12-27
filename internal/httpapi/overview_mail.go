package httpapi

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// unplannedNotice is how long before its end a certificate that nothing renews
// is in the mail for the first time, counted from the next mail.
const unplannedNotice = 30 * 24 * time.Hour

// Overview is what the page of this name says to an administrator of this
// database, for the summary that leaves by itself. It implements
// notify.OverviewSource.
func (s *Server) Overview(ctx context.Context, w notify.OverviewWindow) notify.Overview {
	return s.overviewFor(ctx, string(authz.Admin), w)
}

// overviewFor asks the handlers of the Overview, so that both count the same.
// The account has hidden nothing. In a tenant the backup and the alerts of the
// installation stay out, as they do for its administrators.
func (s *Server) overviewFor(ctx context.Context, role string, w notify.OverviewWindow) notify.Overview {
	ask := func(values url.Values) *call {
		r := (&http.Request{Method: http.MethodGet, URL: &url.URL{Path: "/", RawQuery: values.Encode()}}).WithContext(ctx)
		c := &call{r: r, user: store.User{ID: "system", Role: role}}
		if s.CellID != "" {
			c.edge = s
		}
		return c
	}
	out := notify.Overview{OverviewWindow: w}
	rows, certificates, err := s.whatNeedsSomebody(ask(nil))
	if out.Needs.Unread = err != nil; err == nil {
		addNeeds(&out, rows, certificates, w)
	}
	// What waits for somebody is not said twice, so the rest needs both.
	if out.Coming.Unread, out.Unplanned.Unread = err != nil, err != nil; err == nil {
		addPlans(&out, rows, certificates, w)
	}
	var devices notify.OverviewDevices
	if out.Done, devices, err = s.doneSince(ask(url.Values{"finished": {"automatic"}, "since": {w.From.UTC().Format(time.RFC3339Nano)}}), w); err != nil {
		out.Done = notify.OverviewPart{Unread: true}
	}
	if counts := countCertificates(certificates, w.Through); counts.Devices > 0 {
		out.Devices = &devices
		addDevices(out.Devices, counts)
	}
	if out.Solved, err = s.solved(ask(nil), w); err != nil {
		out.Solved = notify.OverviewPart{Unread: true}
	}
	return out
}

// addDevices has numbers and no names: there can be thousands, and each device
// renews its own certificate.
func addDevices(out *notify.OverviewDevices, counts listCounts) {
	out.Total, out.InOrder, out.Ending = counts.Devices, counts.DeviceStates[deviceInOrder], counts.DeviceStates[deviceEnding]
	out.Text, out.Profiles.Count = deviceWords(counts.DeviceStates), len(counts.DeviceProfiles)
	for _, p := range counts.DeviceProfiles {
		item := notify.OverviewItem{Title: p.name(), Text: fmt.Sprintf("has %d: %s", p.Devices, deviceWords(p.States)), URL: "certificates?list=devices"}
		if p.Profile != nil {
			item.URL += "&profile=" + url.QueryEscape(p.Profile.ID)
		}
		out.Profiles.Items = append(out.Profiles.Items, item)
	}
}

func addNeeds(out *notify.Overview, rows []*incidentView, certificates []certificateView, w notify.OverviewWindow) {
	for _, row := range rows {
		if row.Hidden || row.Object.Type == "notification_channel" && row.Object.ID == w.Channel {
			continue
		}
		out.Needs.Count++
		if end := instant(row.FirstEnd); end.After(w.Through) && (out.FirstEnd == nil || end.Before(*out.FirstEnd)) {
			out.FirstEnd = &end
		}
		title, said := row.heading()
		item := notify.OverviewItem{Title: title, URL: cmp.Or(row.Page, "overview"), Page: cmp.Or(row.PageName, "Overview")}
		var text []string
		switch row.Object.Type {
		case "certificate":
			item.Certificates = []string{row.Object.ID}
		case "dns_profile", "ca_profile":
			item.Certificates = make([]string, 0, len(row.Certificates))
			for _, cert := range row.Certificates {
				item.Certificates = append(item.Certificates, cert.ID)
			}
		}
		if row.Page == "alerts" && len(row.Alerts) > 0 {
			item.URL += "?alert=" + url.QueryEscape(row.Alerts[0].ID)
		}
		switch approval := row.approvalBy(certificates, w.Zone); {
		case approval != "":
			text = append(text, approval)
		case said:
		case row.shown.alert != nil:
			item.Alert = row.shown.alert
		case row.shown.job != nil:
			// What the job recorded can quote a device. The page has it.
			text = append(text, cause.Sentence(cause.Cause{Code: row.Cause.Code}, false))
		case row.Object.Type == "system_setup":
			text = append(text, "One of its steps needs a person.")
		default:
			text = append(text, row.Summary)
		}
		if at := row.atStake(title, w); at != "" {
			text = append(text, at)
		}
		item.Text = strings.Join(text, " ")
		out.Needs.Items = append(out.Needs.Items, item)
	}
}

// heading names what is wrong with which thing, as causeTitle does in
// views-overview.js. said is true if it leaves nothing to explain.
func (row *incidentView) heading() (title string, said bool) {
	if strings.HasPrefix(row.ID, "devices:") { // the title has the number and the profile
		return row.Title, false
	}
	name := row.Object.Name
	kind := row.ID[strings.LastIndex(row.ID, ":")+1:]
	if name != "" {
		switch kind {
		case "credential":
			return name + " rejects its credential", true
		case "unreachable":
			return name + " does not answer", true
		case "identity":
			return name + " answers as another device", true
		case "busy":
			return name + " accepts no more requests for now", true
		case "address":
			return "The address of " + name + " is not allowed", true
		}
	}
	if len(row.Certificates) > 0 {
		first := row.Certificates[0].Name
		switch {
		case kind == "failed" && strings.HasPrefix(row.ID, "certificate:"):
			return first + " could not be renewed", false
		case kind == "failed" && len(row.Systems) == 1:
			return first + " was not delivered to " + row.Systems[0].Name, false
		case kind == "failed":
			return first + " was not delivered", false
		case kind == "approval":
			return first + " waits for an approval", false
		}
	}
	if name == "" || row.Object.Type == "system" || strings.Contains(strings.ToLower(row.Title), strings.ToLower(name)) {
		return row.Title, false
	}
	return name + ": " + row.Title, false
}

func mailDay(at *string, zone *time.Location) string {
	return instant(at).In(cmp.Or(zone, time.UTC)).Format("2 January 2006")
}

// approvalBy says until when a certificate waits for its approval.
func (row *incidentView) approvalBy(certificates []certificateView, zone *time.Location) string {
	if !strings.HasSuffix(row.ID, ":approval") {
		return ""
	}
	i := slices.IndexFunc(certificates, func(v certificateView) bool { return v.ID == row.Object.ID })
	if i < 0 || certificates[i].ApprovalNeededBy == nil {
		return ""
	}
	what := map[string]string{"renew": "Its renewal needs an approval by ", "deliver": "Its automatic delivery needs an approval by ",
		"both": "Its renewal and automatic delivery need an approval by "}[certificates[i].ApprovalGap]
	if what == "" {
		return ""
	}
	return what + mailDay(certificates[i].ApprovalNeededBy, zone) + "."
}

// atStake says which certificates end, and when.
func (row *incidentView) atStake(title string, w notify.OverviewWindow) string {
	n := len(row.Certificates)
	if row.FirstEnd == nil || n == 0 {
		if n > 1 && !strings.HasPrefix(row.ID, "devices:") {
			return fmt.Sprintf("%d certificates depend on it.", n)
		}
		return ""
	}
	end := "ends on " + mailDay(row.FirstEnd, w.Zone) + "."
	if !instant(row.FirstEnd).After(w.Through) {
		end = "ended on " + mailDay(row.FirstEnd, w.Zone) + "."
	}
	if strings.HasPrefix(row.ID, "devices:") {
		return "The first one, " + row.Certificates[0].Name + ", " + end
	}
	if n > 1 { // the first of the list ends first
		return fmt.Sprintf("%d certificates depend on it. The first one, %s, %s", n, row.Certificates[0].Name, end)
	}
	if name := row.Certificates[0].Name; !strings.Contains(title, name) {
		return name + " " + end
	}
	return "It " + end
}

// addPlans lists the certificates that come next and those that nothing
// renews. One whose end the mail already tells is in neither. Of the others
// that wait for the same repair nobody can say that they renew by themselves.
// Those of devices have a section of their own.
func addPlans(out *notify.Overview, rows []*incidentView, certificates []certificateView, w notify.OverviewWindow) {
	told, waits := map[string]bool{}, map[string]bool{}
	for _, row := range rows {
		for i, c := range row.Certificates {
			told[c.ID] = told[c.ID] || i == 0 && row.FirstEnd != nil
			waits[c.ID] = true
		}
	}
	add := func(part *notify.OverviewPart, v certificateView, at *string, text string) {
		t := instant(at)
		part.Items = append(part.Items, notify.OverviewItem{Title: v.Name, Text: text, At: &t, URL: "certificates/" + v.ID})
	}
	within := func(at *string, from, until time.Time) bool {
		t := instant(at)
		return at != nil && !t.Before(from) && t.Before(until)
	}
	for _, v := range certificates {
		if told[v.ID] || v.Category == store.Devices {
			continue
		}
		switch unplanned := slices.Contains([]string{"none", "paused", "on_hold", "by_hand"}, v.Renewal); {
		case v.Renewal == "renew" && !waits[v.ID] && v.Next != nil && v.Next.Kind == "renew" && within(v.Next.At, w.Through, w.Next):
			add(&out.Coming, v, v.Next.At, "renews by itself")
		case v.Renewal == "approve" && within(v.ApprovalNeededBy, w.Through, w.Next):
			add(&out.Coming, v, v.ApprovalNeededBy, "needs an approval at the latest")
		case !unplanned && within(v.NotAfter, w.Through, w.Next):
			add(&out.Coming, v, v.NotAfter, "ends")
		case unplanned:
			if within(v.NotAfter, w.From, w.Next.Add(unplannedNotice)) {
				ends := "ends"
				if !instant(v.NotAfter).After(w.Through) {
					ends = "ended"
				}
				add(&out.Unplanned, v, v.NotAfter, map[string]string{"none": "has no renewal planned and ", "paused": "is paused and ",
					"on_hold": "is on hold and ", "by_hand": "is renewed by hand and "}[v.Renewal]+ends)
			}
		}
	}
	for _, part := range []*notify.OverviewPart{&out.Coming, &out.Unplanned} {
		part.Count = len(part.Items)
		slices.SortStableFunc(part.Items, func(a, b notify.OverviewItem) int { return a.At.Compare(*b.At) })
	}
}

// proven are the renewals that are complete and the deliveries that were seen
// live, whoever or whatever started them.
const proven = `SELECT c.id,c.name,x.version_id,x.consumer_id,x.at_ms,
	EXISTS(SELECT 1 FROM versions got WHERE got.id=x.version_id AND (got.deleted_before>0
		OR EXISTS(SELECT 1 FROM versions had WHERE had.certificate_id=c.id AND had.rowid<got.rowid))),
	EXISTS(SELECT 1 FROM observations o WHERE o.deployment_id=x.deployment_id AND o.purpose='deploy' AND o.fingerprint_match=1 AND o.error=''),
	EXISTS(SELECT 1 FROM jobs j JOIN audit_log a ON a.ts_ms BETWEEN j.created_ms-60000 AND j.created_ms+60000 AND a.object_id=j.id
		AND a.action='job.submitted' AND a.actor<>'system' WHERE j.id=x.job_id)
	FROM (SELECT n.certificate_id,n.version_id,'' AS consumer_id,'' AS deployment_id,n.completed_ms AS at_ms,
			COALESCE((SELECT o.job_id FROM acme_orders o WHERE o.id=v.order_id),v.order_id) AS job_id
		FROM notification_renewals n JOIN versions v ON v.id=n.version_id
		UNION ALL SELECT certificate_id,version_id,consumer_id,id,verified_ms,job_id FROM deployments WHERE mode='deploy' AND stage='verified') x
	JOIN certificates c ON c.id=x.certificate_id WHERE x.at_ms>=? AND x.at_ms<?`

// doneSince has one line per version of a certificate, however many deliveries
// it took: every delivery that finished by itself or was proven, with a word
// where a person started it. A renewal has one time, its completion. Until then
// a mail can say that it was delivered somewhere, not that it was renewed.
// The certificates of devices are only counted.
func (s *Server) doneSince(c *call, w notify.OverviewWindow) (out notify.OverviewPart, devices notify.OverviewDevices, err error) {
	answer, err := s.askedJobs(c)
	if err != nil {
		return out, devices, err
	}
	systems, err := s.systemNames(c)
	if err != nil {
		return out, devices, err
	}
	categories, err := store.Categories(c.r.Context(), s.db(), nil)
	if err != nil {
		return out, devices, err
	}
	counted := map[string]bool{} // devices, and whether they had a certificate before
	type delivery struct {
		system       string // "" if it is gone
		seen, person bool   // each of its deliveries
	}
	type done struct {
		certificate     nameRef
		renewed, person bool   // a person started the renewal
		via             string // SCEP or EST, for one that is no device
		to              map[string]delivery
		at              time.Time
	}
	by := map[string]*done{}
	add := func(version string, certificate nameRef, at time.Time) *done {
		if by[version] == nil {
			by[version] = &done{certificate: certificate, to: map[string]delivery{}, at: at}
		}
		return by[version]
	}
	deliver := func(one *done, system *nameRef, seen, person bool) {
		var to nameRef
		if system != nil {
			to = *system
		}
		if had, ok := one.to[to.ID]; ok {
			seen, person = seen && had.seen, person && had.person
		}
		one.to[to.ID] = delivery{to.Name, seen, person}
	}
	for _, j := range answer.(map[string]any)["jobs"].([]jobView) {
		if j.Kind != "deploy" || j.Result == nil || j.Result.Certificate == nil || !instant(j.UpdatedAt).Before(w.Through) {
			continue
		}
		one := add(cmp.Or(j.Result.VersionID, j.ID), *j.Result.Certificate, instant(j.UpdatedAt))
		deliver(one, j.Result.System, j.Result.SeenAt != nil, false)
	}
	rows, err := s.db().QueryContext(c.r.Context(), proven, store.Ms(w.From), store.Ms(w.Through))
	if err != nil {
		return out, devices, err
	}
	defer rows.Close()
	for rows.Next() {
		var certificate nameRef
		var version, consumer string
		var at int64
		var again, seen, person bool
		if err := rows.Scan(&certificate.ID, &certificate.Name, &version, &consumer, &at, &again, &seen, &person); err != nil {
			return out, devices, err
		}
		enrolled := categories[certificate.ID]
		if enrolled.Category == store.Devices {
			counted[certificate.ID] = counted[certificate.ID] || again
			continue
		}
		certificate.Name = store.CertificateDisplayName(certificate.ID, certificate.Name)
		one := add(version, certificate, store.T(at))
		if consumer == "" {
			one.renewed, one.person, one.via, one.at = true, person, strings.ToUpper(enrolled.Protocol), store.T(at)
		} else if system, ok := systems[consumer]; ok {
			deliver(one, &system, seen, person)
		} else {
			deliver(one, nil, seen, person)
		}
	}
	if err := rows.Err(); err != nil {
		return out, devices, err
	}
	for _, again := range counted {
		if devices.Issued++; again {
			devices.Renewed++
		}
	}
	for _, one := range by {
		text, seen, person := "was renewed", len(one.to) > 0, len(one.to) > 0
		if one.via != "" {
			text = "was issued through " + one.via + ". Installation is unconfirmed"
		} else if len(one.to) > 0 {
			if text += " and delivered"; !one.renewed {
				text = "was delivered"
			}
			_, somewhere := one.to[""]
			for _, d := range one.to {
				seen, person = seen && d.seen, person && d.person
				if !somewhere && len(one.to) == 1 {
					text += " to " + d.system
				}
			}
			if !somewhere && len(one.to) > 1 {
				text += fmt.Sprintf(" to %d systems", len(one.to))
			}
			if seen {
				text += ", seen live"
			}
		}
		if one.via == "" && (one.person || !one.renewed && person) {
			text += ", started by a person"
		}
		out.Items = append(out.Items, notify.OverviewItem{Title: one.certificate.Name, Text: text, At: &one.at, URL: "certificates/" + one.certificate.ID})
	}
	slices.SortFunc(out.Items, func(a, b notify.OverviewItem) int {
		return cmp.Or(b.At.Compare(*a.At), strings.Compare(a.Title, b.Title), strings.Compare(a.Text, b.Text))
	})
	out.Count = len(out.Items)
	return out, devices, nil
}

// solved are the alerts that closed since the last mail, the failures first.
func (s *Server) solved(c *call, w notify.OverviewWindow) (out notify.OverviewPart, err error) {
	alerts, err := store.ListAlertsByState(c.r.Context(), s.db(), "closed")
	if err != nil {
		return out, err
	}
	alerts = slices.DeleteFunc(alerts, func(a store.Alert) bool {
		return a.Closed.Before(w.From) || !a.Closed.Before(w.Through) || a.ObjectID == w.Channel && a.ObjectType == "notification_channel"
	})
	views, err := s.alertViews(c, alerts)
	if err != nil {
		return out, err
	}
	failed := func(a alertView) bool {
		return a.Severity == "error" || failure(strings.SplitN(a.Condition, ":", 2)[0])
	}
	slices.SortStableFunc(views, func(a, b alertView) int {
		switch x, y := failed(a), failed(b); {
		case x && !y:
			return -1
		case y && !x:
			return 1
		}
		return 0
	})
	for _, a := range views {
		title := a.Title
		if a.ObjectName != "" && !strings.Contains(strings.ToLower(title), strings.ToLower(a.ObjectName)) {
			title = a.ObjectName + ": " + title
		}
		at, text := instant(a.ClosedAt), "was cleared"
		if a.ObjectRemoved {
			text = "ended because it was removed"
		} else if failed(a) {
			text = "was solved"
		}
		item := notify.OverviewItem{Title: title, Text: text, At: &at, URL: cmp.Or(a.Page, "alerts")}
		if a.ObjectType == "certificate" {
			item.Certificates = []string{a.ObjectID}
		}
		out.Items = append(out.Items, item)
	}
	out.Count = len(out.Items)
	return out, nil
}

// overviewMail answers what became of the last summaries, and the mail as it
// would be now. A reader gets what the Overview shows a reader.
func (s *Server) overviewMail(c *call) (int, any, error) {
	ctx := c.r.Context()
	states, err := s.Service.Notifications.SummaryStates(ctx)
	if err != nil {
		return notificationAnswer(0, nil, err)
	}
	asked := c.r.URL.Query()
	r, w, err := s.Service.Notifications.OverviewNow(ctx, asked.Get("rule"), asked.Get("channel"))
	if err != nil {
		return notificationAnswer(0, nil, err)
	}
	mail, err := s.Service.Notifications.PreviewOverview(ctx, r, s.overviewFor(ctx, c.user.Role, w))
	return notificationAnswer(http.StatusOK, map[string]any{"sends": states,
		"mail": map[string]string{"subject": mail.Subject, "text": mail.Text, "html": mail.HTML}}, err)
}

func (s *Server) sendOverviewMail(c *call) (int, any, error) {
	var in struct {
		RuleID    string `json:"rule_id"`
		ChannelID string `json:"channel_id"`
		To        string `json:"to"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	ctx := c.r.Context()
	r, w, err := s.Service.Notifications.OverviewNow(ctx, in.RuleID, in.ChannelID)
	if err != nil {
		return notificationAnswer(0, nil, err)
	}
	result, err := s.as(c).SendOverviewMail(ctx, in.ChannelID, in.To, r, s.Overview(ctx, w))
	return notificationAnswer(http.StatusOK, result, err)
}
