package httpapi

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/monitor"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// incidentView is one thing to repair: every open alert and every parked job
// that the same repair ends. Its words are those of the alert catalogue.
type incidentView struct {
	ID    string `json:"id"`
	Level string `json:"level"`
	// Failed says that a renewal or a delivery has failed. Otherwise a person
	// has to act before one does.
	Failed bool `json:"failed"`
	// Urgent rows come before those with a date.
	Urgent bool `json:"urgent"`
	// Installation rows are about the whole server. Only its administrators get
	// them, in whichever tenant they are.
	Installation bool `json:"installation"`
	// Hidden rows are not counted: this person has hidden them with ClearToken.
	Hidden       bool                  `json:"hidden"`
	ClearToken   string                `json:"clearToken,omitempty"`
	Title        string                `json:"title"`
	Summary      string                `json:"summary"`
	Cause        *causeView            `json:"cause"`
	NextStep     string                `json:"nextStep"`
	Page         string                `json:"page"`
	PageName     string                `json:"pageName,omitempty"`
	Object       incidentObject        `json:"object"`
	Certificates []incidentCertificate `json:"certificates"`
	// Devices is how many of these certificates are of clients and devices.
	Devices       int       `json:"devices,omitempty"`
	Systems       []nameRef `json:"systems"`
	FirstEnd      *string   `json:"firstEnd"`
	Since         *string   `json:"since"`
	NextAttemptAt *string   `json:"nextAttemptAt"` // of VERNIMP, by itself
	// NextAttemptOf is the delivery or the order that is tried then. Others in
	// the row may wait for a person.
	NextAttemptOf *attemptOf      `json:"nextAttemptOf,omitempty"`
	Alerts        []incidentAlert `json:"alerts"`
	Jobs          []incidentJob   `json:"jobs"`

	members []member
	shown   member // whose words the row uses
}

type incidentObject struct {
	Type string `json:"type"`
	ID   string `json:"id"`
	Name string `json:"name"`
}

type attemptOf struct {
	Certificate nameRef  `json:"certificate"`
	System      *nameRef `json:"system,omitempty"` // none for an order
}

type incidentCertificate struct {
	ID     string  `json:"id"`
	Name   string  `json:"name"`
	EndsAt *string `json:"endsAt"`
	// Failed is false for a certificate that is only at risk.
	Failed bool `json:"failed"`
}

type incidentAlert struct {
	ID         string `json:"id"`
	Condition  string `json:"condition"`
	Title      string `json:"title"`
	ObjectType string `json:"objectType"`
	ObjectID   string `json:"objectId"`
}

type incidentJob struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
}

// member is an open alert or a parked job on its way to a row.
type member struct {
	alert *store.Alert
	job   *engine.Job

	kind                              string // the condition without its suffix
	cause                             *causeView
	title, nextStep, page, pageName   string
	object                            incidentObject
	certificate, consumer, connection string
	failed                            bool
	since                             time.Time
	attempt                           time.Time // the next delivery after one that was rolled back
	// fault is the delivery or the order that failed or stopped. Its alert and
	// its job are one row, whatever their causes say.
	fault string
	// change is an order that was to change the certificate. The renewal goes on
	// without it, so it explains nothing about that.
	change bool
	// ownWindows are read if the window of a system is invalid. It is not about
	// the certificates that have their own there.
	ownWindows map[store.DeliveryPair]string
	// blocker is the object whose repair ends more than this one member.
	blocker incidentObject
	touches reach
}

// reach is what a member is about: its own certificate and consumer, or all that
// depends on the object that is broken.
type reach struct{ certificates, consumers []string }

// repair names what a person does about a cause that blocks everything behind
// one provider, CA or device. Causes with the same repair share one row. That a
// device refused something is none of them: two refusals can have two reasons.
func repair(code string) string {
	switch code {
	case cause.CredentialRejected, cause.DNSProviderAuth, cause.DNSKeyRejected, cause.CAEABRejected:
		return "credential"
	case cause.DeviceIdentityChanged:
		return "identity"
	case cause.DNSProviderUnreachable, cause.DNSProviderUnavailable, cause.DeviceUnreachable:
		return "unreachable"
	case cause.DeviceRateLimited:
		return "busy"
	case cause.IssuanceAddressRefused:
		return "address"
	}
	return ""
}

// failure reports the alerts of a renewal or a delivery that failed.
func failure(kind string) bool {
	switch kind {
	case cause.IssuanceFailed, "deploy_failed", cause.ADCSCAError, cause.ADCSIssuedOutOfBand, cause.ADCSRevoked, cause.ADCSInvalidCertificate, cause.ADCSProfileChanged:
		return true
	}
	return false
}

// groupOf finds the conditions of one object that one look at it settles, the
// one that explains the others first.
func groupOf(kind string) (group []string, rank int) {
	for _, group := range [][]string{
		{cause.HostIdentityExpired, cause.HostSuspended, workerchan.SilentCondition, cause.HostIdentityExpiring},
		{cause.BackupStale, "backup_set_incomplete", "backup_set_abandoned"},
		{"not_serving", "live_expiring"},
		{lifecycle.ConditionApproval, lifecycle.ConditionApprovalDue},
	} {
		if i := slices.Index(group, kind); i >= 0 {
			return group, i
		}
	}
	return nil, 0
}

// rowID is the row a member belongs to when it stands for itself. Everything
// that shares it is one row. An alert that no rule knows is a row of its own.
func (m *member) rowID() string {
	group, _ := groupOf(m.kind)
	switch {
	case m.blocker.Type != "":
		return strings.Join([]string{m.blocker.Type, m.blocker.ID, repair(m.cause.Code)}, ":")
	case m.object.Type == monitor.ObjectType:
		return m.object.Type + ":" + m.object.ID
	case group != nil && group[0] == lifecycle.ConditionApproval && m.certificate != "":
		return "certificate:" + m.certificate + ":approval"
	case m.kind == cause.HostInspectOnly && m.connection != "":
		return "connection_profile:" + m.connection + ":" + m.kind
	case m.kind == needsCA:
		return m.pair() + ":" + needsCA
	case m.failed && m.certificate != "":
		return m.pair() + ":failed"
	case group != nil && m.certificate != "":
		return m.pair() + ":" + group[0]
	case group != nil:
		return m.object.Type + ":" + m.object.ID + ":" + group[0]
	case m.alert != nil:
		return "alert:" + m.alert.ID
	}
	return "job:" + m.job.ID
}

func (m *member) pair() string {
	if m.consumer == "" {
		return "certificate:" + m.certificate
	}
	return "consumer:" + m.consumer + ":" + m.certificate
}

// follows reports conditions that only repeat what a failure or a missing
// approval leads to. They join its row, and have their own only without one. An
// address that cannot be checked and a window that opens too late do not: each
// has a repair of its own.
func follows(kind string) bool {
	switch kind {
	case "expiring", "not_serving", "live_expiring":
		return true
	}
	return false
}

// findIncidents puts every open alert the caller may see, and every parked job,
// into exactly one row.
func (s *Server) findIncidents(c *call, f *fleet) error {
	members, err := s.incidentMembers(c, f)
	if err != nil {
		return err
	}
	// What blocks more than this one fault decides its row, else its alert.
	lead := map[string]string{}
	for _, blocked := range []bool{true, false} {
		for _, m := range members {
			if m.fault != "" && lead[m.fault] == "" && (m.blocker.Type != "" || !blocked) {
				lead[m.fault] = m.rowID()
			}
		}
	}
	rows := map[string]*incidentView{}
	add := func(id string, m member) {
		row := rows[id]
		if row == nil {
			row = &incidentView{ID: id}
			rows[id] = row
			f.incidents = append(f.incidents, row)
		}
		row.members = append(row.members, m)
	}
	var later []member
	for _, m := range members {
		if follows(m.kind) || m.kind == cause.NotContactedSinceRestore || m.kind == cause.CRLRestoreHold {
			later = append(later, m)
			continue
		}
		add(cmp.Or(lead[m.fault], m.rowID()), m)
	}
	led := slices.Clone(f.incidents)
	for _, m := range later {
		id := m.rowID()
		if i := slices.IndexFunc(led, func(row *incidentView) bool { return row.explains(m) }); i >= 0 {
			id = led[i].ID
		}
		add(id, m)
	}
	for _, row := range f.incidents {
		f.finish(row)
	}
	if err := s.joinSilent(c.r.Context(), c.readsServer(), f); err != nil {
		return err
	}
	sortIncidents(f.incidents)
	sortIncidents(f.single)
	return nil
}

// decision reports whether the row waits for what only a person can decide. The
// rest is something to repair or to check.
func (row *incidentView) decision() bool {
	switch row.shown.kind {
	case lifecycle.ConditionApproval, lifecycle.ConditionApprovalDue, cause.HostSuspended, cause.HostInspectOnly, cause.HostIdentityCopied,
		cause.HostIdentityReturned, cause.Restored, cause.NotContactedSinceRestore, cause.CRLRestoreHold:
		return true
	}
	return false
}

// sortIncidents puts a restore first, then what is urgent, then what has a
// date, the earliest first, then the rest by age. What is hidden comes last.
func sortIncidents(rows []*incidentView) {
	rank := func(row *incidentView) int {
		switch {
		case row.Hidden:
			return 4
		case row.shown.kind == cause.Restored:
			return 0
		case row.Urgent:
			return 1
		case row.FirstEnd != nil:
			return 2
		}
		return 3
	}
	slices.SortStableFunc(rows, func(a, b *incidentView) int {
		return cmp.Or(rank(a)-rank(b), byEnd(a.FirstEnd, b.FirstEnd), byEnd(a.Since, b.Since))
	})
}

// byEnd is the order of two dates, with none after every date.
func byEnd(a, b *string) int {
	if (a == nil) != (b == nil) {
		if a != nil {
			return -1
		}
		return 1
	}
	return instant(a).Compare(instant(b))
}

func instant(s *string) time.Time {
	t, _ := time.Parse(time.RFC3339, value(s))
	return t
}

// explains reports whether m is only a consequence of this row.
func (row *incidentView) explains(m member) bool {
	return slices.ContainsFunc(row.members, func(root member) bool {
		switch {
		case root.kind == cause.Restored:
			return m.kind == cause.NotContactedSinceRestore || m.kind == cause.CRLRestoreHold
		case m.certificate == "" || root.certificate != m.certificate:
			return false
		case root.change, !root.failed && !strings.HasPrefix(root.kind, "approval_"):
			return false
		}
		// A stuck renewal lets the certificate end at every place. A failed
		// delivery does so only where it failed, and it holds no renewal up.
		return root.consumer == m.consumer || root.consumer == "" && m.kind == "live_expiring"
	})
}

// windowInvalid is the condition of a maintenance window that cannot be used, of
// a system or, with the ID as a suffix, of one certificate there.
const windowInvalid = "delivery_window_invalid"

// incidentMembers describes the open alerts and the parked jobs, alerts first.
func (s *Server) incidentMembers(c *call, f *fleet) ([]member, error) {
	ctx := c.r.Context()
	alerts, err := store.ListAlertsByState(ctx, s.db(), "open")
	if err != nil {
		return nil, err
	}
	bindings := map[string]*usedPlace{}
	for i := range f.places {
		bindings[f.places[i].BindingID] = &f.places[i]
	}
	jobs, err := s.parkedJobs(ctx, f)
	if err != nil {
		return nil, err
	}
	pairs, err := s.jobPairs(ctx, alerts, jobs)
	if err != nil {
		return nil, err
	}
	if alerts, err = s.visibleAlerts(c, alerts); err != nil {
		return nil, err
	}
	if alerts, err = s.withoutSettledApprovals(ctx, f, alerts); err != nil {
		return nil, err
	}
	deliveries, err := s.alertDeliveries(ctx, alerts)
	if err != nil {
		return nil, err
	}
	var ownWindows map[store.DeliveryPair]string
	if slices.ContainsFunc(alerts, func(a store.Alert) bool { return a.Condition == windowInvalid }) {
		if ownWindows, err = store.PairWindows(ctx, s.db()); err != nil {
			return nil, err
		}
	}
	var out []member
	for i, a := range alerts {
		cv, _, words, err := s.describeAlertWith(ctx, deliveries[i], a)
		if err != nil {
			return nil, err
		}
		kind, rest, _ := strings.Cut(a.Condition, ":")
		m := member{alert: &a, ownWindows: ownWindows, kind: kind, cause: cv, title: words.Title, nextStep: words.NextStep, page: words.Page, pageName: words.PageName,
			object: incidentObject{a.ObjectType, a.ObjectID, words.ObjectName}, since: a.Opened,
			failed: failure(kind) && (kind != "deploy_failed" || cv.Severity != "info")}
		if d := deliveries[i]; d != nil && d.redelivery != nil {
			m.attempt = instant(d.redelivery.NextAttemptAt)
		}
		switch a.ObjectType {
		case "certificate":
			m.certificate = a.ObjectID
		case "consumer":
			m.consumer = a.ObjectID
			if p := bindings[rest]; p != nil {
				m.certificate = p.Certificate.ID
			} else if rest != "" {
				m.certificate = rest
			} else {
				m.certificate, _ = a.RenewalEvidence["certificateId"].(string)
			}
		case "connection_profile":
			m.connection = a.ObjectID
		case "worker_host":
			m.connection = f.connectionOf(a.ObjectID)
		case "job":
			m.certificate, m.consumer = pairs[a.ObjectID][0], pairs[a.ObjectID][1]
		}
		if kind == cause.IssuanceFailed {
			f.waitAtCA(&m)
		}
		f.place(&m)
		if failure(kind) && m.certificate != "" {
			m.fault, m.change = m.pair(), m.consumer == "" && f.renewsUnchanged(m.certificate)
		}
		out = append(out, m)
	}
	ordered := map[string]bool{}
	known := notify.Conditions()
	views, err := s.jobViews(ctx, jobs)
	if err != nil {
		return nil, err
	}
	for i, j := range jobs {
		pair := pairs[j.ID]
		m := member{job: &jobs[i], kind: j.CauseCode, cause: views[i].Cause, since: j.Updated,
			certificate: pair[0], consumer: pair[1], object: incidentObject{Type: "job", ID: j.ID}}
		if m.cause == nil {
			m.cause = newCause(cause.Cause{Code: cause.Parked}, false, "warning")
			m.cause.Summary = cmp.Or(j.LastError, m.cause.Summary, "The job stopped and waits for a person.")
		}
		m.failed = m.certificate != "" && m.cause.Severity == "error"
		if m.title = "Stopped: " + cmp.Or(jobTitles[j.Kind], j.Kind); slices.Contains(known, m.cause.Code) {
			m.title, _ = notify.Words(store.Alert{Condition: m.cause.Code, ObjectType: "job"})
		}
		m.nextStep = "Open the job, read its cause and correct it. Then retry it."
		m.page, m.pageName = "jobs/"+j.ID, "job"
		if j.Kind == "issue" && j.CauseCode == cause.ADCSPending {
			f.waitAtCA(&m)
		}
		f.place(&m)
		switch {
		case m.certificate == "":
		case j.SubjectType == "deployment" && m.consumer != "":
			m.fault = m.pair()
		case j.Kind == "issue" && !ordered[m.certificate]: // the newest first, and an older order is another one
			m.fault, ordered[m.certificate], m.change = m.pair(), true, f.renewsUnchanged(m.certificate)
		}
		out = append(out, m)
	}
	return out, nil
}

// waitAtCA says of a member about the orders of a certificate that the newest
// one waits at the CA. The alert of an earlier order stays open until one
// succeeds, but it is no failure as long as this one can still succeed.
func (f *fleet) waitAtCA(m *member) {
	if m.consumer != "" || !f.atCA[m.certificate] {
		return
	}
	words := certificateNeeds[needsCA]
	m.kind, m.failed = needsCA, false
	m.cause = newCause(cause.Cause{Code: cause.ADCSPending}, false, "warning")
	m.cause.Summary = words.summary
	m.title, m.nextStep = f.certificates[m.certificate].Name+" "+words.title, words.next
	m.page, m.pageName = "certificates/"+m.certificate, "certificate"
}

func (f *fleet) connectionOf(host string) string {
	for _, h := range f.host {
		if h.id == host {
			return h.connection
		}
	}
	return ""
}

// place finds what the repair of m is about, and drops what the caller may not
// see. A reader of single teams never learns which connection it is.
func (f *fleet) place(m *member) {
	if _, visible := f.certificates[m.certificate]; !visible {
		m.certificate = ""
	}
	consumer, visible := f.consumers[m.consumer]
	if !visible {
		m.consumer = ""
	} else if !f.limited {
		m.connection = consumer.ConnectionProfileID
	}
	if m.object.Type == "job" {
		if v, ok := f.certificates[m.certificate]; ok {
			m.object.Name = v.Name
		}
	}
	if repair(m.cause.Code) == "" {
		return
	}
	text := func(key string) string { v, _ := m.cause.Evidence[key].(string); return v }
	switch dns, ca := text("dnsProfileId"), text("caProfileId"); {
	case dns != "":
		m.blocker = incidentObject{"dns_profile", dns, text("dnsProfile")}
	case ca != "":
		m.blocker = incidentObject{"ca_profile", ca, text("caProfile")}
	case m.connection != "":
		m.blocker = incidentObject{"connection_profile", m.connection, f.connection[m.connection].Name}
	case m.consumer != "":
		m.blocker = incidentObject{"consumer", m.consumer, consumer.Name}
	}
	if m.blocker.Name == "" && m.blocker.ID == m.object.ID {
		m.blocker.Name = m.object.Name
	}
}

// parkedJobs are the jobs that wait for a person and still matter: a later
// attempt or a delivery that replaced it settles an older one.
func (s *Server) parkedJobs(ctx context.Context, f *fleet) ([]engine.Job, error) {
	scope, args := authz.ReadableSubjects(ctx)
	if scope == "" {
		scope = "1"
	}
	rows, err := s.db().QueryContext(ctx, `SELECT j.rowid,
			EXISTS(SELECT 1 FROM jobs n WHERE n.kind=j.kind AND n.subject_id=j.subject_id AND n.rowid>j.rowid)
		FROM jobs j LEFT JOIN deployments d ON j.subject_type='deployment' AND d.id=j.subject_id
		WHERE j.rowid IN (SELECT rowid FROM jobs WHERE state=? AND `+scope+`)
		AND (d.id IS NULL OR d.superseded_by='' AND d.id NOT IN (SELECT id FROM retired_deliveries) AND EXISTS(
			SELECT 1 FROM bindings b WHERE b.consumer_id=d.consumer_id AND b.certificate_id=d.certificate_id
				AND d.id=(`+store.LatestBindingAttemptSQL+`)))
		ORDER BY j.rowid DESC`, append(append([]any{engine.JobNeedsAttention}, args...), "")...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var keys []int64
	older := map[int]bool{}
	for rows.Next() {
		var key int64
		var replaced bool
		if err := rows.Scan(&key, &replaced); err != nil {
			return nil, err
		}
		older[len(keys)] = replaced
		keys = append(keys, key)
	}
	if err := rows.Err(); err != nil || len(keys) == 0 {
		return nil, err
	}
	rows.Close()
	jobs, err := s.Service.Engine.JobsAt(ctx, keys)
	if err != nil {
		return nil, err
	}
	recovery, err := s.Service.IssueRecovery(ctx, jobs)
	if err != nil {
		return nil, err
	}
	var out []engine.Job
	for i, j := range jobs {
		// An order that the CA may have filled is collected even after a newer one.
		if recovery[j.ID] != "closed" && (!older[i] || recovery[j.ID] == "collect") {
			out = append(out, j)
		}
	}
	return out, nil
}

// jobPairs finds the certificate and the consumer the jobs are about.
func (s *Server) jobPairs(ctx context.Context, alerts []store.Alert, jobs []engine.Job) (map[string][2]string, error) {
	var ids []string
	for _, a := range alerts {
		if a.ObjectType == "job" {
			ids = append(ids, a.ObjectID)
		}
	}
	for _, j := range jobs {
		ids = append(ids, j.ID)
	}
	out := map[string][2]string{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := s.db().QueryContext(ctx, `SELECT j.id,COALESCE(d.certificate_id,b.certificate_id,c.id,''),COALESCE(d.consumer_id,b.consumer_id,'')
		FROM jobs j LEFT JOIN deployments d ON j.subject_type='deployment' AND d.id=j.subject_id
		LEFT JOIN bindings b ON j.subject_type='binding' AND b.id=j.subject_id
		LEFT JOIN certificates c ON j.subject_type='certificate' AND c.id=j.subject_id
		WHERE j.id IN (SELECT value FROM json_each(?))`, store.JSONString(ids))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var pair [2]string
		if err := rows.Scan(&id, &pair[0], &pair[1]); err != nil {
			return nil, err
		}
		out[id] = pair
	}
	return out, rows.Err()
}

// finish says of a row what its members say together.
func (f *fleet) finish(row *incidentView) {
	row.shown = slices.MinFunc(row.members, func(a, b member) int { return a.weight() - b.weight() })
	m := row.shown
	row.Title, row.Cause, row.Summary, row.Object = m.title, m.cause, m.cause.Summary, m.object
	row.NextStep, row.Page, row.PageName = m.nextStep, m.page, m.pageName
	if m.blocker.Type != "" {
		row.Object = m.blocker
	}
	// Whoever repairs the cause has to know that a change may have arrived.
	if i := slices.IndexFunc(row.members, func(m member) bool { return m.cause.Code == cause.DeliveryOutcomeUnknown }); i >= 0 && m.cause.Code != cause.DeliveryOutcomeUnknown {
		row.Summary += " " + row.members[i].cause.Summary
	}
	failed := map[string]bool{}    // certificates, true when one failed
	consumers := map[string]bool{} // where
	var since, attempt time.Time
	try := func(at time.Time, m *member) {
		if at.IsZero() || !attempt.IsZero() && !at.Before(attempt) {
			return
		}
		attempt, row.NextAttemptOf = at, nil
		if v, ok := f.certificates[m.certificate]; ok {
			row.NextAttemptOf = &attemptOf{Certificate: nameRef{v.ID, v.Name}}
			if ref, ok := f.system[m.consumer]; ok {
				row.NextAttemptOf.System = &ref
			}
		}
	}
	row.Alerts, row.Jobs = []incidentAlert{}, []incidentJob{}
	for i := range row.members {
		m := &row.members[i]
		m.touches = f.reach(m)
		row.Failed = row.Failed || m.failed
		for _, id := range m.touches.certificates {
			failed[id] = failed[id] || m.failed && id == m.certificate
		}
		for _, id := range m.touches.consumers {
			consumers[id] = true
		}
		if since.IsZero() || m.since.Before(since) {
			since = m.since
		}
		if m.alert != nil {
			row.Alerts = append(row.Alerts, incidentAlert{m.alert.ID, m.alert.Condition, m.title, m.object.Type, m.object.ID})
		} else {
			row.Jobs = append(row.Jobs, incidentJob{m.job.ID, m.job.Kind})
		}
		try(m.attempt, m)
		if m.failed {
			for _, w := range f.work {
				if w.certificate == m.certificate && w.consumer == m.consumer {
					try(w.attempt, m)
				}
			}
		}
	}
	row.Since, row.NextAttemptAt = stamp(since), stamp(attempt)
	row.Systems = []nameRef{}
	for id := range consumers {
		if ref := f.system[id]; ref.ID != "" && !slices.Contains(row.Systems, ref) {
			row.Systems = append(row.Systems, ref)
		}
	}
	if m.connection != "" && len(row.Systems) == 0 {
		row.Systems = append(row.Systems, f.systemRef(m.connection))
	}
	slices.SortFunc(row.Systems, func(a, b nameRef) int { return strings.Compare(a.Name+"\x00"+a.ID, b.Name+"\x00"+b.ID) })
	row.Level = levelAmber
	// A full disk stops every renewal, and its alert opens when a backup may no longer fit.
	if row.Failed || row.has(cause.DiscoveryExpired, cause.DiskSpace, cause.HostIdentityExpired) {
		row.Level = levelRed
	}
	row.Certificates = []incidentCertificate{}
	var first time.Time
	for id, bad := range failed {
		places := slices.DeleteFunc(slices.Clone(f.placesOf[id]), func(i int) bool { return !consumers[f.places[i].ConsumerID] })
		if len(places) == 0 {
			places = f.placesOf[id]
		}
		ends := f.ends(id, places)
		if !ends.IsZero() && (first.IsZero() || ends.Before(first)) {
			first = ends
		}
		row.Certificates = append(row.Certificates, incidentCertificate{id, f.certificates[id].Name, stamp(ends), bad})
	}
	slices.SortFunc(row.Certificates, func(a, b incidentCertificate) int {
		return cmp.Or(byEnd(a.EndsAt, b.EndsAt), strings.Compare(a.Name+"\x00"+a.ID, b.Name+"\x00"+b.ID))
	})
	row.FirstEnd = stamp(first)
	if f.endsWithinAWeek(first) {
		row.Level = levelRed
	}
	if m.kind == cause.UnmanagedExpiring {
		// The end that counts is that of the found certificate. Its colour stays
		// that of a warning, because somebody else may renew it.
		end, _ := m.alert.RenewalEvidence["expires_at"].(string)
		row.FirstEnd = stamp(instant(&end))
	}
	row.Urgent = row.has(cause.Restored, cause.RevokedInUse, cause.LeakedKey, cause.ADCSRevoked, cause.HostIdentityExpired) ||
		first.IsZero() && (row.Level == levelRed || row.Cause.Severity == "error")
}

func (row *incidentView) has(kinds ...string) bool {
	return slices.ContainsFunc(row.members, func(m member) bool { return slices.Contains(kinds, m.kind) })
}

// weight puts the member whose words say most about the repair first: the alert
// of the broken object, then what blocks more than one fault, then a failure,
// then what waits, then what follows.
func (m member) weight() int {
	_, rank := groupOf(m.kind)
	switch {
	case m.kind == cause.Restored, m.alert != nil && m.blocker.ID != "" && m.blocker.ID == m.object.ID:
		return 0
	case m.blocker.Type != "" && m.alert != nil:
		return 10
	case m.blocker.Type != "":
		return 11
	case m.failed && m.cause.Code == cause.DeliveryOutcomeUnknown:
		return 22
	case m.failed && m.alert != nil:
		return 20
	case m.failed:
		return 21
	case follows(m.kind):
		return 50 + rank
	case m.alert == nil:
		return 40
	}
	return 30 + rank
}

// computerOnly reports the alerts of a computer that hold up no delivery to it
// and say nothing about the certificates that VERNIMP delivers there: a
// certificate of somebody else, a trusted root, the update of the agent.
func computerOnly(kind string) bool {
	switch kind {
	case cause.UnmanagedExpiring, cause.RenewalUnseen, workerchan.TrustRootsCondition,
		cause.AgentUpdateRetriesExhausted, cause.AgentUpdateSlotStalled, cause.HostIdentityReturned:
		return true
	}
	return false
}

// reach finds what m is about. When the object itself is broken, that is all
// that depends on the provider, CA, connection or host. Everything that ties an
// alert to a certificate asks here: the Overview, the page of a system, and the
// state, the reason and the next step of a certificate.
func (f *fleet) reach(m *member) (out reach) {
	if m.certificate != "" {
		out.certificates = append(out.certificates, m.certificate)
	}
	if m.consumer != "" {
		out.consumers = append(out.consumers, m.consumer)
	}
	if m.certificate != "" && (m.alert == nil || m.blocker.ID != m.object.ID) {
		return out
	}
	switch {
	case m.object.Type == "dns_profile", m.object.Type == "ca_profile" && m.blocker.Type != "":
		for id, v := range f.certificates {
			if !v.Archived && (v.CAProfileID == m.object.ID || slices.Contains(v.DNSProfileIDs, m.object.ID)) {
				out.certificates = append(out.certificates, id)
			}
		}
	case m.object.Type == "connection_profile", m.object.Type == "worker_host" && m.connection != "" && !computerOnly(m.kind),
		m.kind == cause.HostInspectOnly, m.kind == windowInvalid && m.certificate == "":
		if m.connection != "" && m.kind != windowInvalid { // a window is of one consumer
			out.consumers = f.members[m.connection]
		}
		for _, id := range out.consumers {
			for _, i := range f.placesOn[id] {
				if m.kind == windowInvalid && m.ownWindows[store.DeliveryPair{ConsumerID: id, CertificateID: f.places[i].Certificate.ID}] != "" {
					continue // it has its own there
				}
				out.certificates = append(out.certificates, f.places[i].Certificate.ID)
			}
		}
	}
	return out
}

func (s *Server) listIncidents(c *call) (int, any, error) {
	rows, _, err := s.whatNeedsSomebody(c)
	if err != nil {
		return failed(err)
	}
	count := 0
	for _, row := range rows {
		if !row.Hidden {
			count++
		}
		if row.has(cause.DiskSpace) && !authz.Allow(authz.Role(c.user.Role), authz.Manage) {
			row.NextStep = "Ask the server administrator to free space on the server or to enlarge the volume."
		}
	}
	return ok(map[string]any{"incidents": list(rows), "count": count})
}

// whatNeedsSomebody are the rows of the Overview and the certificates behind
// them. The certificates are answered even when the rows could not be read.
func (s *Server) whatNeedsSomebody(c *call) ([]*incidentView, []certificateView, error) {
	f, certificates, err := s.certificateViews(c, false, false)
	if err != nil {
		return nil, nil, err
	}
	rows := f.joinDevices(f.needSomebody(certificates), certificates)
	others, err := s.serverMatters(c, f)
	if err != nil {
		return nil, certificates, err
	}
	if rows, err = s.addSetups(c, f, append(rows, others...)); err != nil {
		return nil, certificates, err
	}
	if err := s.markHidden(c, rows); err != nil {
		return nil, certificates, err
	}
	sortIncidents(rows)
	return rows, certificates, nil
}
