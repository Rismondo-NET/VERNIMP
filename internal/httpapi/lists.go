package httpapi

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/listing"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Jobs and the audit log keep growing, so their routes return the newest rows
// unless a caller searches, filters, sorts or pages. Then the answer covers
// every row the caller may see.

func answer(body any, err error) (int, any, error) {
	if errors.Is(err, listing.ErrQuery) {
		return failed(fmt.Errorf("%w: %s", errBadRequest, strings.TrimPrefix(err.Error(), listing.ErrQuery.Error()+": ")))
	}
	if err != nil {
		return failed(err)
	}
	return http.StatusOK, body, nil
}

// is filters on one value, and since on the time in milliseconds of a row.
func is(expr, value string) []listing.Condition {
	if value == "" {
		return nil
	}
	return []listing.Condition{{SQL: expr + "=?", Args: []any{value}}}
}

func since(expr string, at time.Time) []listing.Condition {
	if at.IsZero() {
		return nil
	}
	return []listing.Condition{{SQL: expr + ">=?", Args: []any{store.Ms(at)}}}
}

// jobTitles are the names of the job kinds in the console, KIND_WORDS in
// views-ops.js: the list is searched and sorted by what a reader sees.
var jobTitles = map[string]string{
	"discovery_ct_poll":   "Read public logs",
	"discovery_scan":      "Scan for certificates",
	"discovery_ssh":       "Read certificate files over SSH",
	"retire_import":       "Remove a replaced certificate",
	"issue":               "Order a certificate",
	"deploy":              "Deliver a certificate",
	"initialize_binding":  "Set up a place for the first time",
	"preflight_binding":   "Check a place before its first setup",
	"rollback":            "Roll back a delivery",
	"read_back_delivery":  "Read the selected certificate",
	"inspect_host":        "Inspect a computer",
	"windows_dns_cleanup": "Remove a Windows DNS challenge",
	"trust_root":          "Change a trusted root on a computer",
}

// jobStates holds the console's word for each state and how urgent it is.
var jobStates = []struct{ state, word string }{
	{"succeeded", "Done"}, {"cancelled", "Cancelled"}, {"queued", "Waiting"}, {"running", "In progress"}, {"failed", "Failed for good"}, {"needs_attention", "Failed"},
}

const deletedName = `replace(%[1]s.name,' (deleted '||%[1]s.id||')',' (deleted)')`

// jobSubject names what a job is about, as the console does.
var jobSubject = `CASE subject_type
	WHEN 'certificate' THEN (SELECT ` + fmt.Sprintf(deletedName, "c") + ` FROM certificates c WHERE c.id=subject_id)
	WHEN 'consumer' THEN (SELECT COALESCE(k.removed_name,k.name) FROM consumers k WHERE k.id=subject_id)
	WHEN 'deployment' THEN (SELECT ` + fmt.Sprintf(deletedName, "c") + `||' on '||COALESCE(k.removed_name,k.name) FROM deployments d
		JOIN certificates c ON c.id=d.certificate_id JOIN consumers k ON k.id=d.consumer_id WHERE d.id=subject_id)
	WHEN 'binding' THEN (SELECT 'LDAPS on '||COALESCE(k.removed_name,k.name) FROM bindings b JOIN consumers k ON k.id=b.consumer_id WHERE b.id=subject_id)
	WHEN 'worker_host' THEN (SELECT h.hostname FROM worker_hosts h WHERE h.id=subject_id)
	WHEN 'discovery_ct_watch' THEN (SELECT w.domain FROM discovery_ct_watches w WHERE w.id=subject_id)
	WHEN 'discovery_ssh_host' THEN (SELECT json_extract(settings,'$.name') FROM discovery_ssh_hosts WHERE id=subject_id)
	WHEN 'discovery_scan_job' THEN (SELECT w.name FROM discovery_scan_jobs w WHERE w.id=subject_id)
	END`

var jobTable = func() listing.Table {
	title := `CASE kind`
	for _, kind := range slices.Sorted(maps.Keys(jobTitles)) {
		title += ` WHEN '` + kind + `' THEN '` + jobTitles[kind] + `'`
	}
	title = `CASE WHEN kind='initialize_binding' AND subject_type='binding' THEN 'Select the current LDAPS certificate' ELSE ` + title + ` ELSE kind END END`
	word, rank := `CASE state`, `CASE state`
	for i, s := range jobStates {
		word += ` WHEN '` + s.state + `' THEN '` + s.word + `'`
		rank += fmt.Sprintf(` WHEN '%s' THEN %d`, s.state, i)
	}
	return listing.Table{From: "jobs", Key: "jobs.rowid",
		Columns: map[string]listing.Column{
			"created": {Expr: "jobs.rowid"},
			"updated": {Expr: "updated_ms"},
			"next":    {Expr: "CASE WHEN state='queued' THEN next_run_ms END"},
			"state":   {Expr: rank + ` END`},
			"kind":    {Expr: title, Text: true},
			"subject": {Expr: `COALESCE(` + jobSubject + `,subject_id)`, Text: true},
		},
		Search: []string{jobSubject, title, "kind", word + ` ELSE state END`, "last_error"}, IDs: []string{"subject_id", "jobs.id"}}
}()

// askedJobs answers a search of the jobs, or nothing when none was asked for.
func (s *Server) askedJobs(c *call) (any, error) {
	ctx, values := c.r.Context(), c.r.URL.Query()
	if !listing.Asked(values, "state", "kind", "finished") {
		return nil, nil
	}
	standard, from, automatic := "-created", "created_ms", values.Has("finished")
	if automatic {
		if values.Get("finished") != "automatic" {
			return nil, fmt.Errorf("%w: finished must be automatic", listing.ErrQuery)
		}
		standard, from = "-updated", "updated_ms"
	}
	ask, err := jobTable.Parse(values, standard)
	if err != nil {
		return nil, err
	}
	if automatic && !values.Has("limit") {
		// Who asks what was done in a period gets all of it, not the first page.
		if ask.Since.IsZero() {
			return nil, fmt.Errorf("%w: finished needs since or limit", listing.ErrQuery)
		}
		ask.Limit = math.MaxInt32
	}
	scope, args := authz.ReadableSubjects(ctx)
	filters := slices.Concat(is("state", values.Get("state")), is("kind", values.Get("kind")), since(from, ask.Since))
	if automatic {
		filters = append(filters, listing.Condition{SQL: finishedAlone, Args: []any{engine.JobSucceeded}})
	}
	page, err := jobTable.Read(ctx, s.db(), ask, listing.Condition{SQL: scope, Args: args}, filters...)
	if err != nil {
		return nil, err
	}
	jobs, err := s.Service.Engine.JobsAt(ctx, page.Keys)
	if err != nil {
		return nil, err
	}
	views, err := s.jobViews(ctx, jobs)
	if err != nil {
		return nil, err
	}
	names, err := s.jobSubjectNames(ctx, page.Keys)
	if err != nil {
		return nil, err
	}
	for i := range views {
		views[i].SubjectName = names[views[i].ID]
	}
	if automatic {
		if err := s.addJobResults(c, views); err != nil {
			return nil, err
		}
	}
	return map[string]any{"jobs": views, "total": page.Total, "all": page.All, "next": page.Next}, nil
}

func (s *Server) jobSubjectNames(ctx context.Context, keys []int64) (map[string]string, error) {
	rows, err := s.db().QueryContext(ctx, `SELECT id,COALESCE(`+jobSubject+`,'') FROM jobs WHERE rowid IN (SELECT value FROM json_each(?))`, store.JSONString(keys))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	names := map[string]string{}
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, err
		}
		names[id] = name
	}
	return names, rows.Err()
}

// auditResult is the result the console shows for an entry, resultKey in
// views-ops.js. An intent is recorded as ok before the work: it only started.
const auditResult = `CASE WHEN outcome='' THEN ''
	WHEN outcome IN ('ok','success','succeeded') THEN CASE WHEN substr(action,-9)='.intended' OR json_extract(detail,'$.state')='intended' THEN 'started' ELSE 'succeeded' END
	WHEN outcome IN ('failed','error') OR substr(outcome,1,7)='failed_' THEN 'failed'
	WHEN outcome='denied' THEN 'denied'
	WHEN outcome='unknown' OR substr(outcome,-8)='_unknown' THEN 'unknown'
	ELSE 'raw:'||outcome END`

const (
	auditActor  = `CASE WHEN actor='' THEN 'System' ELSE COALESCE(NULLIF(u.display_name,''),u.username,h.hostname,actor) END`
	auditObject = `COALESCE(o.name,object_id)`
)

// auditTable names every object an entry can refer to, as namesOfObjects does.
var auditTable = listing.Table{From: "audit_log", Key: "seq",
	Columns: map[string]listing.Column{
		"time":   {Expr: "seq"},
		"result": {Expr: `CASE ` + auditResult + ` WHEN 'succeeded' THEN 0 WHEN '' THEN 1 WHEN 'started' THEN 2 WHEN 'unknown' THEN 4 WHEN 'denied' THEN 5 WHEN 'failed' THEN 6 ELSE 3 END`},
		"actor":  {Expr: auditActor, Text: true},
		"action": {Expr: "action", Text: true},
		"object": {Expr: auditObject, Text: true},
	},
	Names: `LEFT JOIN users u ON u.id=actor LEFT JOIN worker_hosts h ON h.id=actor
		LEFT JOIN (SELECT id,max(name) AS name FROM (
			SELECT c.id,` + fmt.Sprintf(deletedName, "c") + ` AS name FROM certificates c UNION ALL
			SELECT id,COALESCE(removed_name,name) FROM consumers UNION ALL
			SELECT id,name FROM ca_profiles UNION ALL
			SELECT id,name FROM dns_profiles UNION ALL
			SELECT id,name FROM connection_profiles UNION ALL
			SELECT id,COALESCE(NULLIF(display_name,''),username) FROM users UNION ALL
			SELECT id,name FROM notification_channels UNION ALL
			SELECT id,name FROM acmes_profiles UNION ALL
			SELECT id,name FROM scep_profiles UNION ALL
			SELECT id,hostname FROM worker_hosts UNION ALL
			SELECT v.id,t.name||', version '||v.version FROM certificate_template_versions v JOIN certificate_templates t ON t.id=v.template_id UNION ALL
			SELECT v.id,` + fmt.Sprintf(deletedName, "c") + ` FROM versions v JOIN certificates c ON c.id=v.certificate_id UNION ALL
			SELECT d.id,` + fmt.Sprintf(deletedName, "c") + ` FROM deployments d JOIN certificates c ON c.id=d.certificate_id UNION ALL
			SELECT j.id,` + fmt.Sprintf(deletedName, "c") + ` FROM jobs j LEFT JOIN deployments d ON d.id=j.subject_id JOIN certificates c ON c.id=COALESCE(d.certificate_id,j.subject_id)
		) GROUP BY id) o ON o.id=object_id`,
	Search: []string{auditActor, "action", `COALESCE(o.name,'')`, "object_type", "outcome",
		`CASE ` + auditResult + ` WHEN 'started' THEN 'Started' WHEN 'succeeded' THEN 'Done' WHEN 'failed' THEN 'Failed' WHEN 'denied' THEN 'Refused' WHEN 'unknown' THEN 'Outcome unknown' WHEN '' THEN 'Not recorded' END`},
	Detail: "detail", IDs: []string{"object_id"},
}

// askedAudit answers a search of the audit log, or nothing when none was asked for.
func (s *Server) askedAudit(c *call) (any, error) {
	ctx, values := c.r.Context(), c.r.URL.Query()
	if !listing.Asked(values, "result") {
		return nil, nil
	}
	ask, err := auditTable.Parse(values, "-time")
	if err != nil {
		return nil, err
	}
	page, err := auditTable.Read(ctx, s.db(), ask, listing.Condition{}, append(is(auditResult, values.Get("result")), since("ts_ms", ask.Since)...)...)
	if err != nil {
		return nil, err
	}
	rows, err := s.Audit.At(ctx, page.Keys)
	if err != nil {
		return nil, err
	}
	entries, err := s.auditEntries(c, rows)
	if err != nil {
		return nil, err
	}
	_, head, err := s.Audit.Recent(ctx, 1)
	if err != nil {
		return nil, err
	}
	return map[string]any{"entries": entries, "chainHead": head, "total": page.Total, "all": page.All, "next": page.Next}, nil
}
