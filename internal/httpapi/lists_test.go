package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// listServer holds more jobs than the plain list returns: deliveries and
// orders of eight certificates, the even ones owned by team a.
func listServer(t testing.TB, jobs int) *Server {
	t.Helper()
	s := certificateListServer(t, 8)
	s.Audit = audit.New(s.Service.DB, s.Service.Clock)
	s.Service.Engine = engine.New(s.Service.DB, s.Service.Clock, s.Audit, nil)
	run(t, s, `WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM n WHERE i<?-1)
		INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,lock_key,state,params,attempt,next_run_ms,last_error,created_ms,updated_ms,priority)
		SELECT printf('job_%05d',i),iif(i%2,'issue','deploy'),i,iif(i%2,'certificate','deployment'),i%8,'',
			CASE WHEN i=0 THEN 'needs_attention' WHEN i%10=3 THEN 'failed' WHEN i%10=4 THEN 'queued' ELSE 'succeeded' END,'{}',0,i,iif(i=7,'Broken <pipe>',''),i*1000,i*1000,0 FROM n`, jobs)
	return s
}

func run(t testing.TB, s *Server, query string, args ...any) {
	t.Helper()
	if _, err := s.db().ExecContext(t.Context(), query, args...); err != nil {
		t.Fatal(err)
	}
}

func inTeam(ctx context.Context, team string) (context.Context, store.User) {
	grants := []store.TeamGrant{{TeamID: team, Access: authz.TeamRead}}
	return authz.WithReadScope(ctx, authz.Scope{Global: authz.Scoped, Teams: grants}), store.User{ID: "u", Role: string(authz.Scoped), TeamGrants: grants}
}

type listAnswer struct {
	ids        []string
	total, all int
	next       string
	body       map[string]any
}

func askList(t testing.TB, handle func(*call) (int, any, error), ctx context.Context, user store.User, query string) (listAnswer, error) {
	t.Helper()
	c := &call{r: httptest.NewRequestWithContext(ctx, "GET", "/list?"+query, nil), user: user}
	_, body, err := handle(c)
	if err != nil {
		return listAnswer{}, err
	}
	out := listAnswer{body: body.(map[string]any)}
	if out.body["total"] != nil {
		out.total, out.all, out.next = out.body["total"].(int), out.body["all"].(int), out.body["next"].(string)
	}
	if jobs, ok := out.body["jobs"].([]jobView); ok {
		for _, j := range jobs {
			out.ids = append(out.ids, j.ID)
		}
	}
	if entries, ok := out.body["entries"].([]auditEntry); ok {
		for _, e := range entries {
			out.ids = append(out.ids, fmt.Sprint(e.Seq))
		}
	}
	return out, nil
}

func TestJobListCoversEveryJob(t *testing.T) {
	t.Parallel()
	s := listServer(t, 700)
	admin := store.User{Role: string(authz.Admin)}
	list := func(query string) listAnswer {
		t.Helper()
		got, err := askList(t, s.listJobs, t.Context(), admin, query)
		if err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		return got
	}
	// Callers that ask for nothing get what they always got.
	if plain := list(""); len(plain.ids) != 500 || plain.ids[0] != "job_00699" || len(plain.body) != 1 {
		t.Fatalf("the plain list has %d jobs and %d fields", len(plain.ids), len(plain.body))
	}
	oldest := list("sort=created&limit=2")
	if !slices.Equal(oldest.ids, []string{"job_00000", "job_00001"}) || oldest.total != 700 || oldest.all != 700 {
		t.Fatalf("oldest jobs: %+v", oldest)
	}
	for query, want := range map[string]struct {
		total int
		first string
	}{
		"state=needs_attention":                 {1, "job_00000"},
		"q=broken+%3Cpipe%3E":                   {1, "job_00007"},
		"q=failed+deliver":                      {1, "job_00000"},
		"q=order+cert+4":                        {88, "job_00699"}, // Cert 4 is certificate 3, the subject of every eighth job.
		"q=cert+4+on+3":                         {87, "job_00692"}, // Words count in any order: Cert 3 on 4.
		"q=job_00123":                           {1, "job_00123"},
		"kind=deploy&state=failed":              {0, ""},
		"kind=nothing":                          {0, ""},
		"since=1970-01-01T00:11:35Z":            {5, "job_00699"},
		"sort=-state":                           {700, "job_00000"},
		"sort=next":                             {700, "job_00004"},
		"sort=subject":                          {700, "job_00695"}, // Cert 0
		"sort=kind":                             {700, "job_00698"}, // Deliver before Order
		"q=" + url.QueryEscape("' OR '1'='1"):   {0, ""},
		"state=" + url.QueryEscape("x' OR 1=1"): {0, ""},
		"q=%25":                                 {0, ""},
	} {
		got := list(query)
		if got.total != want.total || got.all != 700 || want.total > 0 && got.ids[0] != want.first {
			t.Errorf("%s: %d jobs of %d starting with %v, want %+v", query, got.total, got.all, got.ids[:min(1, len(got.ids))], want)
		}
	}
	for _, bad := range []string{"sort=params", "sort=" + url.QueryEscape("created;DELETE FROM jobs"), "sort=", "limit=9999", "after=x", "since=now"} {
		if _, err := askList(t, s.listJobs, t.Context(), admin, bad+"&q=a"); bad != "sort=" && !errors.Is(err, errBadRequest) {
			t.Errorf("%s: %v", bad, err)
		}
	}
	// Every page together is every job once, also when the order is by text.
	for _, sort := range []string{"-created", "subject", "-state", "next", "-updated"} {
		seen := map[string]bool{}
		for after := ""; ; {
			page := list("limit=200&sort=" + sort + "&after=" + after)
			for _, id := range page.ids {
				seen[id] = true
			}
			if after = page.next; after == "" {
				break
			}
		}
		if len(seen) != 700 {
			t.Errorf("sort %s pages through %d of 700 jobs", sort, len(seen))
		}
	}
	name := list("q=job_00003").body["jobs"].([]jobView)[0].SubjectName
	if name != "Cert 4" {
		t.Errorf("the subject is called %q", name)
	}
}

// A team member's search, its counts and its errors tell nothing about jobs of others.
func TestJobListStaysInTheTeam(t *testing.T) {
	t.Parallel()
	s := listServer(t, 700)
	ctx, user := inTeam(t.Context(), "a")
	got, err := askList(t, s.listJobs, ctx, user, "limit=200&sort=subject")
	if err != nil {
		t.Fatal(err)
	}
	if got.total != 350 || got.all != 350 {
		t.Fatalf("team a counts %d of %d jobs, want 350", got.total, got.all)
	}
	for _, id := range got.ids {
		if n := id[len(id)-1] - '0'; n%2 != 0 {
			t.Fatalf("team a sees %s", id)
		}
	}
	for _, foreign := range []string{"q=job_00123", "q=broken", "q=order", "state=failed"} {
		if got, err := askList(t, s.listJobs, ctx, user, foreign); err != nil || got.total != 0 || got.all != 350 || got.next != "" {
			t.Errorf("%s: %+v, %v", foreign, got, err)
		}
	}
	if none, err := askList(t, s.listJobs, authz.WithReadScope(t.Context(), authz.Scope{Global: authz.Scoped}), store.User{Role: string(authz.Scoped)}, "q=job"); err != nil || none.all != 0 {
		t.Errorf("without a team: %+v, %v", none, err)
	}
}

// The condition of the list and the check of one job are the same rule.
func TestReadableSubjectsMatchTheCheckOfOneObject(t *testing.T) {
	t.Parallel()
	s := listServer(t, 0)
	run(t, s, `UPDATE consumers SET owner_team_id='b' WHERE id='0'`) // paired across teams
	run(t, s, `UPDATE certificates SET owner_team_id=NULL WHERE id='2'`)
	run(t, s, `INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr) VALUES('h','h.example.test','192.0.2.1','lab','f','active',0,x'00')`)
	kinds := []string{"certificate", "consumer", "binding", "deployment", "worker_host", "acme_challenge", ""}
	for _, kind := range kinds {
		for _, id := range []string{"0", "1", "2", "3", "4", "5", "h", "missing", ""} {
			run(t, s, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,lock_key,state,params,attempt,next_run_ms,last_error,created_ms,updated_ms,priority)
				VALUES(?1||'/'||?2,'issue',?1||'/'||?2,?1,?2,'','succeeded','{}',0,0,'',0,0,0)`, kind, id)
		}
	}
	for _, team := range []string{"a", "b", "c"} {
		ctx, user := inTeam(t.Context(), team)
		got, err := askList(t, s.listJobs, ctx, user, "limit=200")
		if err != nil {
			t.Fatal(err)
		}
		visible := 0
		for _, kind := range kinds {
			for _, id := range []string{"0", "1", "2", "3", "4", "5", "h", "missing", ""} {
				want, err := s.visibleTeamResource(&call{r: httptest.NewRequestWithContext(ctx, "GET", "/", nil), user: user}, kind, id)
				if err != nil {
					t.Fatal(err)
				}
				if want {
					visible++
				}
				if slices.Contains(got.ids, kind+"/"+id) != want {
					t.Errorf("team %s and %s %q: listed %v, readable %v", team, kind, id, !want, want)
				}
			}
		}
		if got.all != visible || team != "c" && visible == 0 {
			t.Errorf("team %s counts %d of %d", team, got.all, visible)
		}
	}
}

// The server searches and sorts by the names the console shows.
func TestJobTitlesAreThoseOfTheConsole(t *testing.T) {
	t.Parallel()
	source, err := os.ReadFile("../../web/static/views-ops.js")
	if err != nil {
		t.Fatal(err)
	}
	line := regexp.MustCompile(`const KIND_WORDS = \{([^}]*)\}`).FindSubmatch(source)
	if line == nil {
		t.Fatal("KIND_WORDS is gone from views-ops.js")
	}
	shown := regexp.MustCompile(`(\w+): '([^']*)'`).FindAllStringSubmatch(string(line[1]), -1)
	if len(shown) != len(jobTitles) {
		t.Errorf("the console names %d kinds and the server %d", len(shown), len(jobTitles))
	}
	for _, m := range shown {
		if jobTitles[m[1]] != m[2] {
			t.Errorf("%s: %q in the console, %q here", m[1], m[2], jobTitles[m[1]])
		}
	}
	for _, s := range jobStates {
		if !strings.Contains(string(source), s.state+": [") || !strings.Contains(string(source), "'"+s.word+"'") {
			t.Errorf("the console has no state %s called %s", s.state, s.word)
		}
	}
}

func TestAuditListCoversEveryEntry(t *testing.T) {
	t.Parallel()
	s := listServer(t, 8)
	admin := store.User{ID: "usr_admin", Username: "admin", DisplayName: "Ärzte & Co", Role: "admin", Created: s.Service.Clock.Now()}
	if err := store.CreateUser(t.Context(), s.db(), admin); err != nil {
		t.Fatal(err)
	}
	run(t, s, `INSERT INTO audit_log(ts_ms,actor,action,object_type,object_id,outcome,detail,prev_hash,hash)
		WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<400)
		SELECT i*1000,'','job.run','certificate',i%8,'ok','{}','','h'||i FROM n`)
	for _, e := range []struct{ actor, action, object, outcome, detail string }{
		{"usr_admin", "notification.send.intended", "", "ok", `{"to":"C:\\Mail \u003cops\u003e"}`},
		{"usr_admin", "certificate.issue", "0-1", "ok", `{"state":"intended"}`},
		{"", "deploy", "job_00000", "failed_terminal", `{}`},
		{"", "deploy", "0", "readback_unknown", `{}`},
		{"", "deploy", "0", "denied", `{}`},
		{"", "deploy", "0", "postponed", `{}`},
	} {
		run(t, s, `INSERT INTO audit_log(ts_ms,actor,action,object_type,object_id,outcome,detail,prev_hash,hash) VALUES(500000,?,?,'x',?,?,?,'','last')`, e.actor, e.action, e.object, e.outcome, e.detail)
	}
	list := func(query string) listAnswer {
		t.Helper()
		got, err := askList(t, s.listAudit, t.Context(), admin, query)
		if err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		return got
	}
	if plain := list(""); len(plain.ids) != 200 || len(plain.body) != 2 || plain.body["chainHead"] != "last" {
		t.Fatalf("the plain list has %d entries and the fields %v", len(plain.ids), plain.body["chainHead"])
	}
	for query, want := range map[string]struct {
		total int
		first string
	}{
		"sort=time":                             {406, "1"},
		"result=started":                        {2, "402"},
		"result=succeeded":                      {400, "400"},
		"result=failed":                         {1, "403"},
		"result=unknown":                        {1, "404"},
		"result=denied":                         {1, "405"},
		"result=raw:postponed":                  {1, "406"},
		"result=" + url.QueryEscape("'"):        {0, ""},
		"sort=-result":                          {406, "403"},
		"sort=-actor":                           {406, "402"},
		"q=" + url.QueryEscape("ärzte STARTED"): {2, "402"},
		"q=" + url.QueryEscape(`c:\mail <ops>`): {1, "401"},
		"q=outcome+unknown":                     {1, "404"},
		"q=cert+7+x":                            {5, "406"}, // By name: the certificate, its version, and a job about it.
		"since=1970-01-01T00:08:20Z":            {6, "406"},
		"sort=object&limit=1":                   {406, "399"}, // Cert 0, and an entry without an object last.
	} {
		got := list(query)
		if got.total != want.total || got.all != 406 || got.body["chainHead"] != "last" || want.total > 0 && got.ids[0] != want.first {
			t.Errorf("%s: %d entries of %d starting with %v, want %+v", query, got.total, got.all, got.ids[:min(1, len(got.ids))], want)
		}
	}
	for _, bad := range []string{"sort=hash", "sort=detail", "limit=0", "after=e30"} {
		if _, err := askList(t, s.listAudit, t.Context(), admin, bad); !errors.Is(err, errBadRequest) {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

func BenchmarkLists(b *testing.B) {
	s := listServer(b, 50_000)
	run(b, s, `INSERT INTO audit_log(ts_ms,actor,action,object_type,object_id,outcome,detail,prev_hash,hash)
		WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<200000)
		SELECT i*1000,'','job.run','job',printf('job_%05d',i%50000),'ok','{"attempt":1,"kind":"deploy"}','','h' FROM n`)
	admin := store.User{Role: string(authz.Admin)}
	team, member := inTeam(b.Context(), "a")
	for _, bench := range []struct {
		name, query string
		handle      func(*call) (int, any, error)
		ctx         context.Context
		user        store.User
	}{
		{"jobs/newest", "sort=-created", s.listJobs, b.Context(), admin},
		{"jobs/search", "q=cert+4", s.listJobs, b.Context(), admin},
		{"jobs/subject", "sort=subject", s.listJobs, b.Context(), admin},
		{"jobs/team", "q=cert+3", s.listJobs, team, member},
		{"audit/newest", "sort=-time", s.listAudit, b.Context(), admin},
		{"audit/failed", "result=failed", s.listAudit, b.Context(), admin},
		{"audit/search", "q=cert+4", s.listAudit, b.Context(), admin},
	} {
		b.Run(bench.name, func(b *testing.B) {
			for b.Loop() {
				if _, err := askList(b, bench.handle, bench.ctx, bench.user, bench.query); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// Each tenant has its own server and database: the same search finds only its own rows.
// The History page shows the name of an object, so the search has to know the
// same kinds of objects.
func TestAuditSearchKnowsEveryNamedObject(t *testing.T) {
	t.Parallel()
	tables := func(sql string) []string {
		var out []string
		for _, m := range regexp.MustCompile(`FROM (\w+)`).FindAllStringSubmatch(sql, -1) {
			if m[1] != "json_each" {
				out = append(out, m[1])
			}
		}
		slices.Sort(out)
		return out
	}
	shown, searched := tables(namesOfObjects), tables(auditTable.Names)
	if len(shown) < 10 || !slices.Equal(shown, searched) {
		t.Errorf("shown names come from %v, searched ones from %v", shown, searched)
	}
}

func TestListsStayInTheTenant(t *testing.T) {
	t.Parallel()
	one, two := listServer(t, 3), listServer(t, 5)
	run(t, one, `UPDATE jobs SET last_error='only here'`)
	run(t, one, `INSERT INTO audit_log(ts_ms,actor,action,object_type,object_id,outcome,detail,prev_hash,hash) VALUES(1,'','only.here','x','','ok','{}','','h')`)
	admin := store.User{Role: string(authz.Admin)}
	for _, list := range []struct {
		handle   func(*Server) func(*call) (int, any, error)
		one, two int
	}{
		{func(s *Server) func(*call) (int, any, error) { return s.listJobs }, 3, 5},
		{func(s *Server) func(*call) (int, any, error) { return s.listAudit }, 1, 0},
	} {
		own, err := askList(t, list.handle(one), t.Context(), admin, "q=only+here")
		if err != nil || list.one == 3 && own.total != 3 {
			t.Errorf("own tenant: %+v, %v", own, err)
		}
		other, err := askList(t, list.handle(two), t.Context(), admin, "q=only+here")
		if err != nil || other.total != 0 || other.all != list.two || len(other.ids) != 0 {
			t.Errorf("other tenant: %+v, %v", other, err)
		}
	}
	if cursor, err := askList(t, one.listJobs, t.Context(), admin, "limit=1&q=only"); err != nil || cursor.next == "" {
		t.Errorf("first page: %+v, %v", cursor, err)
	} else if got, err := askList(t, two.listJobs, t.Context(), admin, "limit=1&q=only&after="+cursor.next); err != nil || len(got.ids) != 0 {
		t.Errorf("a cursor of another tenant: %+v, %v", got, err)
	}
}

// History is not open to people who only see their teams.
func TestAuditListIsNotATeamRoute(t *testing.T) {
	t.Parallel()
	ctx, user := inTeam(t.Context(), "a")
	for path, want := range map[string]bool{"/api/v1/audit": false, "/api/v1/jobs": true} {
		c := &call{r: httptest.NewRequestWithContext(ctx, "GET", path+"?q=a", nil), user: user}
		if got := allowTeamRoute(c, route{method: "GET", path: path, action: authz.Read}); got != want {
			t.Errorf("%s is open to a team member: %v", path, got)
		}
	}
}
