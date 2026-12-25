package httpapi

import (
	"context"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/builtin"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/reports"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// factServer has eight certificates on eight consumers and no job.
func factServer(t testing.TB) *Server {
	t.Helper()
	s := listServer(t, 0)
	run(t, s, `DELETE FROM jobs`)
	s.Service.Adapters = adapters.NewRegistry(planAdapter{})
	s.Service.Approvals = &approval.Service{DB: s.Service.DB, Clock: s.Service.Clock}
	s.Service.Issuer = &acme.Issuer{DB: s.Service.DB, Clock: s.Service.Clock}
	notifications, err := notify.New(s.Service.DB, s.Service.Clock, s.Audit, nil, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	s.Service.Notifications = notifications
	return s
}

func factCall(ctx context.Context, user store.User, id string) *call {
	r := httptest.NewRequestWithContext(ctx, "GET", "/", nil)
	r.SetPathValue("id", id)
	return &call{r: r, user: user}
}

func incidentsOf(t testing.TB, s *Server, ctx context.Context, user store.User) []*incidentView {
	t.Helper()
	_, body, err := s.listIncidents(factCall(ctx, user, ""))
	if err != nil {
		t.Fatal(err)
	}
	return body.(map[string]any)["incidents"].([]*incidentView)
}

func certificatesOf(t testing.TB, s *Server, ctx context.Context, user store.User) map[string]certificateView {
	t.Helper()
	_, body, err := s.listCertificates(factCall(ctx, user, ""))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]certificateView{}
	for _, v := range body.(map[string]any)["certificates"].([]certificateView) {
		out[v.ID] = v
	}
	return out
}

func systemsOf(t testing.TB, s *Server, ctx context.Context, user store.User) map[string]systemView {
	t.Helper()
	_, body, err := s.listSystems(factCall(ctx, user, ""))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]systemView{}
	for _, v := range body.(map[string]any)["systems"].([]systemView) {
		out[v.ID] = v
	}
	return out
}

var everybody = store.User{ID: "admin", Role: string(authz.Admin)}

func raise(t testing.TB, s *Server, objectType, id, condition string, evidence map[string]any) {
	t.Helper()
	if _, err := store.RaiseAlert(t.Context(), s.db(), objectType, id, condition, "Synthetic: "+condition, s.Service.Clock.Now()); err != nil {
		t.Fatal(err)
	}
	if evidence != nil {
		if err := store.SetAlertEvidence(t.Context(), s.db(), objectType, id, condition, evidence); err != nil {
			t.Fatal(err)
		}
	}
}

// Every condition of the catalogue, on every kind of object, all open at once:
// each alert is in exactly one row, whatever the rules group.
func TestEveryOpenAlertIsInExactlyOneIncident(t *testing.T) {
	t.Parallel()
	s := factServer(t)
	run(t, s, `INSERT INTO dns_profiles(id,name,provider,credential_secret_id,environment,created_ms) VALUES('dns','Lab DNS','test','','lab',0)`)
	run(t, s, `INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr,connection_id) VALUES('host','web-01.example.test','192.0.2.10','lab','f','active',0,'','3')`)
	objects := map[string]string{"certificate": "0", "consumer": "1", "connection_profile": "2", "worker_host": "host", "ca_profile": "ca", "dns_profile": "dns",
		"monitored_endpoint": "endpoint", "job": "gone", "system": "backup", "tenant": "tenant", "approval": "grant", "scep_profile": "scep", "surprise": "unknown"}
	conditions := append(notify.Conditions(), "condition_of_a_later_version")
	if len(conditions) < 60 {
		t.Fatalf("only %d conditions", len(conditions))
	}
	want := 0
	for _, condition := range conditions {
		for kind, id := range objects {
			name := condition
			if kind == "consumer" {
				name += ":" + id // both a certificate and a binding have this ID
			}
			raise(t, s, kind, id, name, nil)
			// Certificate 0 waits for no approval, so an alert that asks for one is over.
			if kind != "certificate" || !strings.HasPrefix(condition, "approval_") {
				want++
			}
		}
	}
	seen := map[string]int{}
	rows := map[string]bool{}
	for _, row := range incidentsOf(t, s, t.Context(), everybody) {
		if rows[row.ID] {
			t.Errorf("two rows are %q", row.ID)
		}
		rows[row.ID] = true
		if row.Title == "" || row.Cause == nil || row.Level != levelRed && row.Level != levelAmber || len(row.Alerts)+len(row.Jobs) == 0 {
			t.Errorf("incomplete row %+v", row)
		}
		for _, a := range row.Alerts {
			seen[a.ID]++
		}
	}
	if len(seen) != want {
		t.Errorf("%d of %d open alerts are in a row", len(seen), want)
	}
	for id, n := range seen {
		if n != 1 {
			t.Errorf("alert %s is in %d rows", id, n)
		}
	}
}

// One dead DNS server is one row, with every certificate behind it. A rejected
// credential at the same provider is another repair and stays another row.
func TestOneProviderIsOneIncident(t *testing.T) {
	t.Parallel()
	s := factServer(t)
	now := s.Service.Clock.Now()
	run(t, s, `INSERT INTO dns_profiles(id,name,provider,credential_secret_id,environment,created_ms) VALUES('dns','Lab DNS','test','','lab',0),('other','Second DNS','test','','lab',0)`)
	for i := range 34 {
		id := fmt.Sprintf("dns-%02d", i)
		if err := store.CreateCertificate(t.Context(), s.db(), store.Certificate{ID: id, Name: fmt.Sprintf("müller-%02d.lab.example.test", i), CAProfileID: "ca", Environment: "lab", DNSProfileIDs: []string{"dns"}, RenewBeforeDays: 30}); err != nil {
			t.Fatal(err)
		}
		if err := store.CreateVersion(t.Context(), s.db(), store.Version{ID: id, CertificateID: id, OrderID: id, Fingerprint: id, Created: now, NotBefore: now, NotAfter: now.Add(time.Duration(16+i) * 24 * time.Hour)}); err != nil {
			t.Fatal(err)
		}
		raise(t, s, "certificate", id, "issuance_failed", map[string]any{"profileCause": cause.DNSProviderUnreachable, "profileEvidence": map[string]any{"dnsProfileId": "dns", "dnsProfile": "Lab DNS"}})
	}
	raise(t, s, "certificate", "dns-00", "expiring", nil) // only repeats what the failure leads to
	raise(t, s, "certificate", "0", "issuance_failed", map[string]any{"profileCause": cause.DNSProviderUnreachable, "profileEvidence": map[string]any{"dnsProfileId": "other"}})
	rows := incidentsOf(t, s, t.Context(), everybody)
	if len(rows) != 2 {
		t.Fatalf("%d rows for two providers", len(rows))
	}
	row := rows[0]
	if len(row.Certificates) != 34 || len(row.Alerts) != 35 || !row.Failed || row.Level != levelRed || row.Object != (incidentObject{"dns_profile", "dns", "Lab DNS"}) {
		t.Fatalf("unexpected row: %+v", row)
	}
	if want := stamp(now.Add(16 * 24 * time.Hour)); value(row.FirstEnd) != *want || row.Certificates[0].ID != "dns-00" || !strings.Contains(row.Page, "dns") {
		t.Fatalf("first end %v, page %q", value(row.FirstEnd), row.Page)
	}
	all := certificatesOf(t, s, t.Context(), everybody)
	if v := all["dns-20"]; *v.Status != (statusView{levelRed, "failed"}) || v.Next.Kind != "repair" {
		t.Fatalf("status %+v, next %+v", v.Status, v.Next)
	}

	// The credential is refused too: its own alert says what to replace.
	raise(t, s, "dns_profile", "dns", store.StatusCredentialRejected, nil)
	raise(t, s, "certificate", "dns-33", "issuance_failed", map[string]any{"profileCause": cause.DNSProviderAuth, "profileEvidence": map[string]any{"dnsProfileId": "dns"}})
	rows = incidentsOf(t, s, t.Context(), everybody)
	i := slices.IndexFunc(rows, func(r *incidentView) bool { return r.ID == "dns_profile:dns:credential" })
	if len(rows) != 3 || i < 0 {
		t.Fatalf("%d rows, credential row %d", len(rows), i)
	}
	// All 34 depend on the credential, but only one order has failed on it.
	bad := 0
	for _, v := range rows[i].Certificates {
		if v.Failed {
			bad++
		}
	}
	if len(rows[i].Certificates) != 34 || bad != 1 || rows[i].Title != "Credential rejected" && rows[i].Cause.Code != cause.CredentialRejected {
		t.Fatalf("credential row: %d certificates, %d failed, %q", len(rows[i].Certificates), bad, rows[i].Title)
	}
}

// The alert and the job of one delivery, or of one order, are one row although
// they name different causes. The same cause at two systems stays two rows.
func TestOneFaultIsOneIncident(t *testing.T) {
	t.Parallel()
	s := factServer(t)
	job := func(id, kind, subject, code string) {
		run(t, s, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,cause_code,next_run_ms,created_ms,updated_ms) VALUES(?1,?2,?1,iif(?2='issue','certificate','deployment'),?3,'needs_attention',?4,0,1,1)`, id, kind, subject, code)
	}
	run(t, s, `UPDATE deployments SET state='needs_attention',failure_code='delivery_outcome_unknown',failure_evidence='{}' WHERE id IN ('0','1')`)
	for _, id := range []string{"0", "1"} {
		raise(t, s, "consumer", id, "deploy_failed:"+id, nil)
		job("deliver-"+id, "deploy", id, cause.DeviceUnreachable)
	}
	raise(t, s, "certificate", "2", "issuance_failed", nil)
	job("order", "issue", "2", cause.ApprovalMissing)
	read := func(want ...string) []*incidentView {
		t.Helper()
		rows := incidentsOf(t, s, t.Context(), everybody)
		var ids []string
		for _, row := range rows {
			ids = append(ids, row.ID)
			if len(row.Alerts) != len(row.Jobs) || !row.Failed {
				t.Errorf("%s: %d alerts, %d jobs, failed %v", row.ID, len(row.Alerts), len(row.Jobs), row.Failed)
			}
		}
		if slices.Sort(ids); !slices.Equal(ids, want) {
			t.Fatalf("rows %v, want %v", ids, want)
		}
		return rows
	}
	for _, row := range read("certificate:2:failed", "connection_profile:0:unreachable", "connection_profile:1:unreachable") {
		// The repair is that of the device. That a change may have arrived stays said.
		if row.Object.Type == "connection_profile" && (row.Cause.Code != cause.DeviceUnreachable || !strings.Contains(row.Summary, "is unknown")) {
			t.Errorf("%s says %q: %s", row.ID, row.Cause.Code, row.Summary)
		}
	}
	run(t, s, `UPDATE consumers SET connection_profile_id='0' WHERE id='1'`)
	read("certificate:2:failed", "connection_profile:0:unreachable")
}

// A certificate is delivered twice. The second delivery failed, so the listener
// still serves the first version, and that is the end date that counts.
func servedServer(t testing.TB) *Server {
	t.Helper()
	s := factServer(t)
	now := s.Service.Clock.Now()
	run(t, s, `UPDATE bindings SET endpoints='[{"host":"vpn.example.test","port":443,"sni":""}]' WHERE id='0'`)
	run(t, s, `UPDATE versions SET not_after_ms=? WHERE id='0-0'`, store.Ms(now.Add(20*24*time.Hour)))
	run(t, s, `INSERT INTO deployments(id,version_id,consumer_id,certificate_id,job_id,stage,state,mode,created_ms,updated_ms,failure_code,failure_evidence) SELECT 'new','0-1','0','0',job_id,'bound','failed',mode,created_ms+1000,updated_ms,'device_refused','{}' FROM deployments WHERE id='0'`)
	run(t, s, `INSERT INTO deployment_bindings(deployment_id,binding_key,binding_id,kind,params,state,endpoints) SELECT 'new','sample','0','sample','{}','planned','[{"host":"vpn.example.test","port":443,"sni":""}]'`)
	return s
}

func observe(t testing.TB, s *Server, id, deployment, fingerprint, problem string, age time.Duration) {
	t.Helper()
	at := s.Service.Clock.Now().Add(-age)
	if err := store.CreateObservation(t.Context(), s.db(), store.Observation{ID: id, DeploymentID: deployment, BindingID: "0", Host: "vpn.example.test", Port: 443, SNI: "vpn.example.test",
		Checked: at, ServedLeafFP: fingerprint, Error: problem, Expected: fingerprint}); err != nil {
		t.Fatal(err)
	}
}

func TestServedDateAfterAFailedDelivery(t *testing.T) {
	t.Parallel()
	s := servedServer(t)
	now := s.Service.Clock.Now()
	raise(t, s, "consumer", "0", "deploy_failed:0", nil)
	old, newest := stamp(now.Add(20*24*time.Hour)), stamp(now.Add(90*24*time.Hour))
	check := func(step, seen, served string, level, code string) certificateView {
		t.Helper()
		v := certificatesOf(t, s, t.Context(), everybody)["0"]
		_, body, err := s.getCertificate(factCall(t.Context(), everybody, "0"))
		if err != nil {
			t.Fatal(err)
		}
		places := body.(certificateDetail).Places
		if len(places) != 1 || places[0].Seen != seen || value(v.ServedNotAfter) != served || value(v.NotAfter) != *newest || *v.Status != (statusView{level, code}) {
			t.Fatalf("%s: %+v, served until %q, newest until %q, %+v", step, places, value(v.ServedNotAfter), value(v.NotAfter), *v.Status)
		}
		return v
	}
	wrong := func(v certificateView, kind, code string) {
		t.Helper()
		if v.Trouble == nil || v.Trouble.Kind != kind || v.Trouble.Code != code || kind != "not_accepted" && code != "" && v.Trouble.Title == "" {
			t.Errorf("trouble %+v, not %q with the cause %q", v.Trouble, kind, code)
		}
	}
	wrong(check("never seen", seenNever, "", levelRed, "failed"), "delivery", cause.DeviceRefused)
	// The check is recorded with the delivery that put the certificate there.
	observe(t, s, "o1", "0", "0-0", "", time.Hour)
	v := check("old version seen", seenOld, *old, levelRed, "failed")
	wrong(v, "old_served", cause.DeviceRefused)
	if value(v.LastCheckedAt) != *stamp(now.Add(-time.Hour)) || !slices.Equal(v.Systems, []nameRef{{"0", "0"}}) {
		t.Fatalf("checked %v on %+v", value(v.LastCheckedAt), v.Systems)
	}
	rows := incidentsOf(t, s, t.Context(), everybody)
	if len(rows) != 1 || value(rows[0].FirstEnd) != *old || !slices.Equal(rows[0].Systems, []nameRef{{"0", "0"}}) {
		t.Fatalf("incident: %+v", rows[0])
	}
	if sys := systemsOf(t, s, t.Context(), everybody)["0"]; value(sys.ServedNotAfter) != *old || sys.Seen != seenOld || sys.Status.Level != levelRed {
		t.Fatalf("system: %+v", sys)
	}
	// No answer since: the date is the last one known, no longer "seen live".
	observe(t, s, "o2", "new", "", "connection refused", time.Minute)
	check("no answer", seenStale, *old, levelRed, "failed")
	observe(t, s, "o3", "new", "unknown", "", time.Second)
	run(t, s, `UPDATE observations SET served_not_after_ms=? WHERE id='o3'`, store.Ms(now.Add(3*24*time.Hour)))
	wrong(check("another certificate", seenOther, *stamp(now.Add(3 * 24 * time.Hour)), levelRed, "failed"), "wrong_served", cause.DeviceRefused)
	raise(t, s, "certificate", "0", "approval_due", nil)
	wrong(check("the failure counts, not the approval", seenOther, *stamp(now.Add(3 * 24 * time.Hour)), levelRed, "failed"), "wrong_served", cause.DeviceRefused)
	raise(t, s, "certificate", "0", "issuance_failed", map[string]any{"profileCause": cause.DNSProviderUnreachable, "profileEvidence": map[string]any{"dnsProfileId": "dns"}})
	wrong(check("nor the delivery when no version follows", seenOther, *stamp(now.Add(3 * 24 * time.Hour)), levelRed, "failed"), "renewal", cause.DNSProviderUnreachable)
	run(t, s, `UPDATE alerts SET state='closed' WHERE object_type='consumer' OR condition='issuance_failed'`)
	run(t, s, `UPDATE ca_profiles SET source='acme',directory_url='https://ca.example.test/directory'`)
	run(t, s, `UPDATE certificates SET environment='production' WHERE id='0'`) // VERNIMP renews it, and so needs an approval
	wrong(check("only the approval", seenOther, *stamp(now.Add(3 * 24 * time.Hour)), levelRed, "ends_soon"), "approval_due", "approval_due")
	run(t, s, `UPDATE alerts SET state='closed'`)
	wrong(check("ends within a week", seenOther, *stamp(now.Add(3 * 24 * time.Hour)), levelRed, "ends_soon"), "wrong_served", "")
	observe(t, s, "o4", "new", "0-1", "", 0)
	if v := check("newest version seen", seenRight, *newest, levelGreen, "ok"); v.Trouble != nil {
		t.Errorf("nothing is wrong, but %+v", v.Trouble)
	}
	run(t, s, `UPDATE observations SET chain_result='incomplete',name_match=1 WHERE id='o4'`)
	wrong(check("without its intermediate", seenRight, *newest, levelAmber, "not_accepted"), "not_accepted", "incomplete")
	run(t, s, `UPDATE observations SET name_match=0 WHERE id='o4'`)
	wrong(check("for another name", seenRight, *newest, levelAmber, "not_accepted"), "not_accepted", "name")
}

// The right certificate with a chain or a name that clients refuse is not green
// anywhere, and the list, the system and the certificate say the same.
func TestTheRightCertificateCanBeRefused(t *testing.T) {
	t.Parallel()
	refused, ok := statusView{levelAmber, "not_accepted"}, statusView{levelGreen, "ok"}
	for name, tc := range map[string]struct {
		chain  string
		covers int
		want   statusView
	}{
		"trusted": {"trusted", 1, ok}, "not checked": {"", 0, ok}, "incomplete": {"incomplete", 1, refused}, "untrusted": {"untrusted", 1, refused},
		"not valid yet": {"not_yet_valid", 1, refused}, "another name": {"trusted", 0, refused},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := servedServer(t)
			observe(t, s, "o", "0", "0-1", "", time.Hour)
			run(t, s, `UPDATE observations SET chain_result=?,name_match=? WHERE id='o'`, tc.chain, tc.covers)
			_, body, err := s.getSystem(factCall(t.Context(), everybody, "0"))
			if err != nil {
				t.Fatal(err)
			}
			detail := body.(systemDetail)
			listed, certificate := systemsOf(t, s, t.Context(), everybody)["0"].Status, *certificatesOf(t, s, t.Context(), everybody)["0"].Status
			if listed != tc.want || detail.Status != tc.want || certificate != tc.want {
				t.Errorf("list %+v, page %+v, certificate %+v, want %+v", listed, detail.Status, certificate, tc.want)
			}
			if p := detail.Places[0]; p.ChainResult != tc.chain || (p.NameMatch == nil) != (tc.chain == "") || p.NameMatch != nil && *p.NameMatch != (tc.covers == 1) {
				t.Errorf("place: %+v", p)
			}
			// An older check says nothing about now, neither for nor against.
			run(t, s, `UPDATE observations SET checked_ms=0 WHERE id='o'`)
			if got := systemsOf(t, s, t.Context(), everybody)["0"].Status; got != (statusView{levelGrey, "not_seen"}) {
				t.Errorf("after a day: %+v", got)
			}
		})
	}
}

// Beside a failure the list says what is served meanwhile, but only when that is
// not the right certificate.
func TestAFailureNamesWhatIsServedMeanwhile(t *testing.T) {
	t.Parallel()
	failed := statusView{levelRed, "failed"}
	f := &fleet{places: []usedPlace{{BindingID: "a", Seen: seenRight}, {BindingID: "b", Seen: seenOld}, {BindingID: "c", Seen: seenStale}}}
	if p := f.reasonPlace(failed, []int{0, 1, 2}); p == nil || p.BindingID != "b" {
		t.Errorf("got %+v, want the place that serves an older version", p)
	}
	if p := f.reasonPlace(failed, []int{0, 2}); p != nil {
		t.Errorf("got %+v, want none", p)
	}
}

// An end that makes a system red names its place. What a check saw too long ago
// is the reason only while no newer check shows an end as near.
func TestAnEndNamesItsPlace(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	at := func(id, seen string, in time.Duration) usedPlace {
		return usedPlace{BindingID: id, Seen: seen, ends: now.Add(in)}
	}
	f := &fleet{now: now, places: []usedPlace{at("healthy", seenRight, 60*24*time.Hour), at("stale", seenStale, -2*time.Hour), at("ended", seenOld, -time.Hour), at("soon", seenRight, 48*time.Hour)}}
	for _, tc := range []struct {
		code   string
		places []int
		want   string
	}{{"ended", []int{0, 1}, "stale"}, {"ended", []int{0, 1, 2}, "ended"}, {"ended", []int{1, 3}, "stale"}, {"ends_soon", []int{0, 3}, "soon"}} {
		if p := f.reasonPlace(statusView{levelRed, tc.code}, tc.places); p == nil || p.BindingID != tc.want {
			t.Errorf("%s of %v: %+v, want %s", tc.code, tc.places, p, tc.want)
		}
	}

	// The same from the stored checks: the version seen two days ago has ended since.
	s := servedServer(t)
	run(t, s, `UPDATE versions SET not_after_ms=? WHERE id='0-0'`, store.Ms(s.Service.Clock.Now().Add(-time.Hour)))
	observe(t, s, "o", "0", "0-0", "", 48*time.Hour)
	run(t, s, `UPDATE observations SET served_not_after_ms=? WHERE id='o'`, store.Ms(s.Service.Clock.Now().Add(-time.Hour)))
	if v := systemsOf(t, s, t.Context(), everybody)["0"]; v.Status != (statusView{levelRed, "ended"}) || v.Place == nil || v.Place.Seen != seenStale || v.Place.Certificate.ID != "0" {
		t.Errorf("status %+v of place %+v", v.Status, v.Place)
	}
}

// The list says why a system needs someone, in the facts its page shows. Only
// what a person must decide is said to wait for one.
func TestTheListNamesTheReason(t *testing.T) {
	t.Parallel()
	const hour, old = time.Hour, 48 * time.Hour
	amber := func(code string) statusView { return statusView{levelAmber, code} }
	for name, tc := range map[string]struct {
		served, chain string
		age           time.Duration
		alerts        [][3]string // object type, ID, condition
		want          statusView
		place         bool // the status speaks of the place
		decision      bool
	}{
		"clients can refuse it":      {"0-1", "incomplete", hour, [][3]string{{"consumer", "0", "chain_problem:0"}}, amber("not_accepted"), true, false},
		"refused and to be approved": {"0-1", "incomplete", hour, [][3]string{{"consumer", "0", "chain_problem:0"}, {"certificate", "0", "approval_due"}}, amber("not_accepted"), true, true},
		"another certificate":        {"other", "trusted", hour, [][3]string{{"consumer", "0", "not_serving:0"}}, amber("not_right"), true, false},
		"no answer since":            {"0-1", "trusted", old, [][3]string{{"consumer", "0", "live_stale:0"}}, amber("not_seen"), true, false},
		"to be approved":             {"0-1", "trusted", hour, [][3]string{{"certificate", "0", "approval_due"}}, amber("act"), false, true},
		"to be approved, not seen":   {"0-1", "trusted", old, [][3]string{{"certificate", "0", "approval_due"}}, amber("act"), false, true},
		"window to repair":           {"0-1", "trusted", hour, [][3]string{{"consumer", "0", "delivery_window_invalid"}}, amber("act"), false, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := servedServer(t)
			observe(t, s, "o", "0", tc.served, "", tc.age)
			run(t, s, `UPDATE observations SET chain_result=?,name_match=1 WHERE id='o'`, tc.chain)
			if tc.decision { // an approval that nobody needs is no row
				automatic(t, s)
				run(t, s, `UPDATE certificates SET environment='production' WHERE id='0'`)
			}
			for _, a := range tc.alerts {
				raise(t, s, a[0], a[1], a[2], nil)
			}
			listed := systemsOf(t, s, t.Context(), everybody)["0"]
			_, body, err := s.getSystem(factCall(t.Context(), everybody, "0"))
			if err != nil {
				t.Fatal(err)
			}
			page := body.(systemDetail)
			if listed.Status != tc.want || page.Status != tc.want {
				t.Errorf("list %+v, page %+v, want %+v", listed.Status, page.Status, tc.want)
			}
			if (listed.Place != nil) != tc.place || tc.place && (listed.Place.BindingID != page.Places[0].BindingID || listed.Place.Seen != page.Places[0].Seen) {
				t.Errorf("place %+v, on the page %+v", listed.Place, page.Places)
			}
			// The row starts what its page starts with.
			if listed.Incident == nil || listed.Incident.ID != page.Incidents[0].ID || page.Incident != nil {
				t.Errorf("incident %+v, the page begins with %q and has %+v", listed.Incident, page.Incidents[0].ID, page.Incident)
			}
			if tc.place != (listed.Reason == nil) {
				t.Fatalf("reason %+v beside place %+v", listed.Reason, listed.Place)
			}
			if !tc.place && *listed.Reason != (actReason{page.Incidents[0].Title, tc.decision}) {
				t.Errorf("reason %+v, the page begins with %q", *listed.Reason, page.Incidents[0].Title)
			}
		})
	}
}

func TestSeenLiveIsAtMostADayOld(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		age  time.Duration
		seen string
	}{
		"a day": {24 * time.Hour, seenRight}, "over a day": {24*time.Hour + time.Millisecond, seenStale}, "ahead of the clock": {-time.Hour, seenStale},
	} {
		t.Run(name, func(t *testing.T) {
			s := servedServer(t)
			observe(t, s, "o", "0", "0-1", "", tc.age)
			if got := systemsOf(t, s, t.Context(), everybody)["0"].Seen; got != tc.seen {
				t.Fatalf("seen %q, want %q", got, tc.seen)
			}
		})
	}
	// A device that reports another certificate than the one seen before was
	// changed since: neither date is known to be served.
	s := servedServer(t)
	observe(t, s, "o", "0", "0-0", "", time.Hour)
	run(t, s, `UPDATE deployment_bindings SET configured_fp='0-1',configured_read_ms=? WHERE deployment_id='new'`, store.Ms(s.Service.Clock.Now()))
	v := certificatesOf(t, s, t.Context(), everybody)["0"]
	if v.ServedNotAfter != nil || *v.Status != (statusView{levelGrey, "not_seen"}) {
		t.Fatalf("served %q, %+v", value(v.ServedNotAfter), v.Status)
	}
}

// A reader of team a sees nothing of team b: no row, no name, no ID, and not
// that both use one connection.
func TestFactsStayInTheTeam(t *testing.T) {
	t.Parallel()
	s := servedServer(t)
	run(t, s, `UPDATE consumers SET connection_profile_id='0' WHERE id IN ('0','1')`)
	run(t, s, `UPDATE connection_profiles SET name='shared-by-two',host='hidden.invalid' WHERE id='0'`)
	run(t, s, `UPDATE certificates SET name='secret-of-b-'||id WHERE owner_team_id='b'`)
	run(t, s, `UPDATE consumers SET name='secret-of-b-'||id WHERE owner_team_id='b'`)
	for _, id := range []string{"0", "1"} {
		run(t, s, `UPDATE deployments SET state='failed',failure_code='credential_rejected' WHERE certificate_id=?`, id)
		raise(t, s, "consumer", id, "deploy_failed:"+id, nil)
	}
	raise(t, s, "connection_profile", "0", store.StatusCredentialRejected, nil)
	raise(t, s, "certificate", "3", "expiring", nil)
	run(t, s, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms) VALUES('parked-b','issue','p','certificate','5','needs_attention',0,0,0)`)

	rows := incidentsOf(t, s, t.Context(), everybody)
	i := slices.IndexFunc(rows, func(r *incidentView) bool { return r.ID == "connection_profile:0:credential" })
	if len(rows) != 3 || i < 0 || len(rows[i].Alerts) != 3 || len(rows[i].Certificates) != 2 || !slices.Equal(rows[i].Systems, []nameRef{{"0", "shared-by-two"}}) {
		t.Fatalf("an administrator has %d rows, the shared one %d", len(rows), i)
	}
	ctx, user := inTeam(t.Context(), "a")
	rows = incidentsOf(t, s, ctx, user)
	if len(rows) != 1 || len(rows[0].Alerts) != 1 || rows[0].Object != (incidentObject{"consumer", "0", "0"}) {
		t.Fatalf("team a has %d rows", len(rows))
	}
	systems := systemsOf(t, s, ctx, user)
	if len(systems) != 4 || systems["0"].ConnectionID != "" || systems["0"].Address != "" || systems["0"].Agent != nil {
		t.Fatalf("team a has systems %+v", systems)
	}
	_, detail, err := s.getSystem(factCall(ctx, user, "0"))
	if err != nil {
		t.Fatal(err)
	}
	text := store.JSONString([]any{rows, systems, detail, certificatesOf(t, s, ctx, user)})
	for _, hidden := range []string{"secret-of-b", "shared-by-two", "hidden.invalid", "parked-b"} {
		if strings.Contains(text, hidden) {
			t.Errorf("team a reads %q", hidden)
		}
	}
	for _, id := range []string{"1", "missing"} {
		if _, _, err := s.getSystem(factCall(ctx, user, id)); err == nil || err.Error() != store.ErrNotFound.Error() {
			t.Errorf("system %s of team b: %v", id, err)
		}
	}
	// An installation with two tenants has one database each.
	if other := incidentsOf(t, factServer(t), t.Context(), everybody); len(other) != 0 {
		t.Fatalf("the other tenant has %d rows", len(other))
	}
}

// A connection, its consumers and its agent are one system, and the addresses
// of all three lead to it.
func TestASystemIsConnectionConsumersAndHost(t *testing.T) {
	t.Parallel()
	s := factServer(t)
	run(t, s, `UPDATE consumers SET connection_profile_id='0' WHERE id IN ('0','1')`)
	s.Service.Workers = &workerchan.Channel{DB: s.Service.DB, Clock: s.Service.Clock}
	run(t, s, `INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr,connection_id) VALUES
		('host-1','web-01.example.test','192.0.2.10','lab','f1','active',0,'','0'),('host-2','new-02.example.test','192.0.2.11','staging','f2','pending',0,'',NULL),('host-3','old-03.example.test','192.0.2.12','lab','f3','revoked',0,'',NULL)`)
	systems := systemsOf(t, s, t.Context(), everybody)
	if len(systems) != 9 || systems["0"].Name != "web-01.example.test" || systems["0"].Via != "agent" || systems["host-2"].Agent.State != "pending" || systems["host-2"].Status != (statusView{levelAmber, "act"}) || *systems["host-2"].Reason != (actReason{"New computer", true}) || len(systems["0"].Consumers) != 2 || systems["0"].Certificates != 2 || len(systems["1"].Consumers) != 0 || systems["1"].Status.Code != "unused" {
		t.Fatalf("systems: %+v", systems)
	}
	for _, id := range []string{"1", "host-1"} {
		if _, body, err := s.getSystem(factCall(t.Context(), everybody, id)); err != nil || body.(systemDetail).ID != "0" {
			t.Fatalf("%s leads to %+v, %v", id, body, err)
		}
	}
}

// A parked job joins the alert of the same failure. One without an alert has a
// row, and one that a later job settled has none.
func TestParkedJobsAreInOneIncident(t *testing.T) {
	t.Parallel()
	s := factServer(t)
	job := func(id, subject, state, code string) {
		run(t, s, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,cause_code,next_run_ms,created_ms,updated_ms) VALUES(?1,'issue',?1,'certificate',?2,?3,?4,0,1,1)`, id, subject, state, code)
	}
	job("with-alert", "0", "needs_attention", "parked")
	raise(t, s, "certificate", "0", "issuance_failed", nil)
	job("alone", "1", "needs_attention", cause.ApprovalMissing)
	job("settled", "2", "needs_attention", "parked")
	job("later", "2", "succeeded", "")
	got := map[string]int{}
	for _, row := range incidentsOf(t, s, t.Context(), everybody) {
		for _, j := range row.Jobs {
			got[j.ID] = len(row.Alerts) + 1
			if j.ID == "alone" && (row.Failed || row.Level != levelAmber || row.ID != "certificate:1:approval") {
				t.Errorf("a missing approval is %+v", row)
			}
		}
	}
	if want := map[string]int{"with-alert": 2, "alone": 1}; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("jobs in rows: %v, want %v", got, want)
	}
}

func TestJobsFinishedAlone(t *testing.T) {
	t.Parallel()
	s := servedServer(t)
	now := s.Service.Clock.Now()
	run(t, s, `UPDATE observations SET fingerprint_match=1`)
	for id, actor := range map[string]string{"alone": "system", "by-hand": "u1", "repeated": "system", "yesterday": "system", "failed": "system"} {
		at, state := now, "succeeded"
		if id == "yesterday" {
			at = now.Add(-25 * time.Hour)
		} else if id == "failed" {
			state = id
		}
		run(t, s, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms) VALUES(?1,'deploy',?1,'deployment','0',?2,0,?3,?3)`, id, state, store.Ms(at))
		for _, action := range []string{"job.submitted", "job.retried"} {
			if action == "job.submitted" || id == "repeated" {
				if action == "job.retried" {
					actor = "u1"
				}
				run(t, s, `INSERT INTO audit_log(ts_ms,actor,action,object_type,object_id,outcome,prev_hash,hash) VALUES(?,?,?,'job',?,'ok','','')`, store.Ms(at), actor, action, id)
			}
		}
	}
	if err := store.CreateObservation(t.Context(), s.db(), store.Observation{ID: "seen", DeploymentID: "0", BindingID: "0", Host: "vpn.example.test", Port: 443, Checked: now, ServedLeafFP: "0-0", FingerprintMatch: true}); err != nil {
		t.Fatal(err)
	}
	got, err := askList(t, s.listJobs, t.Context(), everybody, "finished=automatic&since="+now.Add(-24*time.Hour).Format(time.RFC3339))
	if err != nil || !slices.Equal(got.ids, []string{"alone"}) {
		t.Fatalf("finished alone: %v, %v", got.ids, err)
	}
	r := got.body["jobs"].([]jobView)[0]
	if r.SubjectName != "Cert 7 on 0" || r.Result == nil || *r.Result.System != (nameRef{"0", "0"}) || r.Result.Certificate.ID != "0" || value(r.Result.SeenAt) != *stamp(now) {
		t.Fatalf("result %+v of %q", r.Result, r.SubjectName)
	}
	if _, err := askList(t, s.listJobs, t.Context(), everybody, "finished=yes"); err == nil {
		t.Error("an unknown filter is accepted")
	}
}

// What VERNIMP continues by itself has its time in the incident and as the next
// step of the certificate. A window that never opens for it needs a person.
func TestHeldServiceAndWindowInTheNextStep(t *testing.T) {
	t.Parallel()
	s := servedServer(t)
	now := s.Service.Clock.Now()
	s.Service.Engine.Register(deploy.Kind, nil)
	job := func(state, code, evidence string) {
		t.Helper()
		run(t, s, `INSERT OR REPLACE INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,cause_code,cause_evidence,next_run_ms,created_ms,updated_ms)
			VALUES('held-job','deploy','held-job','deployment','new',?,?,?,?,1,?)`, state, code, evidence, store.Ms(now.Add(time.Minute)), store.Ms(now))
	}
	run(t, s, `UPDATE deployments SET state='needs_attention',failure_code='binding_service_down',job_id='held-job' WHERE id='new'`)
	job("needs_attention", "binding_service_down", "{}")
	raise(t, s, "consumer", "0", "deploy_failed:0", nil)
	next := func() nextView { return *certificatesOf(t, s, t.Context(), everybody)["0"].Next }
	row := func() *incidentView {
		t.Helper()
		rows := incidentsOf(t, s, t.Context(), everybody)
		if len(rows) != 1 || len(rows[0].Jobs) != 1 {
			t.Fatalf("incidents: %+v", rows)
		}
		return rows[0]
	}
	again := stamp(now.Add(15 * time.Minute))
	if got := next(); got.Kind != "attempt" || value(got.At) != *again {
		t.Fatalf("next: %s %s, want %s", got.Kind, value(got.At), *again)
	}
	if of := row().NextAttemptOf; of == nil || of.Certificate.ID != "0" || of.System == nil || of.System.ID != "0" {
		t.Fatalf("the attempt is of %+v", of)
	}
	if r := row(); value(r.NextAttemptAt) != *again || r.NextStep != cause.HeldNext(true) || r.Cause.Code != "binding_service_down" {
		t.Fatalf("incident: %+v", r)
	}
	run(t, s, `UPDATE policy SET continue_held=0`)
	if r := row(); r.NextAttemptAt != nil || r.NextAttemptOf != nil || r.NextStep != cause.HeldNext(false) || next().Kind != "repair" {
		t.Fatalf("turned off: %+v, next %+v", r, next())
	}
	run(t, s, `UPDATE policy SET continue_held=1`)

	// The service is free, but the window closed. The job looks every few minutes.
	run(t, s, `UPDATE deployments SET state='pending',failure_code='' WHERE id='new'`)
	run(t, s, `UPDATE alerts SET state='closed'`)
	opens := stamp(now.Add(9 * time.Hour))
	job("queued", cause.DeliveryWindowClosed, `{"opensAt":"`+*opens+`"}`)
	if got := next(); got.Kind != "attempt" || value(got.At) != *opens {
		t.Fatalf("closed window: %s %s, want %s", got.Kind, value(got.At), *opens)
	}
	job("queued", cause.DeliveryWindowClosed, `{"windowTooShort":true}`)
	if got := next(); got.Kind != "repair" || got.At != nil {
		t.Fatalf("window too short: %+v", got)
	}
}

// The disk alert opens when a backup may no longer fit. No page of the console
// can free space, so the row is red at once and says itself what to do.
func TestLowDiskSpaceIsRedAndNamesNoPage(t *testing.T) {
	t.Parallel()
	s := factServer(t)
	raise(t, s, "system", "storage", cause.DiskSpace, nil)
	rows := incidentsOf(t, s, t.Context(), everybody)
	if len(rows) != 1 || rows[0].Level != levelRed || rows[0].Page != "alerts" || !strings.HasPrefix(rows[0].NextStep, "Free space on the server") || rows[0].Object.Name != "Server storage" {
		t.Fatalf("disk space: %+v", rows)
	}
}

// A certificate that its client renews is stored as paused, because VERNIMP
// never renews it. No page, report or metric calls it paused, and one that ended
// asks nobody for anything.
func TestACertificateRenewedByItsClientIsNeverPaused(t *testing.T) {
	t.Parallel()
	for _, source := range []string{"scep", "est", "acme_server", "csr", ""} {
		t.Run("source "+source, func(t *testing.T) {
			t.Parallel()
			s := factServer(t)
			now := s.Service.Clock.Now()
			run(t, s, `UPDATE certificates SET paused=1 WHERE id='0'`)
			switch source {
			case "":
			case "scep", "est":
				run(t, s, `INSERT INTO scep_profiles(id,name,ca_id,environment,policy,created_by,created_ms,updated_ms) VALUES('p','Tablets','ca','lab',?,'u',0,0)`, map[string]string{"scep": "{}", "est": `{"protocol":"est"}`}[source])
				run(t, s, `INSERT INTO scep_requests(id,profile_id,transaction_id,message_type,request_hash,key_hash,identity,key_type,state,certificate_id,version_id,created_ms,updated_ms)
					VALUES('r','p','t','19','h','k','{}','rsa2048','issued','0','0-1',0,0)`)
			case "csr":
				run(t, s, `INSERT INTO csr_enrollments(certificate_id,source,csr_der) VALUES('0','csr',x'00')`)
			case "acme_server":
				run(t, s, `INSERT INTO issuing_ca_profiles(ca_profile_id,policy) VALUES('ca','{}')`)
				run(t, s, `INSERT INTO acmes_profiles(id,name,ca_id,environment,policy,created_by) VALUES('p','Servers','ca','lab','{}','')`)
				run(t, s, `INSERT INTO secrets(id,object_id,purpose,key_version,wrapped_dek,ciphertext,created_ms) VALUES('key','e','test',1,x'00',x'00',0)`)
				run(t, s, `INSERT INTO acmes_eab(id,profile_id,secret_id,label,created_ms) VALUES('e','p','key','',0)`)
				run(t, s, `INSERT INTO acmes_accounts(id,profile_id,eab_id,jwk,thumbprint,contacts,status,created_ms) VALUES('a','p','e',x'00','t','[]','valid',0)`)
				run(t, s, `INSERT INTO csr_enrollments(certificate_id,source,profile_id,account_id) VALUES('0','acme_server','p','a')`)
			}
			run(t, s, `DELETE FROM bindings WHERE certificate_id='0'`)
			is := func(status statusView, next, report, metric string) {
				t.Helper()
				v := certificatesOf(t, s, t.Context(), everybody)["0"]
				if v.InventorySource.Source != source || *v.Status != status || v.Next.Kind != next {
					t.Errorf("%q: %+v, next %+v, want %+v, %s", v.InventorySource.Source, *v.Status, *v.Next, status, next)
				}
				for want, plan := range map[string]reports.RenewalPlanner{report: s.reportRenewal, metric: nil} {
					all, err := reports.Inventory(t.Context(), s.db(), now, plan, s.Service.Adapters)
					if err != nil {
						t.Fatal(err)
					}
					if i := slices.IndexFunc(all, func(c reports.Certificate) bool { return c.ID == "0" }); i < 0 || all[i].State != want {
						t.Errorf("report with a plan %t: %+v, want %s", plan != nil, all[i], want)
					}
				}
			}
			if source == "" {
				is(statusView{levelGrey, "paused"}, "paused", "paused", "paused")
			} else {
				is(statusView{levelGrey, "unused"}, "by_client", "client_renewed", "active")
			}
			run(t, s, `UPDATE versions SET not_after_ms=? WHERE certificate_id='0'`, store.Ms(now.Add(-time.Hour)))
			raise(t, s, "certificate", "0", "expiring", nil)
			if source == "" {
				is(statusView{levelRed, "ended"}, "paused", "expired", "expired")
			} else {
				is(statusView{levelGrey, "ended"}, "by_client", "expired", "expired")
				run(t, s, `INSERT INTO acme_revocations(version_id,fingerprint,reason,state,requested_ms) VALUES('0-1','0-1',1,'revoked',0)`)
				run(t, s, `UPDATE versions SET not_after_ms=? WHERE certificate_id='0'`, store.Ms(now.Add(60*24*time.Hour)))
				run(t, s, `UPDATE alerts SET state='closed'`)
				is(statusView{levelGrey, "revoked"}, "by_client", "revoked", "revoked")
			}
		})
	}
}

// A leaked key is red until its replacement was seen at every place. After that
// only the revocation is open, whatever the age of the check.
func TestALeakedKeyIsRedUntilItsReplacementWasSeen(t *testing.T) {
	t.Parallel()
	s := delivered(t)
	leaked := selfSignedPEM(t)
	key, err := store.LeafKey(leaked)
	if err != nil {
		t.Fatal(err)
	}
	run(t, s, `UPDATE versions SET leaf_pem=? WHERE id='0-1'`, leaked)
	run(t, s, `UPDATE versions SET leaf_pem=? WHERE id='0-0'`, selfSignedPEM(t))
	if err := store.MarkLeaked(t.Context(), s.db(), "0", key, "u", s.Service.Clock.Now()); err != nil {
		t.Fatal(err)
	}
	raise(t, s, "certificate", "0", cause.LeakedKey, nil)
	is := func(step, level, code, system string) {
		t.Helper()
		if v := certificatesOf(t, s, t.Context(), everybody)["0"]; *v.Status != (statusView{level, code}) || v.Trouble == nil || v.Trouble.Kind != cause.LeakedKey {
			t.Errorf("%s: %+v, %+v", step, *v.Status, v.Trouble)
		}
		if v := systemPage(t, s, "0"); v.Status != (statusView{level, system}) {
			t.Errorf("%s: system %+v", step, v.Status)
		}
	}
	observe(t, s, "o1", "new", "0-1", "", time.Hour)
	is("in use", levelRed, "leaked", "leaked")
	run(t, s, `UPDATE versions SET created_ms=created_ms+1000 WHERE id='0-0'`) // the replacement is the newest now
	is("replacement issued", levelRed, "leaked", "leaked")
	run(t, s, `INSERT INTO deployments(id,version_id,consumer_id,certificate_id,job_id,stage,state,mode,created_ms,updated_ms) SELECT 'swap','0-0','0','0',job_id,'verified','succeeded',mode,created_ms+2000,updated_ms FROM deployments WHERE id='0'`)
	observe(t, s, "o2", "swap", "0-0", "", 50*time.Minute)
	is("replacement seen", levelAmber, "act", "act")
	run(t, s, `DELETE FROM observations`)
	observe(t, s, "o3", "swap", "0-0", "", 30*time.Hour)
	is("seen a while ago", levelAmber, "act", "not_seen")
	run(t, s, `UPDATE versions SET not_after_ms=? WHERE id='0-1'`, store.Ms(s.Service.Clock.Now().Add(-time.Minute)))
	run(t, s, `UPDATE alerts SET state='closed'`)
	if v := certificatesOf(t, s, t.Context(), everybody)["0"]; v.Status.Level == levelRed || v.Status.Level == levelAmber {
		t.Errorf("the leaked version ended: %+v", *v.Status)
	}
}

// The page of a certificate says of each version where it is and whether it is
// on its way, and never what does not follow from an observation.
func TestEachVersionAndPlaceSaysWhatIsKnown(t *testing.T) {
	t.Parallel()
	s := servedServer(t)
	now := s.Service.Clock.Now()
	run(t, s, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms)
		VALUES('put','deploy','put','deployment','new','succeeded',0,0,0),('back','rollback','back','deployment','new','succeeded',0,0,0)`)
	run(t, s, `UPDATE deployments SET job_id='put',rollback_job_id='back' WHERE id='new'`)
	check := func(step, installed string, first, second versionUse) {
		t.Helper()
		_, body, err := s.getCertificate(factCall(t.Context(), everybody, "0"))
		if err != nil {
			t.Fatal(err)
		}
		out := body.(certificateDetail)
		got := map[int]versionUse{}
		for _, v := range out.Versions {
			if v.Use != nil {
				got[v.Number] = *v.Use
			}
		}
		if out.Places[0].Installed != installed || got[1] != first || got[2] != second {
			t.Errorf("%s: installed %q, version 1 %+v, version 2 %+v", step, out.Places[0].Installed, got[1], got[2])
		}
	}
	none := versionUse{}
	reported := func(fingerprint string, at time.Time) {
		t.Helper()
		run(t, s, `UPDATE deployment_bindings SET configured_fp=?,configured_read_ms=? WHERE deployment_id='new'`, fingerprint, store.Ms(at))
	}
	check("nothing is known", "unknown", none, none)
	reported("", now)
	check("the target has selected none", "none", none, none)
	reported("foreign", now)
	check("the target has another one", "other", none, none)
	reported("0-0", now)
	check("the target has the first version", "version", versionUse{Installed: 1}, none)
	reported("", time.Time{})
	observe(t, s, "o1", "0", "0-0", "", time.Hour)
	check("the first version is live", "unknown", versionUse{Live: 1}, none)
	run(t, s, `UPDATE jobs SET state='running' WHERE id='put'`)
	check("the second version is on its way", "unknown", versionUse{Live: 1}, versionUse{Work: "delivering"})
	run(t, s, `UPDATE jobs SET state=CASE id WHEN 'back' THEN 'queued' ELSE 'failed' END`)
	check("the second version is taken back", "unknown", versionUse{Live: 1}, versionUse{Work: "rolling_back"})
	run(t, s, `UPDATE jobs SET state='succeeded'`)
	observe(t, s, "o2", "new", "", "connection refused", time.Minute)
	check("the address is silent", "unknown", versionUse{LastSeen: 1}, none)
	reported("0-1", now)
	check("the target reports the second version since", "version", versionUse{LastSeen: 1}, versionUse{Installed: 1})
	if v := certificatesOf(t, s, t.Context(), everybody)["0"]; v.Next.About != "" {
		t.Errorf("nothing is ordered or delivered, but next is %+v", v.Next)
	}
}

// What happens next is about an order or about a delivery. The earliest work
// counts, and work that runs is earlier than any other.
func TestNextSaysWhetherItOrdersOrDelivers(t *testing.T) {
	t.Parallel()
	s := servedServer(t)
	now := s.Service.Clock.Now()
	run(t, s, `UPDATE deployments SET job_id='put' WHERE id='new'`)
	work := func(id, kind, subject, about, state string, next time.Time) {
		t.Helper()
		run(t, s, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms) VALUES(?,?,?,?,?,?,?,0,0)`, id, kind, id, subject, about, state, store.Ms(next))
	}
	check := func(step string, want nextView) {
		t.Helper()
		got := *certificatesOf(t, s, t.Context(), everybody)["0"].Next
		if got.Kind != want.Kind || got.About != want.About || value(got.At) != value(want.At) {
			t.Errorf("%s: %+v (%s), want %+v (%s)", step, got, value(got.At), want, value(want.At))
		}
	}
	soon, later := now.Add(time.Hour), now.Add(2*time.Hour)
	work("put", "deploy", "deployment", "new", "queued", soon)
	check("a delivery is repeated", nextView{Kind: "attempt", At: stamp(soon), About: "delivery"})
	work("order", "issue", "certificate", "0", "queued", later)
	check("before the order", nextView{Kind: "attempt", At: stamp(soon), About: "delivery"})
	run(t, s, `UPDATE jobs SET state='running' WHERE id='put'`)
	check("it runs, the order waits", nextView{Kind: "running", About: "delivery"})
	run(t, s, `UPDATE jobs SET state=CASE id WHEN 'order' THEN 'running' ELSE 'queued' END`)
	check("the order runs, it waits", nextView{Kind: "running", About: "order"})
	// A computer that has not made the key yet is no failed attempt.
	run(t, s, `UPDATE jobs SET state='queued', params='{"key_connection":"0"}' WHERE id='order'`)
	run(t, s, `INSERT INTO steps(job_id,name,idempotency_key,seq,state,outcome) VALUES('order','key','order/key',0,'waiting','waiting')`)
	run(t, s, `UPDATE jobs SET next_run_ms=? WHERE id='put'`, store.Ms(later.Add(time.Hour)))
	check("the computer makes the key", nextView{Kind: "running", About: "order"})
	if next := certificatesOf(t, s, t.Context(), everybody)["0"].Next; next.WaitsFor == "" {
		t.Errorf("the computer is not named: %+v", next)
	}
	run(t, s, `UPDATE steps SET outcome='retryable' WHERE job_id='order'`)
	check("asking the computer failed", nextView{Kind: "attempt", At: stamp(later), About: "order"})
	run(t, s, `DELETE FROM steps WHERE job_id='order'`)
	run(t, s, `UPDATE jobs SET state='running' WHERE id='order'`)
	run(t, s, `UPDATE jobs SET next_run_ms=? WHERE id='put'`, store.Ms(soon))
	// The database gives the work in no order.
	f, err := s.loadFleet(factCall(t.Context(), everybody, ""))
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		slices.Reverse(f.work)
		if _, next := f.certificateStatus(certificateView{ID: "0", CurrentVersion: 2}); next.Kind != "running" {
			t.Errorf("one of two runs, next is %+v", next)
		}
	}
	run(t, s, `DELETE FROM jobs`)
	raise(t, s, "consumer", "0", "deploy_failed:0", nil)
	check("the delivery failed", nextView{Kind: "repair", About: "delivery"})
	raise(t, s, "certificate", "0", "issuance_failed", map[string]any{"profileCause": cause.DNSProviderUnreachable, "profileEvidence": map[string]any{"dnsProfileId": "dns"}})
	check("the order failed too", nextView{Kind: "repair", About: "order"})
}

// A row that asks for something is amber, whether or not an alert is open yet.
func TestARowThatAsksIsAmber(t *testing.T) {
	t.Parallel()
	s := servedServer(t)
	observe(t, s, "o1", "0", "0-1", "", time.Hour)
	run(t, s, `UPDATE policy SET approval_notice_days=10`)
	f, err := s.loadFleet(factCall(t.Context(), everybody, ""))
	if err != nil {
		t.Fatal(err)
	}
	v := certificatesOf(t, s, t.Context(), everybody)["0"]
	// The administrator of this server wants to be told ten days ahead.
	at, far := stamp(f.now.Add(10*24*time.Hour)), stamp(f.now.Add(10*24*time.Hour+time.Second))
	for name, tc := range map[string]struct {
		change func(*certificateView)
		status statusView
		next   nextView
	}{
		"the renewal needs an approval":  {func(v *certificateView) { v.ApprovalNeededBy, v.ApprovalGap = at, "issue" }, statusView{levelAmber, "act"}, nextView{Kind: "approve", About: "order"}},
		"the delivery needs an approval": {func(v *certificateView) { v.ApprovalNeededBy, v.ApprovalGap = at, "deliver" }, statusView{levelAmber, "act"}, nextView{Kind: "approve", About: "delivery"}},
		"not yet for the renewal":        {func(v *certificateView) { v.ApprovalNeededBy, v.ApprovalGap = far, "renew" }, statusView{levelGreen, "ok"}, nextView{Kind: "approve", About: "order", Early: true}},
		"not yet for the delivery":       {func(v *certificateView) { v.ApprovalNeededBy, v.ApprovalGap = far, "deliver" }, statusView{levelGreen, "ok"}, nextView{Kind: "approve", About: "delivery", Early: true}},
		"nothing is asked":               {func(v *certificateView) { v.ApprovalNeededBy, v.Paused = nil, false }, statusView{levelGreen, "ok"}, nextView{}},
		"paused and right":               {func(v *certificateView) { v.ApprovalNeededBy, v.Paused = nil, true }, statusView{levelGrey, "paused"}, nextView{Kind: "paused"}},
	} {
		c := v
		tc.change(&c)
		if status, next := f.certificateStatus(c); status != tc.status || tc.next.Kind != "" && (next.Kind != tc.next.Kind || next.About != tc.next.About || next.Early != tc.next.Early) {
			t.Errorf("%s: %+v, %+v", name, status, next)
		}
	}
	// Paused, and still serving the version before.
	run(t, s, `UPDATE certificates SET paused=1 WHERE id='0'`)
	observe(t, s, "o2", "new", "0-0", "", time.Minute)
	if v := certificatesOf(t, s, t.Context(), everybody)["0"]; *v.Status != (statusView{levelAmber, "not_right"}) || v.Next.Kind != "paused" {
		t.Errorf("paused with the old version: %+v, %+v", *v.Status, *v.Next)
	}
}

// A place that no live check can see is fine only when the target reported the
// newest version there. Before the first delivery VERNIMP says that nothing was
// delivered, for every kind of this sort that an adapter offers.
func TestNothingDeliveredIsNeverFine(t *testing.T) {
	t.Parallel()
	list := builtin.Registry().Manifests()
	s := factServer(t)
	for _, persistent := range builtin.Persistent() {
		list = append(list, persistent(s.Service.DB).Manifest())
	}
	now := s.Service.Clock.Now()
	run(t, s, `UPDATE deployments SET version_id='0-1',job_id='put' WHERE id='0'`)
	run(t, s, `UPDATE certificates SET environment='lab'; UPDATE ca_profiles SET environment='lab',source='acme',directory_url='https://ca.example.test/directory'; UPDATE connection_profiles SET environment='lab'`) // needs no approval
	kinds := 0
	for _, m := range list {
		for _, k := range m.BindingKinds {
			if !k.ReadBackOnly && (!k.EndpointOptional || k.EndpointFromTarget) {
				continue
			}
			kinds++
			s.Service.Adapters = adapters.NewRegistry(kindAdapter{manifest: adapters.Manifest{Type: m.Type, BindingKinds: []adapters.BindingKind{k, {Kind: "live"}}}}, planAdapter{})
			run(t, s, `UPDATE consumers SET adapter=? WHERE id='0'`, m.Type)
			run(t, s, `UPDATE bindings SET kind=?,endpoints='[]' WHERE id='0'`, k.Kind)
			check := func(step, first, mode, state string, reading any, installed string, alone, beside statusView) {
				t.Helper()
				run(t, s, `DELETE FROM observations`)
				run(t, s, `DELETE FROM deployment_bindings`)
				run(t, s, `DELETE FROM bindings WHERE id='live'`)
				run(t, s, `UPDATE bindings SET first_delivery=? WHERE id='0'`, first)
				run(t, s, `UPDATE deployments SET mode=? WHERE id='0'`, mode)
				if state != "" {
					run(t, s, `INSERT INTO deployment_bindings(deployment_id,binding_key,binding_id,kind,params,state,endpoints,configured_fp,configured_read_ms)
						VALUES('0','a','0',?,'{}',?,'[]',COALESCE(?,''),iif(? IS NULL,NULL,?))`, k.Kind, state, reading, reading, store.Ms(now))
				}
				ask := func(where string, want statusView) {
					t.Helper()
					_, body, err := s.getCertificate(factCall(t.Context(), everybody, "0"))
					if err != nil {
						t.Fatal(err)
					}
					out, system := body.(certificateDetail), systemsOf(t, s, t.Context(), everybody)["0"]
					if p := out.Places[0]; p.Installed != installed || p.Seen != seenCannot || *out.Status != want || system.Status != want {
						t.Errorf("%s %s, %s, %s: installed %q, seen %q, certificate %+v, system %+v, not %q and %+v",
							m.Type, k.Kind, step, where, p.Installed, p.Seen, *out.Status, system.Status, installed, want)
					}
				}
				ask("alone", alone)
				run(t, s, `INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,params,endpoints,created_ms)
					SELECT 'live',consumer_id,connection_profile_id,certificate_id,'live','{}','[{"host":"vpn.example.test","port":443,"sni":""}]',created_ms+1 FROM bindings WHERE id='0'`)
				if err := store.CreateObservation(t.Context(), s.db(), store.Observation{ID: "seen", DeploymentID: "0", BindingID: "live", Host: "vpn.example.test", Port: 443,
					SNI: "vpn.example.test", Checked: now.Add(-time.Minute), ServedLeafFP: "0-1", Expected: "0-1"}); err != nil {
					t.Fatal(err)
				}
				ask("beside a place that is right", beside)
			}
			waits, comes := statusView{levelAmber, "undelivered"}, statusView{levelGrey, "undelivered"}
			unseen, fine := statusView{levelGrey, "cannot_see"}, statusView{levelGreen, "ok"}
			check("on hold", "hold", "deploy", "", nil, "undelivered", waits, waits)
			check("comes by itself", "automatic", "deploy", "", nil, "undelivered", comes, comes)
			check("only planned", "", "deploy", store.BindPlanned, nil, "undelivered", waits, waits)
			check("taken back", "", "deploy", store.BindRestored, nil, "undelivered", waits, waits)
			check("taken back, another one reported", "", "deploy", store.BindRestored, "foreign", "other", waits, waits)
			check("only imported", "hold", deploy.ModeImport, store.BindBound, nil, "undelivered", waits, waits)
			check("delivered, not reported", "", "deploy", store.BindBound, nil, "unknown", unseen, unseen)
			check("delivered, another one reported", "", "deploy", store.BindBound, "foreign", "other", unseen, unseen)
			check("delivered and reported", "", "deploy", store.BindBound, "0-1", "version", unseen, fine)
		}
	}
	if kinds < 8 {
		t.Errorf("only %d kinds without a live check", kinds)
	}
}

// Who starts the first delivery is a fact of the place. A pause changes the
// status of the certificate, and not who has to act.
func TestWhoStartsTheFirstDelivery(t *testing.T) {
	t.Parallel()
	s := factServer(t)
	s.Service.Adapters = adapters.NewRegistry(kindAdapter{manifest: adapters.Manifest{Type: "sample", BindingKinds: []adapters.BindingKind{{Kind: "sample", ReadBackOnly: true}}}})
	run(t, s, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms)
		VALUES('0-1','issue','order','certificate','0','succeeded',0,0,0),('put','deploy','put','deployment','0','succeeded',0,0,0)`)
	run(t, s, `UPDATE deployments SET version_id='0-1' WHERE id='0'`)
	run(t, s, `DELETE FROM deployment_bindings`)
	waits, comes := statusView{levelAmber, "undelivered"}, statusView{levelGrey, "undelivered"}
	for name, tc := range map[string]struct {
		first, reissue string
		tried, runs    bool
		stopped        string // the cause of a delivery that waits for a person
		production     bool   // needs an approval, and has none
		nextBy         string
		status         statusView
	}{
		"on hold":                             {first: "hold", nextBy: byPerson, status: waits},
		"requested":                           {first: "automatic", nextBy: byVernimp, status: comes},
		"requested without an approval":       {first: "automatic", production: true, nextBy: byPerson, status: waits},
		"requested beside an earlier one":     {first: "automatic", tried: true, nextBy: byVernimp, status: comes},
		"no choice was stored":                {nextBy: byVernimp, status: comes},
		"no choice, and tried without effect": {tried: true, nextBy: byPerson, status: waits},
		"issued to be delivered later":        {first: "automatic", reissue: "later", nextBy: byPerson, status: waits},
		"covered by the approval of an order": {reissue: "after_reissue", status: comes},
		"stopped for the agreement to a loss": {first: "automatic", tried: true, stopped: cause.LossyRollbackAcknowledgementRequired, nextBy: byPerson, status: statusView{levelRed, "failed"}},
		"stopped for an approval":             {first: "automatic", tried: true, stopped: lifecycle.ConditionApproval, nextBy: byPerson, status: statusView{levelAmber, "act"}},
		"on its way":                          {tried: true, runs: true, nextBy: byVernimp, status: statusView{levelRunning, "running"}},
	} {
		run(t, s, `UPDATE bindings SET first_delivery=? WHERE id='0'`, tc.first)
		run(t, s, `UPDATE certificates SET environment=iif(?,'production','lab')`, tc.production)
		run(t, s, `UPDATE ca_profiles SET environment='lab',source='acme',directory_url='https://ca.example.test/directory'; UPDATE connection_profiles SET environment='lab'`)
		run(t, s, `UPDATE deployments SET job_id=iif(?,'put','') WHERE id='0'`, tc.tried)
		run(t, s, `UPDATE jobs SET state=CASE WHEN ? THEN 'running' WHEN ?<>'' THEN 'needs_attention' ELSE 'succeeded' END,cause_code=? WHERE id='put'`, tc.runs, tc.stopped, tc.stopped)
		run(t, s, `UPDATE jobs SET params=json_object('reissue_delivery',?) WHERE id='0-1'`, tc.reissue)
		for _, paused := range []bool{false, true} {
			run(t, s, `UPDATE certificates SET paused=? WHERE id='0'`, paused)
			f, err := s.loadFleet(factCall(t.Context(), everybody, ""))
			if err != nil {
				t.Fatal(err)
			}
			want, nextBy := tc.status, tc.nextBy
			if paused && want.Level != levelRunning && tc.stopped == "" {
				want = statusView{levelGrey, "paused"}
			}
			if paused && tc.production {
				nextBy = byVernimp // the approval is asked for once it goes on
			}
			out := certificatesOf(t, s, t.Context(), everybody)["0"]
			if p := f.places[f.placesOf["0"][0]]; p.Installed != installedNothing || p.NextBy != nextBy || *out.Status != want || (out.Next.Deliver || out.Next.Kind == "repair") != (nextBy == byPerson) {
				t.Errorf("%s, paused %v: %q by %q, %+v, next %+v", name, paused, p.Installed, p.NextBy, *out.Status, *out.Next)
			}
		}
	}
	// Once it is delivered, or while there is no version, nobody has to do anything here.
	run(t, s, `INSERT INTO deployment_bindings(deployment_id,binding_key,binding_id,kind,params,state,endpoints) VALUES('0','a','0','sample','{}','bound','[]')`)
	f, err := s.loadFleet(factCall(t.Context(), everybody, ""))
	if err != nil {
		t.Fatal(err)
	}
	if p := f.places[f.placesOf["0"][0]]; p.NextBy != "" {
		t.Errorf("delivered, and next is %q", p.NextBy)
	}
}

type kindAdapter struct {
	adapters.Adapter
	manifest adapters.Manifest
}

func (a kindAdapter) Manifest() adapters.Manifest { return a.manifest }
