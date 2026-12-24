package httpapi

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// webAdapter has a listener with its own address, and a web console and a
// published application whose address only the target knows.
type webAdapter struct{ adapters.Adapter }

func (webAdapter) Manifest() adapters.Manifest {
	return adapters.Manifest{Type: "sample", BindingKinds: []adapters.BindingKind{{Kind: "sample", Description: "Listener"}, {Kind: "web", Description: "Web console", EndpointFromTarget: true},
		{Kind: "public", Description: "Published application", EndpointFromTarget: true, PublicEndpoint: true}}}
}

// saw records a check of host by a binding.
func saw(t testing.TB, s *Server, id, deployment, binding, host, fingerprint string, age time.Duration) {
	t.Helper()
	if err := store.CreateObservation(t.Context(), s.db(), store.Observation{ID: id, DeploymentID: deployment, BindingID: binding, Host: host, Port: 443, SNI: host,
		Checked: s.Service.Clock.Now().Add(-age), ServedLeafFP: fingerprint, Expected: fingerprint}); err != nil {
		t.Fatal(err)
	}
}

func placesUsing(t testing.TB, s *Server, certificate string) map[string]usedPlace {
	t.Helper()
	_, body, err := s.getCertificate(factCall(t.Context(), everybody, certificate))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]usedPlace{}
	for _, p := range body.(certificateDetail).Places {
		out[p.BindingID] = p
	}
	return out
}

func systemPage(t testing.TB, s *Server, id string) systemDetail {
	t.Helper()
	_, body, err := s.getSystem(factCall(t.Context(), everybody, id))
	if err != nil {
		t.Fatal(err)
	}
	return body.(systemDetail)
}

// delivered is a server whose last delivery succeeded.
func delivered(t testing.TB) *Server {
	t.Helper()
	s := servedServer(t)
	run(t, s, `UPDATE deployments SET state='succeeded',failure_code='' WHERE id='new'`)
	return s
}

// The listener has the new version. The web console still has the old one, and
// only the plan of its delivery names its address.
func TestAnAddressNamedByTheTargetCounts(t *testing.T) {
	t.Parallel()
	s := delivered(t)
	now := s.Service.Clock.Now()
	s.Service.Adapters = adapters.NewRegistry(webAdapter{})
	saw(t, s, "listener", "new", "0", "vpn.example.test", "0-1", time.Hour)
	run(t, s, `UPDATE bindings SET certificate_id='0',kind='web',endpoints='[]' WHERE id='1'`)
	run(t, s, `UPDATE versions SET not_after_ms=? WHERE id='0-0'`, store.Ms(now.Add(3*24*time.Hour)))
	if p := placesUsing(t, s, "0")["1"]; p.Seen != seenNever {
		t.Errorf("before a delivery named the address: %+v", p)
	}
	run(t, s, `INSERT INTO deployments(id,version_id,consumer_id,certificate_id,job_id,stage,state,mode,created_ms,updated_ms) SELECT 'web','0-0','1','0',job_id,'verified','succeeded',mode,created_ms,updated_ms FROM deployments WHERE id='0'`)
	run(t, s, `INSERT INTO deployment_bindings(deployment_id,binding_key,binding_id,kind,params,state,endpoints) VALUES('web','web','1','web','{}','verified','[{"host":"console.example.test","port":443,"sni":""}]')`)
	if v := certificatesOf(t, s, t.Context(), everybody)["0"]; *v.Status != (statusView{levelGrey, "not_seen"}) {
		t.Errorf("a place nobody has seen: %+v", v.Status)
	}
	saw(t, s, "web", "web", "1", "console.example.test", "0-0", time.Hour)
	v, p := certificatesOf(t, s, t.Context(), everybody)["0"], placesUsing(t, s, "0")["1"]
	if want := *stamp(now.Add(3 * 24 * time.Hour)); p.Seen != seenOld || p.Endpoint != "console.example.test:443" || value(p.ServedNotAfter) != want || value(v.ServedNotAfter) != want || *v.Status != (statusView{levelRed, "ends_soon"}) {
		t.Fatalf("%+v, served until %q, %+v", p, value(v.ServedNotAfter), v.Status)
	}
}

// Two certificates are bound to one address. Only one of them can be served
// there, and the newest check says which.
func TestTheNewestCheckOfAnAddressCountsForEveryBinding(t *testing.T) {
	t.Parallel()
	s := delivered(t)
	run(t, s, `UPDATE bindings SET endpoints='[{"host":"VPN.example.test","port":443,"sni":"vpn.example.test"}]' WHERE id='1'`)
	saw(t, s, "first", "new", "0", "vpn.example.test", "0-1", 5*time.Hour)
	if got := certificatesOf(t, s, t.Context(), everybody)["0"].Status; *got != (statusView{levelGreen, "ok"}) {
		t.Fatalf("alone: %+v", got)
	}
	if err := store.CreateObservation(t.Context(), s.db(), store.Observation{ID: "second", DeploymentID: "1", BindingID: "1", Host: "VPN.example.test", Port: 443, SNI: "vpn.example.test",
		Checked: s.Service.Clock.Now().Add(-time.Minute), ServedLeafFP: "1-1", Expected: "1-1"}); err != nil {
		t.Fatal(err)
	}
	if p, q := placesUsing(t, s, "0")["0"], placesUsing(t, s, "1")["1"]; p.Seen != seenOther || q.Seen != seenRight || value(p.CheckedAt) != value(q.CheckedAt) || value(p.ServedNotAfter) != value(q.ServedNotAfter) {
		t.Errorf("one address, two answers: %+v and %+v", p, q)
	}
	if got := certificatesOf(t, s, t.Context(), everybody)["0"].Status; *got != (statusView{levelAmber, "not_right"}) {
		t.Errorf("replaced: %+v", got)
	}
	// Team a owns only the first certificate. It learns that its check no
	// longer counts, and nothing about what team b has there.
	ctx, user := inTeam(t.Context(), "a")
	_, body, err := s.getCertificate(factCall(ctx, user, "0"))
	if err != nil {
		t.Fatal(err)
	}
	view := body.(certificateDetail)
	if p := view.Places[0]; p.Seen != seenStale || p.ServedFingerprint != "0-1" || view.Status.Level == levelGreen || view.ServedNotAfter != nil || strings.Contains(store.JSONString(view), "1-1") {
		t.Fatalf("team a reads %+v, %+v", p, view.Status)
	}
}

// sharedAddress is a delivered server where certificate 1 of team b is bound to
// the address of certificate 0 of team a, which was right five hours ago.
func sharedAddress(t testing.TB) *Server {
	t.Helper()
	s := delivered(t)
	run(t, s, `UPDATE bindings SET endpoints='[{"host":"vpn.example.test","port":443,"sni":""}]' WHERE id='1'`)
	run(t, s, `INSERT INTO deployment_bindings(deployment_id,binding_key,binding_id,kind,params,state) SELECT '1','sample','1','sample','{}','planned' WHERE NOT EXISTS (SELECT 1 FROM deployment_bindings WHERE deployment_id='1')`)
	saw(t, s, "first", "new", "0", "vpn.example.test", "0-1", 5*time.Hour)
	if p := placesUsing(t, s, "0")["0"]; p.Seen != seenRight {
		t.Fatalf("alone: %+v", p)
	}
	return s
}

// Published outside and served inside under one name, these are two servers.
func TestAPublicAddressIsAnotherServer(t *testing.T) {
	t.Parallel()
	s := delivered(t)
	s.Service.Adapters = adapters.NewRegistry(webAdapter{})
	run(t, s, `UPDATE bindings SET certificate_id='0',kind='public',endpoints='[]' WHERE id='1'`)
	run(t, s, `INSERT INTO deployments(id,version_id,consumer_id,certificate_id,job_id,stage,state,mode,created_ms,updated_ms) SELECT 'public','0-0','1','0',job_id,'verified','succeeded',mode,created_ms,updated_ms FROM deployments WHERE id='0'`)
	run(t, s, `INSERT INTO deployment_bindings(deployment_id,binding_key,binding_id,kind,params,state,endpoints) VALUES('public','public','1','public','{}','verified','[{"host":"vpn.example.test","port":443,"sni":"vpn.example.test"}]')`)
	is := func(step string) {
		t.Helper()
		places := placesUsing(t, s, "0")
		if v := certificatesOf(t, s, t.Context(), everybody)["0"]; places["0"].Seen != seenRight || places["1"].Seen != seenOld || *v.Status != (statusView{levelAmber, "not_right"}) {
			t.Errorf("%s: inside %q, outside %q, %+v", step, places["0"].Seen, places["1"].Seen, *v.Status)
		}
	}
	saw(t, s, "outside", "public", "1", "vpn.example.test", "0-0", 2*time.Hour)
	saw(t, s, "inside", "new", "0", "vpn.example.test", "0-1", time.Hour)
	is("inside checked last")
	saw(t, s, "outside again", "public", "1", "vpn.example.test", "0-0", time.Minute)
	is("outside checked last")
}

// What another binding put at the address, or may have put there, is as much a
// reason to check again as what this one did.
func TestAnotherBindingAtTheAddressMakesACheckStale(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]string{
		"a write without an outcome": `UPDATE deployment_bindings SET state='` + store.BindWriting + `' WHERE deployment_id='1'`,
		"another certificate read":   `UPDATE deployment_bindings SET state='` + store.BindBound + `',configured_fp='1-1',configured_read_ms=(SELECT last_bind_ms FROM deployments WHERE id='1') WHERE deployment_id='1'`,
	} {
		s := sharedAddress(t)
		run(t, s, `UPDATE deployments SET last_bind_ms=? WHERE id='1'`, store.Ms(s.Service.Clock.Now().Add(-time.Hour)))
		run(t, s, change)
		if v, p := certificatesOf(t, s, t.Context(), everybody)["0"], placesUsing(t, s, "0")["0"]; p.Seen != seenStale || *v.Status != (statusView{levelGrey, "not_seen"}) {
			t.Errorf("%s: %q, %+v", name, p.Seen, *v.Status)
		}
	}
}

// A later delivery that never wrote does not settle what an earlier one did.
func TestALaterPlanDoesNotHideAnUnknownWrite(t *testing.T) {
	t.Parallel()
	s := sharedAddress(t)
	run(t, s, `UPDATE deployments SET last_bind_ms=? WHERE id='new'`, store.Ms(s.Service.Clock.Now().Add(-time.Hour)))
	run(t, s, `UPDATE deployment_bindings SET state=? WHERE deployment_id='new'`, store.BindWriting)
	run(t, s, `INSERT INTO deployments(id,version_id,consumer_id,certificate_id,job_id,stage,state,mode,created_ms,updated_ms) SELECT 'later',version_id,consumer_id,certificate_id,job_id,stage,'failed',mode,created_ms+1000,updated_ms FROM deployments WHERE id='new'`)
	run(t, s, `INSERT INTO deployment_bindings(deployment_id,binding_key,binding_id,kind,params,state,endpoints) SELECT 'later',binding_key,binding_id,kind,params,'planned',endpoints FROM deployment_bindings WHERE deployment_id='new'`)
	if p := placesUsing(t, s, "0")["0"]; p.Seen != seenStale {
		t.Errorf("after the later plan: %q", p.Seen)
	}
}

// Team a learns only that its check no longer counts when the newer one of team
// b got no answer or saw another certificate. A second place of team a at the
// address, never checked itself, has the answer team a may see, not "never".
func TestAHiddenCheckOnlyMakesAPlaceStale(t *testing.T) {
	t.Parallel()
	for name, hidden := range map[string]store.Observation{"no answer": {Error: "hidden-error"}, "another certificate": {ServedLeafFP: "1-1"}} {
		s := sharedAddress(t)
		first, second := s.Service.Clock.Now().Add(-5*time.Hour), s.Service.Clock.Now().Add(-time.Minute)
		hidden.ID, hidden.DeploymentID, hidden.BindingID, hidden.Checked = "hidden", "1", "1", second
		hidden.Host, hidden.Port, hidden.SNI = "vpn.example.test", 443, "vpn.example.test"
		if err := store.CreateObservation(t.Context(), s.db(), hidden); err != nil {
			t.Fatal(err)
		}
		run(t, s, `UPDATE bindings SET endpoints='[{"host":"vpn.example.test","port":443,"sni":""}]' WHERE id='2'`)
		ctx, user := inTeam(t.Context(), "a")
		for _, certificate := range []string{"0", "2"} {
			_, body, err := s.getCertificate(factCall(ctx, user, certificate))
			if err != nil {
				t.Fatal(err)
			}
			v := body.(certificateDetail)
			p := v.Places[0]
			if at := *stamp(first); p.Seen != seenStale || value(p.CheckedAt) != at || value(p.AttemptedAt) != at || p.Error != "" || p.ServedFingerprint != "0-1" || *v.Status != (statusView{levelGrey, "not_seen"}) {
				t.Errorf("%s, certificate %s: %q, checked %q, tried %q, %+v", name, certificate, p.Seen, value(p.CheckedAt), value(p.AttemptedAt), *v.Status)
			}
			for _, word := range []string{"hidden-error", "1-1", *stamp(second)} {
				if strings.Contains(store.JSONString(v), word) {
					t.Errorf("%s, certificate %s shows %q", name, certificate, word)
				}
			}
		}
	}
}

// What was checked before something else may have been put there proves nothing.
func TestAnEarlierCheckIsStale(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*Server, time.Time){
		"a restore": func(s *Server, at time.Time) {
			run(t, s, `INSERT INTO audit_log(ts_ms,actor,action,object_type,object_id,outcome,prev_hash,hash) VALUES(?,'system','backup.restored','system','restore','ok','','')`, store.Ms(at))
		},
		"a write without an outcome": func(s *Server, at time.Time) {
			run(t, s, `UPDATE deployments SET last_bind_ms=? WHERE id='new'`, store.Ms(at))
			run(t, s, `UPDATE deployment_bindings SET state=? WHERE deployment_id='new'`, store.BindWriting)
		},
		"a roll back without an outcome": func(s *Server, at time.Time) {
			run(t, s, `UPDATE deployments SET updated_ms=? WHERE id='new'`, store.Ms(at))
			run(t, s, `UPDATE deployment_bindings SET state=? WHERE deployment_id='new'`, store.BindRestoring)
		},
	} {
		s := delivered(t)
		is := func(step, seen string, status statusView) {
			t.Helper()
			if v, p := certificatesOf(t, s, t.Context(), everybody)["0"], placesUsing(t, s, "0")["0"]; p.Seen != seen || *v.Status != status {
				t.Errorf("%s, %s: %q, %+v", name, step, p.Seen, *v.Status)
			}
		}
		saw(t, s, "before", "new", "0", "vpn.example.test", "0-1", 5*time.Hour)
		is("checked", seenRight, statusView{levelGreen, "ok"})
		change(s, s.Service.Clock.Now().Add(-time.Hour))
		is("changed", seenStale, statusView{levelGrey, "not_seen"})
		saw(t, s, "after", "new", "0", "vpn.example.test", "0-1", time.Minute)
		is("checked again", seenRight, statusView{levelGreen, "ok"})
	}
}

// One certificate is used on two systems and one delivery failed. Only that
// system is red, and a system has a colour that needs a person exactly when its
// page has a row that says why.
func TestAFailedDeliveryIsRedOnlyWhereItFailed(t *testing.T) {
	t.Parallel()
	s := servedServer(t)
	run(t, s, `UPDATE bindings SET certificate_id='0',endpoints='[{"host":"b.example.test","port":443,"sni":""}]' WHERE id='1'`)
	run(t, s, `INSERT INTO deployments(id,version_id,consumer_id,certificate_id,job_id,stage,state,mode,created_ms,updated_ms) SELECT 'good','0-1','1','0',job_id,'verified','succeeded',mode,created_ms+1000,updated_ms FROM deployments WHERE id='0'`)
	saw(t, s, "good", "good", "1", "b.example.test", "0-1", time.Minute)
	raise(t, s, "consumer", "0", "deploy_failed:0", nil)
	bad, good := systemPage(t, s, "0"), systemPage(t, s, "1")
	if bad.Status != (statusView{levelRed, "failed"}) || len(bad.Incidents) != 1 || bad.Incidents[0].Cause.Code != cause.DeviceRefused {
		t.Errorf("where it failed: %+v, %d rows", bad.Status, len(bad.Incidents))
	}
	if good.Status != (statusView{levelGreen, "ok"}) || len(good.Incidents) != 0 {
		t.Errorf("where it worked: %+v, %d rows", good.Status, len(good.Incidents))
	}
	// A failed renewal has no system of its own: it is about both.
	raise(t, s, "certificate", "0", "issuance_failed", nil)
	raise(t, s, "connection_profile", "3", store.StatusCredentialRejected, nil)
	for id, v := range systemsOf(t, s, t.Context(), everybody) {
		n := len(systemPage(t, s, id).Incidents)
		if want := map[string]int{"0": 2, "1": 1, "3": 1}[id]; n != want || (v.Status.Code == "failed" || v.Status.Code == "act") != (n > 0) {
			t.Errorf("system %s: %+v, %d rows, want %d", id, v.Status, n, want)
		}
	}
}

// When it is not certain that two alerts have one repair, each has a row.
func TestDifferentCausesAreDifferentRows(t *testing.T) {
	t.Parallel()
	ids := func(s *Server) (out []string) {
		for _, row := range incidentsOf(t, s, t.Context(), everybody) {
			out = append(out, row.ID)
		}
		slices.Sort(out)
		return out
	}
	// Two refusals of one device.
	s := servedServer(t)
	run(t, s, `UPDATE consumers SET connection_profile_id='0' WHERE id IN ('0','1')`)
	run(t, s, `UPDATE deployments SET state='failed',failure_code='device_refused' WHERE certificate_id='1'`)
	raise(t, s, "consumer", "0", "deploy_failed:0", nil)
	raise(t, s, "consumer", "1", "deploy_failed:1", nil)
	if got := ids(s); !slices.Equal(got, []string{"consumer:0:0:failed", "consumer:1:1:failed"}) {
		t.Errorf("two refusals: %q", got)
	}
	// A renewal that did not happen beside a delivery that failed.
	s = servedServer(t)
	raise(t, s, "consumer", "0", "deploy_failed:0", nil)
	raise(t, s, "certificate", "0", "expiring", nil)
	if got := ids(s); len(got) != 2 {
		t.Errorf("a failed delivery explains a missing renewal: %q", got)
	}
	// An address without an answer and a window that opens too late, beside a
	// renewal that failed. What the failed renewal leads to stays with it.
	s = servedServer(t)
	for _, condition := range []string{"live_stale:0", "delivery_window_expiry:0", "live_expiring:0"} {
		raise(t, s, "consumer", "0", condition, nil)
	}
	raise(t, s, "certificate", "0", "issuance_failed", nil)
	raise(t, s, "certificate", "0", "expiring", nil)
	rows := incidentsOf(t, s, t.Context(), everybody)
	sizes := []int{}
	for _, row := range rows {
		sizes = append(sizes, len(row.Alerts))
	}
	if slices.Sort(sizes); !slices.Equal(sizes, []int{1, 1, 3}) {
		t.Errorf("alerts per row: %v, %q", sizes, ids(s))
	}
}
