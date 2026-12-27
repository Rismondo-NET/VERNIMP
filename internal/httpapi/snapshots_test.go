package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestSnapshotSelectsAttemptPlanAndObservationIndependently(t *testing.T) {
	s := historyServer(t, 8, 8)
	ctx, q, now := t.Context(), s.db(), s.Service.Clock.Now()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	exec := func(query string) { t.Helper(); _, err := q.ExecContext(ctx, query); must(err) }
	ep := []store.Endpoint{{Host: "listener.invalid", Port: 443}}
	must(store.SetBindingEndpoints(ctx, q, "0", ep))
	// Tied timestamps exercise recording order. An import can explain the alert,
	// but it must never replace a delivery as evidence of what the endpoint served.
	for _, id := range []string{"original", "sibling", "upload", "retired"} {
		d := store.Deployment{ID: id, ConsumerID: "0", CertificateID: "0", VersionID: "0-1", Created: now, JobID: id, State: "failed"}
		if id == "upload" {
			d.Mode = "import"
			d.FailureCode = cause.CredentialRejected
		}
		must(store.CreateDeployment(ctx, q, d))
		if id == "retired" {
			continue
		}
		binding := "0"
		if id == "sibling" {
			binding = "other"
		}
		must(store.CreateDeploymentBinding(ctx, q, store.DeploymentBinding{DeploymentID: id, BindingID: binding, Key: id, Kind: "sample", Endpoints: ep, State: store.BindBound}))
	}
	exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms)
 VALUES('retired','deploy','retired','deployment','retired','cancelled',0,0,0)`)
	exec(`INSERT INTO audit_log(ts_ms,actor,action,object_type,object_id,outcome,prev_hash,hash)
 VALUES(0,'admin','deployment.retired','deployment','retired','ok','','')`)
	for i, id := range []string{"old", "default", "failed", "rollback"} {
		probe := store.Observation{ID: id, DeploymentID: "original", BindingID: "0", Host: ep[0].Host, Port: 443, Checked: now.Add(-time.Duration(i) * time.Minute), ServedLeafFP: id}
		switch id {
		case "default":
			probe.SNI = ep[0].Host
		case "failed":
			probe.ServedLeafFP = ""
			probe.Error = "timeout"
		case "rollback":
			probe.Purpose = "rollback"
		}
		must(store.CreateObservation(ctx, q, probe))
	}
	c := historyCall(ctx)
	_, body, err := s.getConsumer(c)
	must(err)
	consumer := body.(consumerDetail)
	b := consumer.Bindings[0]
	if b.Deployment == nil || b.Deployment.ID != "upload" || consumer.AttentionCause == nil || consumer.AttentionCause.Code != cause.CredentialRejected {
		t.Fatal("newest active attempt or alert cause lost")
	}
	if len(b.Endpoints) != 1 || b.Endpoints[0].Error != "timeout" || b.Endpoints[0].ServedFingerprint != nil {
		t.Fatal("newer sibling, import or clock change hid the failed listener check")
	}
	serving, err := s.alertEvidence(ctx, store.Alert{ObjectID: "0", Condition: "not_serving:0"})
	must(err)
	if serving == nil || serving.deployment.ID != "sibling" {
		t.Fatal("live alert did not select the newest non-import")
	}
	_, body, err = s.getCertificate(c)
	must(err)
	history := body.(certificateDetail).Deployments
	if len(history) != 4 || !history[0].Retired || history[3].ID != "original" || history[3].VersionNumber != 2 {
		t.Fatal("certificate history lost retired attempts, order or version numbers")
	}
	first := history[3]
	if len(first.Endpoints) != 1 || first.Endpoints[0].Error != "timeout" || len(first.RollbackEndpoints) != 1 || first.RollbackEndpoints[0].ServedFingerprint == nil || *first.RollbackEndpoints[0].ServedFingerprint != "rollback" {
		t.Fatal("batched evidence mixed recording order or probe purposes")
	}
	c.r.SetPathValue("id", "original")
	_, body, err = s.getDeployment(c)
	must(err)
	data, err := json.Marshal(body)
	must(err)
	var detail struct{ Observations []observationView }
	must(json.Unmarshal(data, &detail))
	if len(detail.Observations) != 4 || detail.Observations[0].ServedLeaf != "old" {
		t.Fatal("explicit delivery detail omitted earlier observations")
	}
}

type mixedAlertAdapter struct{ planAdapter }

func (a mixedAlertAdapter) Manifest() adapters.Manifest {
	m := a.planAdapter.Manifest()
	m.BindingKinds = append(m.BindingKinds, adapters.BindingKind{Kind: "signing", ReadBackOnly: true})
	return m
}

func TestSnapshotAlertsApplyCurrentProbePolicy(t *testing.T) {
	s := historyServer(t, 8, 8)
	s.Service.Adapters = adapters.NewRegistry(mixedAlertAdapter{})
	ctx, q := t.Context(), s.db()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(store.CreateBinding(ctx, q, store.Binding{ID: "sign", ConsumerID: "0", CertificateID: "0", ConnectionProfileID: "0", Kind: "signing"}))
	must(store.CreateDeployment(ctx, q, store.Deployment{ID: "legacy", ConsumerID: "0", CertificateID: "0", VersionID: "0-1", State: "rolled_back", FailureCode: cause.ServedOtherCertificate, Created: s.Service.Clock.Now()}))
	for _, p := range []struct{ id, kind, key, host string }{
		{"sign", "signing", "first", "unrelated.invalid"},
		{"0", "sample", "second", "listener.invalid"},
	} {
		must(store.CreateDeploymentBinding(ctx, q, store.DeploymentBinding{DeploymentID: "legacy", BindingID: p.id, Kind: p.kind, Key: p.key,
			Endpoints: []store.Endpoint{{Host: p.host, Port: 443}}, ReplacesFingerprint: "old", State: store.BindRestored}))
		must(store.CreateObservation(ctx, q, store.Observation{ID: p.id, DeploymentID: "legacy", BindingID: p.id, Host: p.host, Port: 443, ServedLeafFP: "other", Expected: "wanted", Checked: s.Service.Clock.Now()}))
	}
	team := authz.WithReadScope(ctx, authz.Scope{Global: authz.Scoped, Teams: []store.TeamGrant{{TeamID: "a", Access: authz.TeamRead}}})
	for _, reader := range []context.Context{ctx, team} {
		cv, severity, _, err := s.describeAlert(reader, store.Alert{ObjectType: "consumer", ObjectID: "0", Condition: "deploy_failed:0", State: "open"}, lifecycle.Schedules(ctx, s.db()))
		must(err)
		if severity != "error" || cv.Severity != "error" {
			t.Errorf("unconfirmed restoration was downgraded: %+v", cv)
		}
		cv, _, _, err = s.describeAlert(reader, store.Alert{ObjectType: "consumer", ObjectID: "0", Condition: "not_serving:0", State: "closed"}, lifecycle.Schedules(ctx, s.db()))
		must(err)
		if cv.Evidence["endpoint"] != "listener.invalid:443" || len(cv.Evidence["endpoints"].([]map[string]any)) != 1 {
			t.Errorf("obsolete listener entered the alert: %+v", cv)
		}
	}
}

// Somebody with team access only opens no settings page. Their alert leads to
// the certificate and says who can do the rest.
func TestAlertOfATeamLeadsToAPageItCanOpen(t *testing.T) {
	s := historyServer(t, 8, 8)
	ctx := t.Context()
	team := authz.WithReadScope(ctx, authz.Scope{Global: authz.Scoped, Teams: []store.TeamGrant{{TeamID: "a", Access: authz.TeamRead}}})
	for _, a := range []store.Alert{
		{ObjectType: "certificate", ObjectID: "0", Condition: cause.IssuanceFailed, State: "open", RenewalEvidence: map[string]any{
			"profileCause": cause.DNSProviderUnreachable, "profileEvidence": map[string]any{"dnsProfileId": "dns", "dnsProfile": "Example zone"}}},
		{ObjectType: "certificate", ObjectID: "0", Condition: cause.NameUnreachable, State: "open"},
	} {
		_, _, all, err := s.describeAlert(ctx, a, lifecycle.Schedules(ctx, s.db()))
		if err != nil || !strings.HasPrefix(all.Page, "settings/dns") {
			t.Fatalf("%s: %+v, %v", a.Condition, all, err)
		}
		cv, _, own, err := s.describeAlert(team, a, lifecycle.Schedules(ctx, s.db()))
		if err != nil || own.Page != "certificates/0" || own.PageName != "certificate" || !strings.HasPrefix(own.NextStep, "Ask an administrator") {
			t.Errorf("%s: %+v, %v", a.Condition, own, err)
		}
		if strings.HasPrefix(cv.Page, "settings/") {
			t.Errorf("%s: the cause leads to %s", a.Condition, cv.Page)
		}
	}
}

// An alert names the host of a service only to a team that may use its connection.
func TestAlertHostFollowsTheConnection(t *testing.T) {
	s := historyServer(t, 8, 8)
	ctx := t.Context()
	addHistory(t, s, 8, 8, 8)
	exec := func(query string) {
		if _, err := s.db().ExecContext(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	exec(`DELETE FROM team_connection_profiles`)
	exec(`UPDATE deployment_bindings SET state='bound'`)
	exec(`INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr,connection_id) VALUES('wrk_1','host01.example.test','192.0.2.1','lab','fp','active',1,x'','0')`)
	team := authz.WithReadScope(ctx, authz.Scope{Global: authz.Scoped, Teams: []store.TeamGrant{{TeamID: "a", Access: authz.TeamRead}}})
	want := func(reader context.Context, id, name string) {
		t.Helper()
		a := store.Alert{ObjectType: "consumer", ObjectID: "0", Condition: "deploy_failed:0", State: "open"}
		deliveries, err := s.alertDeliveries(reader, []store.Alert{a}, lifecycle.Schedules(ctx, s.db()))
		if err != nil {
			t.Fatal(err)
		}
		place, err := s.alertPlace(reader, a, deliveries[0])
		if err != nil {
			t.Fatal(err)
		}
		if place == nil || place.DeliveryID == "" || place.Kind == "" || place.HostID != id || place.Hostname != name {
			t.Fatalf("place %+v, want host %q %q", place, id, name)
		}
	}
	want(ctx, "wrk_1", "host01.example.test")
	want(team, "", "")
	exec(`INSERT INTO team_connection_profiles(team_id,connection_profile_id) VALUES('a','0')`)
	want(team, "wrk_1", "host01.example.test")
}

func TestSnapshotScopeAndFailures(t *testing.T) {
	s := historyServer(t, 8, 8)
	ctx := t.Context()
	addHistory(t, s, 8, 8, 16)
	limited := authz.WithReadScope(ctx, authz.Scope{Global: authz.Scoped, Teams: []store.TeamGrant{{TeamID: "a", Access: authz.TeamRead}}})
	for _, pair := range []struct{ id, consumer, cert string }{{"hidden-cert", "0", "1"}, {"hidden-consumer", "1", "0"}} {
		err := store.CreateDeployment(ctx, s.db(), store.Deployment{ID: pair.id, ConsumerID: pair.consumer, CertificateID: pair.cert, VersionID: pair.cert + "-1", FailureCode: cause.CredentialRejected, Created: s.Service.Clock.Now()})
		if err != nil {
			t.Fatal(err)
		}
		c := historyCall(limited)
		c.r.SetPathValue("id", pair.id)
		if _, body, err := s.getDeployment(c); body != nil || !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("hidden delivery returned %v", err)
		}
		ev, err := s.alertEvidence(limited, store.Alert{ObjectID: pair.consumer, Condition: "deploy_failed:" + pair.cert})
		if err != nil || ev != nil {
			t.Fatalf("hidden evidence returned %v", err)
		}
	}
	_, body, err := s.listDeployments(historyCall(limited))
	if err != nil {
		t.Fatal(err)
	}
	if list := body.(map[string]any)["deployments"].([]deploymentView); len(list) != 8 {
		t.Fatalf("wrong visible delivery count %d", len(list))
	}
	_, body, err = s.getCertificate(historyCall(limited))
	if err != nil {
		t.Fatal(err)
	}
	if list := body.(certificateDetail).Deployments; len(list) != 2 || list[0].ID != "d8" {
		t.Fatal("wrong visible certificate history")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	for _, read := range []func(*call) (int, any, error){s.listAlerts, s.listConsumers, s.getConsumer, s.getCertificate, s.getDeployment, s.listDeployments} {
		if _, body, err := read(historyCall(cancelled)); body != nil || !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled request returned data or wrong error: %v", err)
		}
	}
	// A failed plan read must not silently return an incomplete delivery.
	if _, err := s.db().ExecContext(ctx, `ALTER TABLE deployment_bindings RENAME TO unavailable_plans`); err != nil {
		t.Fatal(err)
	}
	for _, read := range []func(*call) (int, any, error){s.listAlerts, s.listConsumers, s.listDeployments} {
		if _, body, err := read(historyCall(ctx)); body != nil || err == nil {
			t.Fatal("missing plans returned partial data")
		}
	}
}

func TestSnapshotHistoryBatchBoundaryAndRemovedIdentity(t *testing.T) {
	s := historyServer(t, 8, 8)
	ctx := t.Context()
	addHistory(t, s, 8, 8, 264)
	_, body, err := s.listDeployments(historyCall(ctx))
	if err != nil {
		t.Fatal(err)
	}
	history := body.(map[string]any)["deployments"].([]deploymentView)
	if len(history) != 264 || history[255].ID != "d8" || history[256].ID != "d7" || len(history[256].Bindings) != 1 || history[256].Bindings[0].BindingID != "7" {
		t.Fatal("delivery order or binding lost across batches")
	}
	// Historical identities have no live connection and retain their old name.
	if _, err := s.db().ExecContext(ctx, `UPDATE consumers SET removed_name=name,name='removed:'||id,paused=1,connection_profile_id=NULL WHERE id='0'`); err != nil {
		t.Fatal(err)
	}
	_, body, err = s.getCertificate(historyCall(ctx))
	if err != nil {
		t.Fatal(err)
	}
	d := body.(certificateDetail).Deployments[0]
	if !d.ConsumerRemoved || d.ConsumerName != "0" {
		t.Fatal("removed consumer missing from certificate history")
	}
	c := historyCall(ctx)
	c.r.SetPathValue("id", "d0")
	if _, _, err := s.getDeployment(c); err != nil {
		t.Fatal(err)
	}
}

func TestSnapshotBindingQueryPlan(t *testing.T) {
	s := historyServer(t, 8, 8)
	rows, err := s.db().QueryContext(t.Context(), `EXPLAIN QUERY PLAN SELECT (`+store.LatestBindingPlanSQL+`) FROM bindings b WHERE b.id=?`, "import", "0")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan []string
	for rows.Next() {
		var id, parent, unused int
		var line string
		if err := rows.Scan(&id, &parent, &unused, &line); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, line)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	t.Log(plan)
	if !strings.Contains(strings.Join(plan, "\n"), "deployments_by_certificate_consumer") {
		t.Fatal("per-binding lookup missed the pairing index")
	}
}

func TestConsumerKeepsDeliveryForEachBinding(t *testing.T) {
	s := historyServer(t, 8, 8)
	ctx, q, now := t.Context(), s.db(), s.Service.Clock.Now()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(store.CreateBinding(ctx, q, store.Binding{ID: "second", ConsumerID: "0", ConnectionProfileID: "0", CertificateID: "0", Kind: "other"}))
	for _, id := range []string{"0", "second"} {
		must(store.CreateDeployment(ctx, q, store.Deployment{ID: "attempt-" + id, ConsumerID: "0", CertificateID: "0", VersionID: "0-1", Created: now, State: "failed"}))
		must(store.CreateDeploymentBinding(ctx, q, store.DeploymentBinding{DeploymentID: "attempt-" + id, BindingID: id, Key: id, Kind: "sample", State: store.BindBound}))
	}
	_, body, err := s.getConsumer(historyCall(ctx))
	must(err)
	rows := body.(consumerDetail).Bindings
	if len(rows) != 2 {
		t.Fatalf("got %d bindings", len(rows))
	}
	for _, b := range rows {
		if b.Deployment == nil || b.Deployment.ID != "attempt-"+b.ID {
			t.Fatalf("binding %s shows a sibling attempt", b.ID)
		}
	}
}

func TestOpenAlertRetainsEarlierServiceAfterPartialDelivery(t *testing.T) {
	s := historyServer(t, 8, 8)
	s.Service.Adapters = adapters.NewRegistry(mixedAlertAdapter{})
	ctx, q := t.Context(), s.db()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"sign", "second"} {
		must(store.CreateBinding(ctx, q, store.Binding{ID: id, ConsumerID: "0", ConnectionProfileID: "0", CertificateID: "0", Kind: id}))
	}
	for _, id := range []string{"one", "two"} {
		must(store.CreateDeployment(ctx, q, store.Deployment{ID: id, ConsumerID: "0", CertificateID: "0", VersionID: "0-1", State: "bound", Created: s.Service.Clock.Now()}))
		bindings := []string{"0", "sign", "second"}
		if id == "two" {
			bindings = []string{"second"}
		}
		for _, b := range bindings {
			host, kind, fp := b+".invalid", "sample", "other"
			if b == "sign" {
				kind = "signing"
			}
			if id == "two" {
				fp = "wanted"
			}
			must(store.CreateDeploymentBinding(ctx, q, store.DeploymentBinding{DeploymentID: id, BindingID: b, Kind: kind, Key: b, Endpoints: []store.Endpoint{{Host: host, Port: 443}}, State: store.BindBound}))
			must(store.CreateObservation(ctx, q, store.Observation{ID: id + b, DeploymentID: id, BindingID: b, Host: host, Port: 443, ServedLeafFP: fp, Expected: "wanted", FingerprintMatch: fp == "wanted", Checked: s.Service.Clock.Now()}))
		}
	}
	team := authz.WithReadScope(ctx, authz.Scope{Global: authz.Scoped, Teams: []store.TeamGrant{{TeamID: "a", Access: authz.TeamRead}}})
	for _, reader := range []context.Context{ctx, team} {
		cv, _, _, err := s.describeAlert(reader, store.Alert{ObjectType: "consumer", ObjectID: "0", Condition: "not_serving:0", State: "open"}, lifecycle.Schedules(ctx, s.db()))
		must(err)
		if cv == nil || cv.Evidence["endpoint"] != "0.invalid:443" || len(cv.Evidence["endpoints"].([]map[string]any)) != 1 {
			t.Fatalf("expected only the first service mismatch, got %+v", cv)
		}
	}
}

func TestOpenFailureSurvivesSiblingCompletion(t *testing.T) {
	s := historyServer(t, 8, 8)
	ctx, q, now := t.Context(), s.db(), s.Service.Clock.Now()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(store.CreateBinding(ctx, q, store.Binding{ID: "second", ConsumerID: "0", ConnectionProfileID: "0", CertificateID: "0", Kind: "other"}))
	must(store.CreateDeployment(ctx, q, store.Deployment{ID: "early", ConsumerID: "0", CertificateID: "0", VersionID: "0-1", Created: now, Updated: now, State: "failed", JobID: "failed-early", LastError: "before plan"}))
	_, err := q.ExecContext(ctx, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,params,next_run_ms,created_ms,updated_ms)
	VALUES('failed-early','deploy','failed-early','deployment','early','failed',json_object('delivery_targets','0'),0,0,0)`)
	must(err)
	for _, id := range []string{"second", "0"} {
		must(store.CreateDeployment(ctx, q, store.Deployment{ID: "complete-" + id, ConsumerID: "0", CertificateID: "0", VersionID: "0-1", Created: now, State: "succeeded"}))
		must(store.CreateDeploymentBinding(ctx, q, store.DeploymentBinding{DeploymentID: "complete-" + id, BindingID: id, Key: id, Kind: "sample", State: store.BindBound}))
		msg, open, err := store.LatestUnresolvedDeliveryFailure(ctx, q, "0", "0")
		must(err)
		if id == "second" {
			if !open || msg != "before plan" {
				t.Fatal("unrelated delivery cleared the first failure")
			}
			ev, err := s.alertEvidence(ctx, store.Alert{ObjectID: "0", Condition: "deploy_failed:0", State: "open"})
			must(err)
			if ev == nil || ev.deployment.ID != "early" {
				t.Fatal("alert shows the sibling deployment")
			}
			_, err = q.ExecContext(ctx, "UPDATE deployments SET state='rolled_back',failure_code=? WHERE id='complete-second'", cause.RolledBackByAdmin)
			must(err)
			_, err = q.ExecContext(ctx, `UPDATE deployment_bindings SET state=?,replaces_fp='previous',endpoints='[{"host":"listener.invalid","port":443}]' WHERE deployment_id='complete-second'`, store.BindRestored)
			must(err)
			ev, err = s.alertEvidence(ctx, store.Alert{ObjectID: "0", Condition: "deploy_failed:0", State: "open"})
			must(err)
			if ev == nil || ev.deployment.ID != "early" {
				t.Fatal("confirmed rollback of a sibling hid the first failure")
			}
		} else if open {
			t.Fatal("failure remained after its own successful delivery")
		}
	}
}
