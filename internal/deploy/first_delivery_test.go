package deploy

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestFirstDeliveryAlertsAcrossPlans(t *testing.T) {
	w := newInitWorld(t)
	ctx, q := w.ctx, w.db.SQL()
	w.must(store.CreateBinding(ctx, q, store.Binding{ID: "peer", Kind: synthKind, ConsumerID: "cons", ConnectionProfileID: "conn",
		CertificateID: "cert", Params: map[string]string{"name": "peer"}}))
	add := func(id, binding string, match bool) {
		t.Helper()
		w.must(store.CreateDeployment(ctx, q, store.Deployment{ID: id, ConsumerID: "cons", CertificateID: "cert", VersionID: "ver_target",
			State: StateSucceeded, Stage: "bound", Created: w.clk.Now()}))
		ep := store.Endpoint{Host: binding + ".test", Port: 443}
		w.must(store.CreateDeploymentBinding(ctx, q, store.DeploymentBinding{DeploymentID: id, BindingID: binding, Key: binding,
			Kind: synthKind, State: store.BindBound, Endpoints: []store.Endpoint{ep}}))
		served := w.fp["other"]
		if match {
			served = w.fp["target"]
		}
		w.must(store.CreateObservation(ctx, q, store.Observation{ID: id, DeploymentID: id, BindingID: binding, Host: ep.Host, Port: ep.Port,
			Checked: w.clk.Now(), Purpose: "deploy", Expected: w.fp["target"], ServedLeafFP: served, FingerprintMatch: match, NameMatch: true, ChainResult: "trusted"}))
	}
	check := func(wantOpen bool, count int) {
		t.Helper()
		alerts, err := store.ListAlertsByState(ctx, q, "open")
		w.must(err)
		places, err := CurrentAlertPlaces(ctx, q, "cons", "cert")
		w.must(err)
		if len(places) != count || wantOpen && (len(alerts) != 1 || alerts[0].Condition != ConditionNotServing+"cert") || !wantOpen && len(alerts) != 0 {
			t.Fatalf("want open=%v, places=%d, got %+v and %d places", wantOpen, count, alerts, len(places))
		}
	}
	add("a", "bind", false)
	w.must(w.d.SettleAlerts(ctx, "a", true))
	check(true, 1)
	add("b", "peer", true)
	w.must(w.d.settleDelivery(ctx, "b", false, true))
	check(true, 2)
	_, err := q.ExecContext(ctx, "UPDATE deployments SET state='rolled_back' WHERE id='b'")
	w.must(err)
	w.must(w.d.settleDelivery(ctx, "b", false, true))
	check(true, 1)
	// Rolling back a second failing service must leave only the first
	// service in the open message, without counting another observation.
	before, err := store.ListAlertsByState(ctx, q, "open")
	w.must(err)
	add("c", "peer", false)
	w.must(w.d.SettleAlerts(ctx, "c", true))
	check(true, 2)
	_, err = q.ExecContext(ctx, "UPDATE deployments SET state='rolled_back' WHERE id='c'")
	w.must(err)
	w.must(w.d.settleDelivery(ctx, "c", false, true))
	check(true, 1)
	after, err := store.ListAlertsByState(ctx, q, "open")
	w.must(err)
	if after[0].Message != before[0].Message || after[0].Occurrences != before[0].Occurrences+1 {
		t.Fatalf("rollback left stale service or counted an extra check: before %+v, after %+v", before, after)
	}
	// A replacement covers the first binding. Neither a late probe on the
	// previous plan nor the rollback may resurrect the superseded reading.
	add("replacement", "bind", true)
	_, err = q.ExecContext(ctx, "UPDATE deployment_bindings SET superseded_by='replacement' WHERE deployment_id='a'")
	w.must(err)
	w.must(w.d.SettleAlerts(ctx, "replacement", true))
	w.must(w.d.SettleAlerts(ctx, "a", true))
	w.must(w.d.SettleAlerts(ctx, "b", true))
	check(false, 1)
}

func TestFirstDeliveryPlanExcludesLatePairingsButPreviewIncludesThem(t *testing.T) {
	w := newInitWorld(t)
	s := subject{consumer: store.Consumer{ID: "cons"}, cert: store.Certificate{ID: "cert"}, adapter: synthAdapter{w.place}}
	for _, state := range []string{store.FirstDeliveryHold, store.FirstDeliveryAutomatic} {
		w.must(store.CreateBinding(w.ctx, w.db.SQL(), store.Binding{ID: state, Kind: synthKind, ConsumerID: "cons", ConnectionProfileID: "conn", CertificateID: "cert", Params: map[string]string{"name": state}, FirstDelivery: state}))
	}
	// The job may have been queued before a held sibling existed, or
	// restored from an older database without pinned targets.
	for _, targets := range []string{"", "bind"} {
		got, wanted, err := w.d.pairing(w.ctx, s, "", targets, false)
		w.must(err)
		if len(got) != 1 || got[0].ID != "bind" || len(wanted) != 1 || wanted[0].Params["name"] != synthName {
			t.Fatal("unadmitted target entered the adapter plan")
		}
	}
	if _, _, err := w.d.pairing(w.ctx, s, "", "hold", false); err == nil {
		t.Fatal("pinned target overrode the hold")
	}
	all, wanted, err := w.d.pairing(w.ctx, s, "", "", true)
	w.must(err)
	if len(all) != 3 || len(wanted) != 3 {
		t.Fatal("preview hid a destination")
	}
	_, err = w.db.SQL().ExecContext(w.ctx, "UPDATE bindings SET first_delivery='hold' WHERE id='bind'")
	w.must(err)
	if _, _, err := w.d.pairing(w.ctx, s, "", "", false); err == nil {
		t.Fatal("empty plan could reach import")
	}
}
