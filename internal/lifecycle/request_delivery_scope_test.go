package lifecycle

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestRequestLinkFollowsOnlyAdmittedBinding(t *testing.T) {
	f := newInitFixture(t)
	ctx, q := t.Context(), f.db.SQL()
	f.s.Engine.Register(deploy.Kind, idleInitialization{})
	f.exec("UPDATE bindings SET first_delivery='hold' WHERE id='bind'")
	f.must(store.CreateBinding(ctx, q, store.Binding{ID: "second", ConsumerID: "cons", ConnectionProfileID: "conn", CertificateID: "cert", Kind: "other", FirstDelivery: store.FirstDeliveryAutomatic}))
	f.exec(`INSERT INTO request_links(request_id, certificate_id, consumer_id, connection_id, binding_id, version_id)
 VALUES('wait','cert','cons','conn','bind','ver_new'),('send','cert','cons','conn','second','ver_new')`)
	c, err := store.GetCertificate(ctx, q, "cert")
	f.must(err)
	v, err := store.GetVersion(ctx, q, "ver_new")
	f.must(err)
	pass, err := f.s.beginApprovalPass(ctx)
	f.must(err)
	f.must(f.s.deliverAll(ctx, pass, c, v))
	var held, sent, progress string
	f.must(q.QueryRowContext(ctx, "SELECT deployment_id,progress FROM request_progress WHERE request_id='wait'").Scan(&held, &progress))
	f.must(q.QueryRowContext(ctx, "SELECT deployment_id FROM request_progress WHERE request_id='send'").Scan(&sent))
	if held != "" || progress != "paired" || sent == "" {
		t.Fatalf("unrelated delivery assigned to request: held=%q, progress=%q, sent=%q", held, progress, sent)
	}
}

func TestBindingRollbackDoesNotSelectSiblingOnlyDelivery(t *testing.T) {
	f := switchFixture(t)
	ctx, q := t.Context(), f.db.SQL()
	f.must(store.CreateBinding(ctx, q, store.Binding{ID: "second", ConsumerID: "cons", ConnectionProfileID: "conn", CertificateID: "cert", Kind: "service", Params: map[string]string{"slot": "second"}}))
	for _, id := range []string{"bind", "second"} {
		b, err := store.GetBinding(ctx, q, id)
		f.must(err)
		f.must(store.CreateDeployment(ctx, q, store.Deployment{ID: "attempt-" + id, ConsumerID: "cons", CertificateID: "cert", VersionID: "original", JobID: id, Created: f.clk.Now(), ObjectName: "after", State: deploy.StateSucceeded}))
		f.must(store.CreateDeploymentBinding(ctx, q, store.DeploymentBinding{DeploymentID: "attempt-" + id, BindingID: id, Key: id, Kind: b.Kind, Params: b.Params, Previous: []string{"before"}, Replaces: "before", State: store.BindBound}))
	}
	for _, id := range []string{"bind", "second"} {
		d, _, err := f.s.rollbackTarget(ctx, "cons", "cert", id)
		f.must(err)
		if d.ID != "attempt-"+id {
			t.Fatalf("binding %s selected %s", id, d.ID)
		}
	}

	// The next plan included both places, but only changed the second.
	f.must(store.CreateDeployment(ctx, q, store.Deployment{ID: "mixed", ConsumerID: "cons", CertificateID: "cert", VersionID: "original", JobID: "mixed", Created: f.clk.Now(), ObjectName: "after", State: deploy.StateSucceeded}))
	for _, id := range []string{"bind", "second"} {
		b, err := store.GetBinding(ctx, q, id)
		f.must(err)
		previous := "before"
		if id == "bind" {
			previous = "after"
		}
		f.must(store.CreateDeploymentBinding(ctx, q, store.DeploymentBinding{DeploymentID: "mixed", BindingID: id, Key: id, Kind: b.Kind, Params: b.Params, Previous: []string{previous}, Replaces: previous, State: store.BindBound}))
	}
	for id, want := range map[string]string{"bind": "attempt-bind", "second": "mixed"} {
		d, _, err := f.s.rollbackTarget(ctx, "cons", "cert", id)
		f.must(err)
		if d.ID != want {
			t.Fatalf("binding %s selected %s, expected %s", id, d.ID, want)
		}
	}
}
