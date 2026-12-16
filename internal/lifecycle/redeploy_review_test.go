package lifecycle

import (
	"errors"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestReviewedRedeployPinsScopeAndRejectsSecondSubmission(t *testing.T) {
	t.Parallel()
	r := newConsumerRemoval(t)
	ctx, q, at := t.Context(), r.db.SQL(), r.clk.Now()
	r.s.Engine = engine.New(r.db, r.clk, r.s.Audit, nil)
	r.s.Approvals = &approval.Service{DB: r.db, Clock: r.clk, Audit: r.s.Audit}
	r.must(store.CreateCAProfile(ctx, q, store.CAProfile{ID: "ca", Name: "ca", Environment: store.EnvLab, Created: at}))
	r.must(store.CreateCertificate(ctx, q, store.Certificate{ID: "cert", Name: "cert", CAProfileID: "ca", Names: []string{"device.test"}, KeyPolicy: "ecdsa-p256", Environment: store.EnvLab, Created: at}))
	for _, id := range []string{"old", "new"} {
		r.must(store.CreateVersion(ctx, q, store.Version{ID: id, CertificateID: "cert", OrderID: id, Fingerprint: id, Created: at, NotBefore: at, NotAfter: at.Add(time.Hour)}))
	}
	for _, id := range []string{"one", "two"} {
		r.must(store.CreateBinding(ctx, q, store.Binding{ID: id, ConsumerID: "cns", ConnectionProfileID: "connection", CertificateID: "cert", Kind: id, Created: at}))
	}
	r.must(store.CreateDeployment(ctx, q, store.Deployment{ID: "before", CertificateID: "cert", ConsumerID: "cns", VersionID: "old", State: deploy.StateSucceeded, Created: at, Updated: at}))
	bindings, err := store.ListBindings(ctx, q, "cns", "cert")
	r.must(err)
	a, b := deploy.BindingReview(bindings[0]), deploy.BindingReview(bindings[1])
	review := RedeployReview{VersionID: "new", PreviousDeploymentID: "before", Bindings: []string{b, a}}
	send := func(key string, check RedeployReview) (store.Deployment, engine.Job, bool, error) {
		return r.as(authz.Operator).RedeployAcknowledged(ctx, "new", "cns", key, nil, &check)
	}
	for _, stale := range []RedeployReview{
		{VersionID: "old", PreviousDeploymentID: "before", Bindings: review.Bindings},
		{VersionID: "new", PreviousDeploymentID: "different", Bindings: review.Bindings},
		{VersionID: "new", PreviousDeploymentID: "before", Bindings: []string{a}},
		{VersionID: "new", PreviousDeploymentID: "before", Bindings: []string{a, a}},
	} {
		if _, _, _, err := send("first", stale); !errors.Is(err, ErrConflict) {
			t.Fatalf("stale review: %v", err)
		}
	}
	d, j, created, err := send("first", review)
	r.must(err)
	if !created || j.Kind != deploy.Kind || d.VersionID != "new" || d.JobID != j.ID || j.Params["reviewed_bindings"] == "" {
		t.Fatal("missing reviewed deployment job")
	}
	repeat, job, created, err := send("first", review)
	r.must(err)
	if created || repeat.ID != d.ID || job.ID != j.ID {
		t.Fatal("duplicate job for a replay")
	}
	if _, _, _, err := send("second", review); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale second tab: %v", err)
	}
	all, err := store.ListDeployments(ctx, q, "cns")
	r.must(err)
	if len(all) != 2 {
		t.Fatalf("expected original and one new delivery, got %d", len(all))
	}
}
