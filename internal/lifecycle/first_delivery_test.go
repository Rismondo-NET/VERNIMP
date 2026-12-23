package lifecycle

import (
	"errors"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestFirstDeliveryHoldSurvivesRestartAndApprovalRefusal(t *testing.T) {
	f := newInitFixture(t)
	ctx := t.Context()
	f.exec("UPDATE bindings SET first_delivery='hold' WHERE id='bind'")
	c, err := store.GetCertificate(ctx, f.db.SQL(), "cert")
	f.must(err)
	v, err := store.GetVersion(ctx, f.db.SQL(), "ver_new")
	f.must(err)
	schedule := func(s *Service) {
		t.Helper()
		pass, err := s.beginApprovalPass(ctx)
		f.must(err)
		f.must(s.deliverAll(ctx, pass, c, v))
		var n int
		f.must(s.DB.SQL().QueryRowContext(ctx, "SELECT count(*) FROM jobs").Scan(&n))
		if n != 0 {
			t.Fatal("automatic job created during hold")
		}
	}
	schedule(f.s)
	path := f.db.Path()
	f.must(f.db.Close())
	db, err := store.Open(ctx, path)
	f.must(err)
	defer db.Close()
	aud := audit.New(db, f.clk)
	s := &Service{DB: db, Clock: f.clk, Audit: aud, Adapters: f.s.Adapters, Engine: engine.New(db, f.clk, aud, nil), Approvals: &approval.Service{DB: db, Clock: f.clk, Audit: aud}}
	s.Engine.Register(deploy.Kind, idleInitialization{})
	schedule(s)
	schedule(s)
	// A refused or expired production approval must not unlock scheduling.
	_, err = db.SQL().ExecContext(ctx, "UPDATE consumers SET environment='production' WHERE id='cons'")
	f.must(err)
	deliver := func() (engine.Job, bool, error) {
		_, job, created, err := s.deliver(ctx, "admin", "manual", v, "cons", "", approval.ActionDeliver, nil)
		return job, created, err
	}
	var required *approval.RequiredError
	if _, _, err := deliver(); !errors.As(err, &required) {
		t.Fatalf("delivery without approval: %v", err)
	}
	b, err := store.GetBinding(ctx, db.SQL(), "bind")
	f.must(err)
	if b.FirstDelivery != store.FirstDeliveryHold {
		t.Fatal("refusal lifted the hold")
	}
	_, err = db.SQL().ExecContext(ctx, "UPDATE consumers SET environment='lab' WHERE id='cons'")
	f.must(err)
	schedule(s)
	job, created, err := deliver()
	f.must(err)
	if !created || job.State != engine.JobQueued || job.Params[deploy.ParamDeliveryTargets] != "bind" {
		t.Fatal("explicit delivery did not queue the held binding")
	}
	b, err = store.GetBinding(ctx, db.SQL(), "bind")
	f.must(err)
	if b.FirstDelivery != "" {
		t.Fatal("hold not released by delivery admission")
	}
	f.must(store.CreateBinding(ctx, db.SQL(), store.Binding{ID: "later", ConsumerID: "cons", ConnectionProfileID: "conn", CertificateID: "cert", Kind: "other", FirstDelivery: store.FirstDeliveryHold}))
	replay, created, err := deliver()
	f.must(err)
	b, err = store.GetBinding(ctx, db.SQL(), "later")
	f.must(err)
	if created || replay.ID != job.ID || b.FirstDelivery != store.FirstDeliveryHold {
		t.Fatal("replaying an old job released a new binding")
	}
}

func TestFirstDeliveryFreezesUnplannedManualJob(t *testing.T) {
	f := newInitFixture(t)
	ctx, s := t.Context(), f.s
	s.Engine.Register(deploy.Kind, idleInitialization{})
	c, err := store.GetCertificate(ctx, f.db.SQL(), "cert")
	f.must(err)
	v, err := store.GetVersion(ctx, f.db.SQL(), "ver_new")
	f.must(err)
	_, manual, _, err := s.deliver(ctx, "admin", "manual", v, "cons", "", approval.ActionDeliver, nil)
	f.must(err)
	f.must(store.CreateBinding(ctx, f.db.SQL(), store.Binding{ID: "later", ConsumerID: "cons", ConnectionProfileID: "conn", CertificateID: "cert", Kind: "other", FirstDelivery: store.FirstDeliveryAutomatic}))
	pass, err := s.beginApprovalPass(ctx)
	f.must(err)
	f.must(s.deliverAll(ctx, pass, c, v))
	added, err := s.Engine.JobByKey(ctx, firstDeliveryKey(v.ID, "cons", []string{"later"}, 0))
	f.must(err)
	queued, err := s.Engine.Job(ctx, manual.ID)
	f.must(err)
	if queued.Params[deploy.ParamDeliveryTargets] != "bind" || added.Params[deploy.ParamDeliveryTargets] != "later" {
		t.Fatal("a manual job can adopt a later first delivery before it has planned")
	}
}

func TestFirstDeliverySchedulesOnlyRequestedBindings(t *testing.T) {
	f := newInitFixture(t)
	ctx := t.Context()
	s := f.s
	s.Engine.Register(deploy.Kind, idleInitialization{})
	f.exec("UPDATE bindings SET first_delivery='hold' WHERE id='bind'")
	c, err := store.GetCertificate(ctx, f.db.SQL(), "cert")
	f.must(err)
	v, err := store.GetVersion(ctx, f.db.SQL(), "ver_new")
	f.must(err)
	for i, id := range []string{"one", "two"} {
		f.must(store.CreateBinding(ctx, f.db.SQL(), store.Binding{ID: id, ConsumerID: "cons", ConnectionProfileID: "conn", CertificateID: "cert", Kind: id, FirstDelivery: store.FirstDeliveryAutomatic}))
		for range 2 {
			pass, err := s.beginApprovalPass(ctx)
			f.must(err)
			f.must(s.deliverAll(ctx, pass, c, v))
		}
		deps, err := store.ListDeployments(ctx, f.db.SQL(), "cons")
		f.must(err)
		if len(deps) != i+1 {
			t.Fatalf("got %d jobs for %d requested bindings", len(deps), i+1)
		}
		key := "deploy:ver_new:cons"
		if i > 0 {
			key = firstDeliveryKey(v.ID, "cons", []string{id}, 0)
		}
		job, err := s.Engine.JobByKey(ctx, key)
		f.must(err)
		if job.State != engine.JobQueued || job.Params[deploy.ParamDeliveryTargets] != id {
			t.Fatal("scheduled delivery covered the wrong binding")
		}
		for name, want := range map[string]string{"bind": store.FirstDeliveryHold, id: ""} {
			b, err := store.GetBinding(ctx, f.db.SQL(), name)
			f.must(err)
			if b.FirstDelivery != want {
				t.Fatalf("binding %s first delivery = %q", name, b.FirstDelivery)
			}
		}
	}
}
