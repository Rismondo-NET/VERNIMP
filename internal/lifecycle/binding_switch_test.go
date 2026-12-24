package lifecycle

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func init() {
	registerActionRoles(map[string]authz.Action{"SwitchBinding": authz.Manage, "PreviewBindingSwitch": authz.Manage})
}

type switchAdapter struct {
	adapters.Adapter
	derived bool
}

func (switchAdapter) CheckBinding(adapters.Binding) error { return nil }
func (a switchAdapter) Manifest() adapters.Manifest {
	return adapters.Manifest{Type: "inittest", Capabilities: adapters.Capabilities{ReceivesPrivateKey: true, CanRollback: true}, BindingKinds: []adapters.BindingKind{{Kind: "service", EndpointFromTarget: a.derived}}}
}

func switchFixture(t *testing.T) *initFixture {
	t.Helper()
	f := newInitFixture(t)
	f.s.Adapters = adapters.NewRegistry(switchAdapter{})
	f.s.Deployer.Audit = f.s.Audit
	f.s.Deployer.Clock = f.clk
	f.s.Engine.Register(deploy.Kind, idleInitialization{})
	f.exec(`UPDATE bindings SET kind='service',params='{"slot":"first"}',endpoints=?`, store.JSONString([]store.Endpoint{{Host: "10.10.0.10", Port: 443, SNI: initDC}}))
	f.must(store.CreateCertificate(t.Context(), f.db.SQL(), store.Certificate{ID: "next", Name: "Replacement", CAProfileID: "ca", Names: []string{initDC}, KeyPolicy: "ecdsa-p256", Environment: store.EnvLab, Created: f.clk.Now()}))
	switchVersion(f, "next", "replacement", initDC)
	switchVersion(f, "cert", "original", initDC)
	return f
}

func switchVersion(f *initFixture, cert, id, name string) {
	f.t.Helper()
	now := f.clk.Now()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.must(err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{name}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	f.must(err)
	leaf, err := x509.ParseCertificate(der)
	f.must(err)
	f.must(store.CreateVersion(f.t.Context(), f.db.SQL(), store.Version{ID: id, CertificateID: cert, OrderID: "order_" + id, LeafPEM: string(pki.EncodeCertificatesPEM(leaf)), Fingerprint: pki.Fingerprint(leaf), KeySecretID: "key", Created: now, NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter}))
}

func switchGrant(f *initFixture, review BindingSwitchReview) approval.Approval {
	f.t.Helper()
	ctx := f.t.Context()
	_, need, err := f.s.WhatApproval(ctx, ApprovalQuestion{Action: approval.ActionPair, ConsumerID: "cons", CertificateID: review.CertificateID, BindingID: review.BindingID, VersionID: review.VersionID})
	f.must(err)
	if need.Required != "single_use" || need.Covered() || !slices.Contains(need.Named, approval.Ref{Type: "binding", ID: review.BindingID}) || !slices.Contains(need.Named, approval.Ref{Type: "version", ID: review.VersionID}) {
		f.t.Fatalf("unexpected pairing preview: %+v", need)
	}
	grant, err := f.s.Approvals.Create(ctx, "admin", approval.CreateInput{Kind: approval.SingleUse, Action: approval.ActionPair, Objects: need.Named})
	f.must(err)
	return grant
}

func TestBindingSwitchHistoryAndReverse(t *testing.T) {
	f := switchFixture(t)
	ctx, q, now := t.Context(), f.db.SQL(), f.clk.Now()
	admin := f.admin()
	f.must(store.CreateDeployment(ctx, q, store.Deployment{ID: "history", ConsumerID: "cons", CertificateID: "cert", VersionID: "original", State: deploy.StateSucceeded, Created: now, Updated: now}))
	f.must(store.CreateDeploymentBinding(ctx, q, store.DeploymentBinding{DeploymentID: "history", Key: "place", BindingID: "bind", Kind: "service", State: store.BindVerified}))
	review, err := admin.PreviewBindingSwitch(ctx, "cons", "bind", "next")
	f.must(err)
	for _, cert := range []string{"cert", "next"} {
		in := approval.CreateInput{Kind: approval.Standing, CertificateID: cert, Actions: []string{approval.ActionRenew}}
		if cert == "cert" {
			in.BindingIDs, in.Actions = []string{"bind"}, []string{approval.ActionRenew, approval.ActionDeliver}
		}
		_, err := f.s.Approvals.Create(ctx, "admin", in)
		f.must(err)
	}
	if _, err := admin.SwitchBinding(ctx, "cons", "bind", "next", review.ReviewToken); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale grant review: %v", err)
	}
	review, err = admin.PreviewBindingSwitch(ctx, "cons", "bind", "next")
	f.must(err)
	if review.Previous == nil || review.Destination == nil || review.Previous.ScopeChanged {
		t.Fatal("missing impact")
	}
	if _, err := admin.SwitchBinding(ctx, "cons", "bind", "next", review.ReviewToken); !errors.Is(err, approval.ErrRequired) {
		t.Fatalf("unapproved: %v", err)
	}
	grant := switchGrant(f, review)
	f.exec(`CREATE TRIGGER stop_switch BEFORE INSERT ON binding_switches BEGIN SELECT RAISE(ABORT,'test failure'); END`)
	if _, err := admin.SwitchBinding(ctx, "cons", "bind", "next", review.ReviewToken); err == nil {
		t.Fatal("failed write committed")
	}
	f.exec(`DROP TRIGGER stop_switch`)
	g, err := f.s.Approvals.Get(ctx, q, grant.ID)
	f.must(err)
	if g.State != approval.StateActive {
		t.Fatal("failed switch spent approval")
	}
	old, err := store.GetBinding(ctx, q, "bind")
	f.must(err)
	switched, err := admin.SwitchBinding(ctx, "cons", "bind", "next", review.ReviewToken)
	f.must(err)
	b, err := store.GetBinding(ctx, q, switched.BindingID)
	f.must(err)
	if b.ID == old.ID || b.CertificateID != "next" || b.Kind != old.Kind || b.Params["slot"] != "first" || !slices.Equal(b.Endpoints, old.Endpoints) {
		t.Fatal("place changed")
	}
	grants, err := f.s.Approvals.StandingFor(ctx, q, "cert")
	f.must(err)
	if len(grants) != 0 {
		t.Fatal("source scope still active")
	}
	grants, err = f.s.Approvals.StandingFor(ctx, q, "next")
	f.must(err)
	if len(grants) != 1 || len(grants[0].BindingIDs) != 0 {
		t.Fatal("new binding inherited delivery rights")
	}
	back, err := admin.PreviewBindingSwitch(ctx, "cons", b.ID, "cert")
	f.must(err)
	switchGrant(f, back)
	restored, err := admin.SwitchBinding(ctx, "cons", b.ID, "cert", back.ReviewToken)
	f.must(err)
	if restored.BindingID == old.ID || restored.CertificateID != "cert" {
		t.Fatal("reverse switch revived old identity")
	}
	places, err := store.ListDeploymentBindings(ctx, q, "history")
	f.must(err)
	if len(places) != 1 || places[0].BindingID != "bind" || places[0].State != store.BindVerified {
		t.Fatal("lost original delivery")
	}
	var jobs int
	f.must(q.QueryRowContext(ctx, "SELECT count(*) FROM jobs").Scan(&jobs))
	if jobs != 0 {
		t.Fatal("switch started a job")
	}
}

func TestBindingSwitchRejectsWithdrawalBeforeAndAfterPreview(t *testing.T) {
	for _, state := range []string{"unknown", "rejected", "not_sent", "revoked"} {
		t.Run(state, func(t *testing.T) {
			f := switchFixture(t)
			ctx, q := t.Context(), f.db.SQL()
			admin := f.admin()
			review, err := admin.PreviewBindingSwitch(ctx, "cons", "bind", "next")
			f.must(err)
			grant := switchGrant(f, review)
			f.exec(`INSERT INTO acme_revocations(version_id,fingerprint,reason,state,requested_ms) VALUES(?,?,0,?,0)`, review.VersionID, review.Fingerprint, state)
			if _, err := admin.PreviewBindingSwitch(ctx, "cons", "bind", "next"); !errors.Is(err, ErrConflict) {
				t.Fatalf("preview with withdrawal: %v", err)
			}
			if _, err := admin.SwitchBinding(ctx, "cons", "bind", "next", review.ReviewToken); !errors.Is(err, ErrConflict) {
				t.Fatalf("save with withdrawal: %v", err)
			}
			b, err := store.GetBinding(ctx, q, "bind")
			f.must(err)
			g, err := f.s.Approvals.Get(ctx, q, grant.ID)
			f.must(err)
			if b.CertificateID != "cert" || g.State != approval.StateActive {
				t.Fatal("withdrawal changed the pairing or consumed approval")
			}
		})
	}
}

func TestBindingSwitchRequiresReviewedDelivery(t *testing.T) {
	f := switchFixture(t)
	ctx, q := t.Context(), f.db.SQL()
	admin := f.admin()
	review, err := admin.PreviewBindingSwitch(ctx, "cons", "bind", "next")
	f.must(err)
	switchGrant(f, review)
	switched, err := admin.SwitchBinding(ctx, "cons", "bind", "next", review.ReviewToken)
	f.must(err)
	b, err := store.GetBinding(ctx, q, switched.BindingID)
	f.must(err)
	c, err := store.GetCertificate(ctx, q, "next")
	f.must(err)
	v, err := store.LatestVersion(ctx, q, c.ID)
	f.must(err)
	for range 2 {
		pass, err := f.s.beginApprovalPass(ctx)
		f.must(err)
		f.must(f.s.deliverAll(ctx, pass, c, v))
	}
	if _, _, _, err := admin.Redeploy(ctx, v.ID, "cons", "stale"); !errors.Is(err, ErrConflict) {
		t.Fatalf("unreviewed delivery: %v", err)
	}
	check := &RedeployReview{BindingSwitch: true, VersionID: v.ID, Bindings: []string{"stale"}}
	if _, _, _, err := admin.RedeployAcknowledged(ctx, v.ID, "cons", "stale", nil, check); !errors.Is(err, ErrConflict) {
		t.Fatalf("wrong destinations: %v", err)
	}
	deps, err := store.ListDeployments(ctx, q, "cons")
	f.must(err)
	if len(deps) != 0 {
		t.Fatal("unexpected automatic delivery")
	}
	check.Bindings = []string{deploy.BindingReview(b)}
	dep, job, created, err := admin.RedeployAcknowledged(ctx, v.ID, "cons", "reviewed", nil, check)
	f.must(err)
	if !created || dep.VersionID != v.ID || job.Params["reviewed_bindings"] == "" {
		t.Fatal("missing pinned delivery")
	}
	switches, err := store.BindingSwitches(ctx, q, "cons", "next")
	f.must(err)
	if len(switches) != 1 || switches[b.ID] {
		t.Fatal("delivery did not release hold")
	}
	if _, _, _, err := admin.RedeployAcknowledged(ctx, v.ID, "cons", "duplicate", nil, check); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate switch: %v", err)
	}

	// Stand in for a target reporting its pre-change selection during
	// planning. Exercise real rollback ownership, preview and submission.
	f.s.Engine.Register(deploy.KindRollback, idleInitialization{})
	f.exec("UPDATE jobs SET state='succeeded' WHERE id=?", job.ID)
	f.exec("UPDATE deployments SET state='succeeded',object_name='after' WHERE id=?", dep.ID)
	f.must(store.CreateDeploymentBinding(ctx, q, store.DeploymentBinding{DeploymentID: dep.ID, Key: "place", BindingID: b.ID, Kind: b.Kind, Params: b.Params, Previous: []string{"before"}, Replaces: "before", State: store.BindBound}))
	_, need, err := f.s.WhatApproval(ctx, ApprovalQuestion{Action: approval.ActionRollback, ConsumerID: "cons", BindingID: b.ID})
	f.must(err)
	if len(need.Places) != 1 || need.Places[0].Restores != "before" || need.Places[0].BindingID != b.ID {
		t.Fatal("rollback preview lost previous selection")
	}
	restoring, rollback, created, err := admin.Rollback(ctx, "cons", b.ID)
	f.must(err)
	if !created || restoring.ID != dep.ID || rollback.Kind != deploy.KindRollback || rollback.Params[deploy.ParamPlaces] != deploy.PlacesParam([]string{b.ID}) {
		t.Fatal("rollback must target the replacement delivery")
	}
}

func TestBindingSwitchRefusals(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*initFixture)
	}{
		{"expired", func(f *initFixture) { f.clk.Advance(2 * time.Hour) }},
		{"name mismatch", func(f *initFixture) { switchVersion(f, "next", "wrong", "elsewhere.example.test") }},
		{"target supplied name", func(f *initFixture) {
			f.s.Adapters = adapters.NewRegistry(switchAdapter{derived: true})
			f.exec("UPDATE bindings SET endpoints='[]'")
			ctx, q, now := f.t.Context(), f.db.SQL(), f.clk.Now()
			f.must(store.CreateDeployment(ctx, q, store.Deployment{ID: "last", ConsumerID: "cons", CertificateID: "cert", VersionID: "original", State: deploy.StateSucceeded, Created: now, Updated: now}))
			f.must(store.CreateDeploymentBinding(ctx, q, store.DeploymentBinding{DeploymentID: "last", Key: "place", BindingID: "bind", Kind: "service", State: store.BindBound, Endpoints: []store.Endpoint{{Host: "other.example.test", Port: 443}}}))
		}},
		{"missing key", func(f *initFixture) { f.exec(`UPDATE versions SET key_secret_id='' WHERE id='replacement'`) }},
		{"paused", func(f *initFixture) { f.exec(`UPDATE certificates SET paused=1 WHERE id='next'`) }},
		{"wrong environment", func(f *initFixture) { f.exec(`UPDATE certificates SET environment='staging' WHERE id='next'`) }},
		{"pending delivery", func(f *initFixture) {
			f.must(store.CreateDeployment(f.t.Context(), f.db.SQL(), store.Deployment{ID: "pending", ConsumerID: "cons", CertificateID: "next", VersionID: "replacement", Created: f.clk.Now(), Updated: f.clk.Now()}))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := switchFixture(t)
			tc.change(f)
			if _, err := f.admin().PreviewBindingSwitch(t.Context(), "cons", "bind", "next"); !errors.Is(err, ErrInvalid) && !errors.Is(err, ErrConflict) {
				t.Fatalf("expected refusal: %v", err)
			}
			if _, err := store.GetBinding(t.Context(), f.db.SQL(), "bind"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestBindingSwitchScopeAndStaleDestination(t *testing.T) {
	f := switchFixture(t)
	ctx := t.Context()
	admin := f.admin()
	for _, who := range []Acting{f.as("demoted", authz.Admin), f.as("admin", authz.Operator)} {
		if _, err := who.PreviewBindingSwitch(ctx, "cons", "bind", "next"); !errors.Is(err, authz.ErrRole) {
			t.Fatalf("account check: %v", err)
		}
	}
	if _, err := admin.PreviewBindingSwitch(approval.WithMCPToken(ctx, "synthetic", string(authz.Admin)), "cons", "bind", "next"); !errors.Is(err, authz.ErrRole) {
		t.Fatalf("MCP: %v", err)
	}
	review, err := admin.PreviewBindingSwitch(ctx, "cons", "bind", "next")
	f.must(err)
	switchGrant(f, review)
	f.must(store.SetBindingEndpoints(ctx, f.db.SQL(), "bind", []store.Endpoint{{Host: "10.10.0.10", Port: 8443, SNI: initDC}}))
	if _, err := admin.SwitchBinding(ctx, "cons", "bind", "next", review.ReviewToken); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale destination: %v", err)
	}
	fresh, err := admin.PreviewBindingSwitch(ctx, "cons", "bind", "next")
	f.must(err)
	if _, err := admin.SwitchBinding(ctx, "cons", "bind", "next", fresh.ReviewToken); !errors.Is(err, approval.ErrRequired) {
		t.Fatalf("old approval reused for changed endpoint: %v", err)
	}
}

func TestBindingSwitchProductionGrantsAndRestart(t *testing.T) {
	f := switchFixture(t)
	ctx, q := t.Context(), f.db.SQL()
	// Synthetic rows only. No handler executes a delivery step.
	f.exec("UPDATE certificates SET environment='production'")
	f.exec("UPDATE consumers SET environment='production'")
	f.exec("UPDATE connection_profiles SET environment='production'")
	f.exec("UPDATE ca_profiles SET environment='production'")
	f.exec("UPDATE worker_hosts SET environment='production'")
	admin := f.admin()
	oldPair := ApprovalQuestion{Action: approval.ActionPair, ConsumerID: "cons", CertificateID: "next", BindingKind: "service", BindingParams: map[string]string{"slot": "first"}}
	oldDelivery := ApprovalQuestion{Action: approval.ActionDeliver, ConsumerID: "cons", CertificateID: "next", VersionID: "replacement"}
	for _, question := range []ApprovalQuestion{oldPair, oldDelivery} {
		_, need, err := f.s.WhatApproval(ctx, question)
		f.must(err)
		if !need.Production {
			t.Fatal("missing production classification")
		}
		_, err = f.s.Approvals.Create(ctx, "admin", approval.CreateInput{Kind: approval.SingleUse, Action: question.Action, Objects: need.Named})
		f.must(err)
	}
	review, err := admin.PreviewBindingSwitch(ctx, "cons", "bind", "next")
	f.must(err)
	if _, err := admin.SwitchBinding(ctx, "cons", "bind", "next", review.ReviewToken); !errors.Is(err, approval.ErrRequired) {
		t.Fatalf("ordinary pair grant used for a switch: %v", err)
	}
	grant := switchGrant(f, review)
	switched, err := admin.SwitchBinding(ctx, "cons", "bind", "next", review.ReviewToken)
	f.must(err)
	spent, err := f.s.Approvals.Get(ctx, q, grant.ID)
	f.must(err)
	if spent.State != approval.StateUsed || spent.UsedBy != "binding:"+switched.BindingID {
		t.Fatal("pair grant not spent for the new binding")
	}
	b, err := store.GetBinding(ctx, q, switched.BindingID)
	f.must(err)
	check := &RedeployReview{BindingSwitch: true, VersionID: "replacement", Bindings: []string{deploy.BindingReview(b)}}
	if _, _, _, err := admin.RedeployAcknowledged(ctx, "replacement", "cons", "held", nil, check); !errors.Is(err, approval.ErrRequired) {
		t.Fatalf("old delivery grant used after switch: %v", err)
	}
	path := f.db.Path()
	f.must(f.db.Close())
	db, err := store.Open(ctx, path)
	f.must(err)
	defer db.Close()
	switches, err := store.BindingSwitches(ctx, db.SQL(), "cons", "next")
	f.must(err)
	if !switches[b.ID] {
		t.Fatal("hold did not survive refused delivery and restart")
	}
	var jobs int
	f.must(db.SQL().QueryRowContext(ctx, "SELECT count(*) FROM jobs").Scan(&jobs))
	if jobs != 0 {
		t.Fatal("refusal created a job")
	}
}

// The same certificate can be a version of another entry, for example after an
// import. A revocation or a leaked key there counts here as well.
func TestBindingSwitchRefusesALeafWithdrawnAtAnotherEntry(t *testing.T) {
	for name, withdraw := range map[string]func(*initFixture, store.Version){
		"revoked by a VERNIMP CA": func(f *initFixture, v store.Version) {
			f.exec(`PRAGMA foreign_keys=OFF`)
			f.exec(`INSERT INTO issuing_ca_revocations(version_id,reason_code,revoked_ms) VALUES('issued',1,0)`)
		},
		"key leaked": func(f *initFixture, v store.Version) {
			key, err := store.LeafKey(v.LeafPEM)
			f.must(err)
			f.must(store.MarkLeaked(f.t.Context(), f.db.SQL(), "third", key, "admin", f.clk.Now()))
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := switchFixture(t)
			ctx, q := t.Context(), f.db.SQL()
			next, err := store.LatestVersion(ctx, q, "next")
			f.must(err)
			f.must(store.CreateCertificate(ctx, q, store.Certificate{ID: "third", Name: "Issued here", CAProfileID: "ca", Names: []string{initDC}, KeyPolicy: "ecdsa-p256", Environment: store.EnvLab, Created: f.clk.Now()}))
			issued := next
			issued.ID, issued.CertificateID, issued.OrderID = "issued", "third", "order_issued"
			f.must(store.CreateVersion(ctx, q, issued))
			_, err = f.admin().PreviewBindingSwitch(ctx, "cons", "bind", "next")
			f.must(err)
			withdraw(f, next)
			if _, err := f.admin().PreviewBindingSwitch(ctx, "cons", "bind", "next"); !errors.Is(err, ErrConflict) {
				t.Errorf("the switch: %v", err)
			}
			for id, want := range map[string]bool{"replacement": true, "issued": true, "original": false} {
				if blocked, err := store.VersionDeliveryBlocked(ctx, q, id); err != nil || blocked != want {
					t.Errorf("version %s blocked: %v %v", id, blocked, err)
				}
			}
			if _, _, _, err := f.s.deliver(ctx, "admin", "again", next, "cons", deploy.ModeImport, approval.ActionImportOnly, nil); !errors.Is(err, ErrConflict) {
				t.Errorf("the delivery: %v", err)
			}
			// Only a leaked key may come back in a rollback.
			if blocked, err := store.FingerprintDeliveryBlocked(ctx, q, next.Fingerprint); err != nil || blocked != (name != "key leaked") {
				t.Errorf("a rollback blocked: %v %v", blocked, err)
			}
		})
	}
}
