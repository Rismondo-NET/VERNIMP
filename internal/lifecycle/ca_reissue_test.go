package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/reports"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func init() {
	registerActionRoles(map[string]authz.Action{"ReviewCAReissue": authz.Manage, "CheckCAReissue": authz.Manage,
		"StartCAReissue": authz.Manage, "SetCAReissueState": authz.Manage, "RetryCAReissue": authz.Manage, "CAReissue": authz.Manage,
		"CAReissues": authz.Read, "CAReissueByID": authz.Read})
}

type reissueFixture struct{ *initFixture }

// caReissue has the CAs "ca" and "next" and count lab certificates c0, c1, …
// from "ca" that are due in months.
func caReissue(t *testing.T, count int) reissueFixture {
	t.Helper()
	f := reissueFixture{defaultFixture(t)}
	ctx, q, now := t.Context(), f.db.SQL(), f.clk.Now()
	f.s.Issuer.DNS = dnsprovider.NewRegistry()
	f.s.Engine.Register(acme.Kind, f.s.Issuer)
	f.exec(`DELETE FROM bindings`)
	f.exec(`DELETE FROM certificates`)
	f.must(store.CreateCAProfile(ctx, q, store.CAProfile{ID: "next", Name: "Next CA", Environment: store.EnvLab, Created: now}))
	f.must(store.CreateDNSProfile(ctx, q, store.DNSProfile{ID: "dns", Name: "Lab DNS", Environment: store.EnvLab, Zones: []string{"lab.example.test"}, Created: now}))
	for n := range count {
		f.certificate(store.Certificate{ID: fmt.Sprintf("c%d", n)})
	}
	return f
}

func (f reissueFixture) certificate(c store.Certificate) {
	f.t.Helper()
	c.Name = c.ID
	if c.Names == nil {
		c.Names = []string{c.ID + ".lab.example.test"}
	}
	if c.CAProfileID == "" {
		c.CAProfileID = "ca"
	}
	if c.Environment == "" {
		c.Environment = store.EnvLab
	}
	if c.DNSProfileIDs == nil {
		c.DNSProfileIDs = []string{"dns"}
	}
	c.KeyPolicy, c.Created = "ecdsa-p256", f.clk.Now()
	f.must(store.CreateCertificate(f.t.Context(), f.db.SQL(), c))
	f.version("v1_"+c.ID, c.ID, f.clk.Now().Add(-24*time.Hour), 200*24*time.Hour)
}

func (f reissueFixture) review(in CAReissueInput) map[string]CAReissueCandidate {
	f.t.Helper()
	review, err := f.admin().ReviewCAReissue(f.t.Context(), "ca", in, nil)
	f.must(err)
	out := map[string]CAReissueCandidate{}
	for _, i := range review.Items {
		out[i.CertificateID] = i
	}
	return out
}

// choices are the reviewed certificates without a blocker, in order.
func (f reissueFixture) choices(in CAReissueInput) []CAReissueChoice {
	f.t.Helper()
	var out []CAReissueChoice
	for id, i := range f.review(in) {
		if i.Blocker == "" {
			out = append(out, CAReissueChoice{id, i.Review})
		}
	}
	slices.SortFunc(out, func(a, b CAReissueChoice) int { return strings.Compare(a.CertificateID, b.CertificateID) })
	return out
}

func (f reissueFixture) start(ctx context.Context, in CAReissueInput) CAReissueView {
	f.t.Helper()
	view, err := f.admin().StartCAReissue(ctx, "ca", in, f.choices(in))
	f.must(err)
	return view
}

// schedule is the step of a scheduler pass that places the orders.
func (f reissueFixture) schedule() {
	f.t.Helper()
	f.must(f.s.runCAReissues(f.t.Context()))
}

// states is each certificate's progress, and the state of the reissue.
func (f reissueFixture) states() (string, map[string]string) {
	f.t.Helper()
	view, err := f.admin().CAReissue(f.t.Context(), "ca")
	f.must(err)
	out := map[string]string{}
	for _, i := range view.Items {
		out[i.CertificateID] = i.State
	}
	return view.State, out
}

func (f reissueFixture) expect(state string, want ...string) {
	f.t.Helper()
	got, items := f.states()
	var list []string
	for n := range want {
		list = append(list, items[fmt.Sprintf("c%d", n)])
	}
	if got != state || !slices.Equal(list, want) {
		f.t.Fatalf("got %s %v, want %s %v", got, list, state, want)
	}
}

func (f reissueFixture) stored(id string) store.Certificate {
	f.t.Helper()
	c, err := store.GetCertificate(f.t.Context(), f.db.SQL(), id)
	f.must(err)
	return c
}

func (f reissueFixture) orders() int {
	f.t.Helper()
	jobs, err := f.s.Engine.Jobs(f.t.Context())
	f.must(err)
	return len(jobs)
}

// finish ends the order of a certificate as the CA would.
func (f reissueFixture) finish(id, state string) {
	f.t.Helper()
	f.clk.Advance(time.Second)
	f.exec(`UPDATE jobs SET state=?,updated_ms=? WHERE subject_id=?`, state, store.Ms(f.clk.Now()), id)
	if state == engine.JobSucceeded {
		f.version("v2_"+id, id, f.clk.Now(), 200*24*time.Hour)
		f.exec(`UPDATE versions SET order_id=(SELECT id FROM jobs WHERE subject_id=?) WHERE id=?`, id, "v2_"+id)
	}
}

func TestCAReissueReviewNamesWhatPreventsIt(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 1)
	ctx, q := t.Context(), f.db.SQL()
	f.must(store.CreateTeam(ctx, q, store.Team{ID: "team", Name: "Team"}))
	f.certificate(store.Certificate{ID: "paused", Paused: true})
	f.certificate(store.Certificate{ID: "preauthorized", ACMEPreauthorizedOnly: true, DNSProfileIDs: []string{}})
	f.certificate(store.Certificate{ID: "team", OwnerTeamID: "team"})
	f.certificate(store.Certificate{ID: "uncovered", Names: []string{"www.example.org"}, DNSProfileIDs: []string{}})
	f.certificate(store.Certificate{ID: "covered", DNSProfileIDs: []string{}})
	f.certificate(store.Certificate{ID: "scep"})
	f.certificate(store.Certificate{ID: "csr"})
	f.certificate(store.Certificate{ID: "unissued"})
	f.certificate(store.Certificate{ID: "archived"})
	f.certificate(store.Certificate{ID: "elsewhere", CAProfileID: "next"})
	f.exec(`UPDATE certificates SET archived=1,paused=1 WHERE id='archived'`)
	f.exec(`DELETE FROM versions WHERE certificate_id='unissued'`)
	f.exec(`INSERT INTO scep_profiles(id,name,ca_id,environment,policy,created_by,created_ms,updated_ms) VALUES('p','Printers','ca','lab','{}','admin',0,0)`)
	f.exec(`INSERT INTO scep_requests(id,profile_id,transaction_id,message_type,request_hash,key_hash,identity,key_type,state,certificate_id,version_id,created_ms,updated_ms)
		VALUES('req','p','t','19','h','k','{}','rsa','issued','scep','v1_scep',0,0)`)
	f.exec(`INSERT INTO certificate_public_csrs(certificate_id,der) VALUES('csr',x'00')`)

	got := f.review(CAReissueInput{TargetCAProfileID: "next"})
	for id, want := range map[string]string{"c0": "", "covered": "", "paused": "paused", "preauthorized": "relies on authorizations", "team": "team",
		"uncovered": "www.example.org", "scep": "held by the device or client", "csr": "Submit a new CSR", "unissued": "not issued yet"} {
		item, ok := got[id]
		if !ok || (want == "") != (item.Blocker == "") || !strings.Contains(item.Blocker, want) {
			t.Errorf("%s: blocker %q, want %q", id, item.Blocker, want)
		}
	}
	if len(got) != 9 {
		t.Errorf("the review lists %d certificates, want the nine of this CA in use", len(got))
	}
	if ids := got["covered"].next.DNSProfileIDs; !slices.Equal(ids, []string{"dns"}) {
		t.Errorf("a certificate without a DNS provider got %v", ids)
	}
	// The same CA needs none of what a move to another one does.
	same := f.review(CAReissueInput{})
	for _, id := range []string{"c0", "preauthorized", "team", "uncovered"} {
		if same[id].Blocker != "" {
			t.Errorf("%s at the same CA: %s", id, same[id].Blocker)
		}
	}
	if f.orders() != 0 {
		t.Error("the review ordered something")
	}
}

func TestCAReissueReviewFindsNamesTheNewCARefuses(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 1)
	f.certificate(store.Certificate{ID: "outside", Names: []string{"www.example.org"}})
	f.adcsTarget()
	f.exec(`UPDATE certificates SET environment='production'`)
	got := f.review(CAReissueInput{TargetCAProfileID: "next"})
	if blocker := got["outside"].Blocker; got["c0"].Blocker != "" || !strings.Contains(blocker, "Next CA does not allow www.example.org.") {
		t.Errorf("move to a CA with a name list: %q and %q", got["c0"].Blocker, blocker)
	}
}

func TestCAReissueRefusesUnusableTarget(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 1)
	ctx, q := t.Context(), f.db.SQL()
	f.must(store.CreateCAProfile(ctx, q, store.CAProfile{ID: "manual", Name: "By hand", Environment: store.EnvLab, Source: store.CASourceManual, Created: f.clk.Now()}))
	f.must(store.CreateCAProfile(ctx, q, store.CAProfile{ID: "broken", Name: "Broken", Environment: store.EnvLab, Status: "credential_rejected", Created: f.clk.Now()}))
	f.must(store.CreateCAProfile(ctx, q, store.CAProfile{ID: "inactive", Name: "Inactive", Environment: store.EnvLab, Source: store.CASourceVernimp, Created: f.clk.Now()}))
	for _, in := range []CAReissueInput{{TargetCAProfileID: "manual"}, {TargetCAProfileID: "broken"}, {TargetCAProfileID: "inactive"}, {TargetCAProfileID: "gone"}, {KeyPolicy: "rsa-512"}} {
		if _, err := f.admin().ReviewCAReissue(ctx, "ca", in, nil); !errors.Is(err, ErrInvalid) {
			t.Errorf("%+v: %v", in, err)
		}
	}
	for _, who := range []Acting{f.as("demoted", authz.Admin), f.as("admin", authz.Operator)} {
		if _, err := who.ReviewCAReissue(ctx, "ca", CAReissueInput{}, nil); !errors.Is(err, authz.ErrRole) {
			t.Errorf("review without the role: %v", err)
		}
	}
	if _, err := f.admin().StartCAReissue(approval.WithMCPToken(ctx, "tok", "admin"), "ca", CAReissueInput{}, f.choices(CAReissueInput{})); !errors.Is(err, authz.ErrRole) {
		t.Errorf("start through MCP: %v", err)
	}
}

type restrictedPlace struct{ initTestAdapter }

func (restrictedPlace) CheckPlaceKey(adapters.Binding, pki.KeyPolicy) error {
	return errors.New("key no longer supported")
}

func TestCAReissueQueuedBeforePlaceRestriction(t *testing.T) {
	f := caReissue(t, 1)
	f.bind("c0")
	in := CAReissueInput{KeyPolicy: "rsa-4096"}
	f.start(t.Context(), in)
	f.s.Adapters = adapters.NewRegistry(restrictedPlace{})
	if blocker := f.review(in)["c0"].Blocker; !strings.Contains(blocker, "DC01") {
		t.Fatalf("key change must name the affected system: %s", blocker)
	}
	scoped := authz.WithReadScope(t.Context(), authz.Scope{Global: authz.Scoped})
	if err := f.s.checkBoundKeys(scoped, f.db.SQL(), f.stored("c0")); !errors.Is(err, ErrInvalid) || strings.Contains(err.Error(), "DC01") {
		t.Fatalf("a refusal disclosed a system outside the reader's scope: %v", err)
	}
	f.schedule()
	f.expect("running", "ordering")
	if f.orders() != 1 {
		t.Fatal("expected one order from the earlier approval")
	}
}

func TestCAReissueOrdersAFewAtATime(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 6)
	in := CAReissueInput{TargetCAProfileID: "next", KeyPolicy: "rsa-3072"}
	view := f.start(t.Context(), in)
	if c := f.stored("c0"); c.CAProfileID != "ca" || c.KeyPolicy != "ecdsa-p256" {
		t.Fatalf("the start already changed a certificate: %+v", c)
	}
	f.schedule()
	f.expect("running", "ordering", "ordering", "ordering", "waiting", "waiting", "waiting")
	if c := f.stored("c0"); c.CAProfileID != "next" || c.KeyPolicy != "rsa-3072" {
		t.Fatalf("the order does not use the chosen CA and key: %+v", c)
	}
	if c := f.stored("c3"); c.CAProfileID != "ca" || c.KeyPolicy != "ecdsa-p256" {
		t.Fatalf("a waiting certificate changed: %+v", c)
	}
	// The replaced version still belongs to the CA that issued it.
	old, err := store.GetVersion(t.Context(), f.db.SQL(), "v1_c0")
	f.must(err)
	if old.IssuedBy(f.stored("c0")) != "ca" {
		t.Fatalf("the old version moved to %s", old.IssuedBy(f.stored("c0")))
	}
	// A rate limit leaves the jobs queued, and nothing else is ordered.
	f.schedule()
	if f.orders() != 3 {
		t.Fatalf("%d orders while three are open", f.orders())
	}

	f.finish("c0", engine.JobSucceeded)
	f.finish("c1", engine.JobFailed)
	f.schedule()
	f.expect("running", "done", "failed", "ordering", "ordering", "ordering", "waiting")

	f.must(f.as("admin2", authz.Admin).SetCAReissueState(t.Context(), view.ID, "paused"))
	f.finish("c2", engine.JobSucceeded)
	f.schedule()
	f.expect("paused", "done", "failed", "done", "ordering", "ordering", "waiting")
	f.must(f.admin().SetCAReissueState(t.Context(), view.ID, "running"))
	f.schedule()
	f.expect("running", "done", "failed", "done", "ordering", "ordering", "ordering")
	for _, id := range []string{"c3", "c4", "c5"} {
		f.finish(id, engine.JobSucceeded)
	}
	f.schedule()
	f.expect("finished", "done", "failed", "done", "done", "done", "done")
	f.schedule()
	if f.orders() != 6 {
		t.Fatalf("%d orders for six certificates", f.orders())
	}
	if err := f.admin().SetCAReissueState(t.Context(), view.ID, "running"); !errors.Is(err, ErrConflict) {
		t.Fatalf("a finished reissue was resumed: %v", err)
	}
}

// Nothing is left to order when the target can no longer be used.
func TestCAReissueFinishesWhenItsTargetEndsAfterTheLastOrder(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 1)
	f.start(t.Context(), CAReissueInput{TargetCAProfileID: "next"})
	f.schedule()
	f.exec(`UPDATE ca_profiles SET status='credential_rejected' WHERE id='next'`)
	f.schedule()
	f.expect("running", "ordering")
	f.finish("c0", engine.JobSucceeded)
	f.schedule()
	f.expect("finished", "done")
}

func TestCAReissueStopKeepsTheRest(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 5)
	view := f.start(t.Context(), CAReissueInput{TargetCAProfileID: "next"})
	f.schedule()
	f.must(f.admin().SetCAReissueState(t.Context(), view.ID, "stopped"))
	for _, id := range []string{"c0", "c1", "c2"} {
		f.finish(id, engine.JobSucceeded)
	}
	f.schedule()
	f.expect("stopped", "done", "done", "done", "stopped", "stopped")
	if f.stored("c4").CAProfileID != "ca" || f.orders() != 3 {
		t.Fatal("the stop still changed or ordered something")
	}
	// The remaining ones can be reissued again.
	if view := f.start(t.Context(), CAReissueInput{TargetCAProfileID: "next"}); len(view.Items) != 2 {
		t.Fatalf("%d certificates remain, want 2", len(view.Items))
	}
}

// A crash between the change of a certificate and its order must leave neither.
func TestCAReissueCrashOrdersOnce(t *testing.T) {
	t.Parallel()
	for _, table := range []string{"jobs", "audit_log"} {
		t.Run(table, func(t *testing.T) {
			f := caReissue(t, 1)
			f.start(t.Context(), CAReissueInput{TargetCAProfileID: "next"})
			f.exec(`CREATE TRIGGER crash AFTER INSERT ON ` + table + ` BEGIN SELECT RAISE(ABORT,'crash'); END`)
			if err := f.s.runCAReissues(t.Context()); err == nil {
				t.Fatal("the order did not fail")
			}
			f.expect("running", "waiting")
			if f.stored("c0").CAProfileID != "ca" || f.orders() != 0 {
				t.Fatal("half of the order stayed")
			}
			f.exec(`DROP TRIGGER crash`)
			f.schedule()
			f.expect("running", "ordering")
			f.schedule()
			f.schedule()
			if f.orders() != 1 || f.stored("c0").CAProfileID != "next" {
				t.Fatalf("%d orders at %s", f.orders(), f.stored("c0").CAProfileID)
			}
		})
	}
}

func TestCAReissueHoldsAfterFailuresInARow(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 9)
	view := f.start(t.Context(), CAReissueInput{TargetCAProfileID: "next"})
	for n := range 5 {
		f.schedule()
		f.finish(fmt.Sprintf("c%d", n), engine.JobFailed)
	}
	f.schedule()
	held := []string{"failed", "failed", "failed", "failed", "failed", "ordering", "ordering", "waiting", "waiting"}
	f.expect("running", held...)
	// Only a person who looked at the CA goes on, not a pause and a resume.
	f.must(f.admin().SetCAReissueState(t.Context(), view.ID, "paused"))
	if err := f.admin().RetryCAReissue(t.Context(), view.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("a paused reissue tried again: %v", err)
	}
	f.must(f.admin().SetCAReissueState(t.Context(), view.ID, "running"))
	f.schedule()
	f.expect("running", held...)
	f.must(f.admin().RetryCAReissue(t.Context(), view.ID))
	f.schedule()
	f.expect("running", "failed", "failed", "failed", "failed", "failed", "ordering", "ordering", "ordering", "waiting")
}

func TestCAReissueWithTwoAdministrators(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 5)
	ctx := t.Context()
	in := CAReissueInput{TargetCAProfileID: "next"}
	seen := f.choices(in)
	// One changed after the review, so the whole start is refused.
	f.exec(`UPDATE certificates SET names='["other.lab.example.test"]' WHERE id='c4'`)
	if _, err := f.admin().StartCAReissue(ctx, "ca", in, seen); !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "c4 changed") {
		t.Fatalf("a changed certificate was accepted: %v", err)
	}
	view := f.start(ctx, in)
	second := f.as("admin2", authz.Admin)
	if _, err := second.StartCAReissue(ctx, "ca", in, f.choices(in)); !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "already open") {
		t.Fatalf("a second reissue of the same CA: %v", err)
	}
	f.exec(`UPDATE users SET role='operator' WHERE id='admin'`)
	f.schedule()
	if state, _ := f.statesAs(second); state != "paused" || f.orders() != 0 {
		t.Fatalf("%s with %d orders after the administrator lost the role", state, f.orders())
	}
	f.must(second.SetCAReissueState(ctx, view.ID, "running"))
	// The names changed again while it waits: this one is left out.
	f.exec(`UPDATE certificates SET names='["third.lab.example.test"]' WHERE id='c1'`)
	f.schedule()
	if state, items := f.statesAs(second); state != "running" || items["c0"] != "ordering" || items["c1"] != "skipped" || items["c3"] != "ordering" || items["c4"] != "waiting" {
		t.Fatalf("after the resume: %s %v", state, items)
	}
}

func (f reissueFixture) statesAs(who Acting) (string, map[string]string) {
	f.t.Helper()
	view, err := who.CAReissue(f.t.Context(), "ca")
	f.must(err)
	out := map[string]string{}
	for _, i := range view.Items {
		out[i.CertificateID] = i.State
	}
	return view.State, out
}

func TestCAReissueAtTheSameCASkipsWhatWasRenewed(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 2)
	f.start(t.Context(), CAReissueInput{})
	f.version("scheduled", "c0", f.clk.Now(), 200*24*time.Hour)
	f.schedule()
	f.expect("running", "renewed", "ordering")
}

func TestCAReissueOfProductionNeedsAnApprovalForEach(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 1)
	ctx := t.Context()
	in := CAReissueInput{KeyPolicy: "rsa-3072"}
	for _, id := range []string{"c1", "c2", "c3", "c4"} {
		f.certificate(store.Certificate{ID: id, Environment: store.EnvProduction})
	}
	if _, err := f.admin().StartCAReissue(ctx, "ca", in, f.choices(in)); err == nil || !strings.Contains(err.Error(), "fresh sign-in") {
		t.Fatalf("production started without a confirmation: %v", err)
	}
	if production, err := f.admin().CheckCAReissue(ctx, "ca", in, f.choices(in)); err != nil || !production {
		t.Fatalf("the check does not ask for a confirmation: %v, %v", production, err)
	}
	view := f.start(f.confirmed(ctx), in)
	if n := f.grants(approval.StateActive); n != 4 {
		t.Fatalf("%d approvals for four production certificates", n)
	}
	f.schedule()
	f.expect("running", "ordering", "ordering", "ordering", "waiting", "waiting")
	if n := f.grants(approval.StateActive); n != 2 {
		t.Fatalf("%d approvals left after two production orders", n)
	}
	// The approvals hold until their orders are placed, however long that takes.
	f.finish("c0", engine.JobSucceeded)
	f.clk.Advance(25 * time.Hour)
	f.schedule()
	f.expect("running", "done", "ordering", "ordering", "ordering", "waiting")
	f.must(f.admin().SetCAReissueState(ctx, view.ID, "stopped"))
	if n := f.grants(approval.StateActive); n != 0 {
		t.Fatalf("%d approvals outlive the stop", n)
	}
}

// Approvals that ended anyway are given again inside the reissue. Until then it
// says that it waits, and one alert tells the administrators.
func TestCAReissueWaitsForAPerson(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 1)
	ctx := t.Context()
	for _, id := range []string{"c1", "c2", "c3"} {
		f.certificate(store.Certificate{ID: id, Environment: store.EnvProduction})
	}
	view := f.start(f.confirmed(ctx), CAReissueInput{KeyPolicy: "rsa-3072"})
	needs := func(want ...string) {
		t.Helper()
		got, err := f.admin().CAReissue(ctx, "ca")
		f.must(err)
		var out []string
		for _, i := range got.Items {
			out = append(out, i.Needs)
		}
		if !slices.Equal(out, want) {
			t.Fatalf("needs %q, want %q", out, want)
		}
	}
	alert := func(want string) {
		t.Helper()
		open, err := store.OpenAlertMessages(ctx, f.db.SQL(), "ca_profile", cause.CAReissueWaits)
		f.must(err)
		if open["ca"] != want {
			t.Fatalf("alert %q, want %q", open["ca"], want)
		}
	}
	f.exec(`UPDATE approvals SET expires_ms=1 WHERE certificate_id IN ('c1','c2')`) // as an earlier version gave them
	f.exec(`UPDATE certificates SET paused=1 WHERE id='c3'`)
	f.schedule()
	f.expect("running", "ordering", "waiting", "waiting", "waiting")
	needs("", "approval", "approval", "certificate")
	alert("The replacement of the certificates of Lab CA waits for an administrator. 2 certificates need an approval. 1 certificate cannot be ordered at the moment. Open the replacement to see why.")

	// Resumed: this one goes on by itself.
	f.exec(`UPDATE certificates SET paused=0 WHERE id='c3'`)
	f.schedule()
	needs("", "approval", "approval", "")
	alert("The replacement of the certificates of Lab CA waits for an administrator. 2 certificates need an approval.")

	more := CAReissueInput{ReissueID: view.ID}
	reviewed := f.review(CAReissueInput{KeyPolicy: "rsa-3072"})
	choices := []CAReissueChoice{{"c1", reviewed["c1"].Review}, {"c2", reviewed["c2"].Review}}
	if _, err := f.admin().StartCAReissue(ctx, "ca", more, choices); err == nil || !strings.Contains(err.Error(), "fresh sign-in") {
		t.Fatalf("approved without a confirmation: %v", err)
	}
	for name, refused := range map[string][]CAReissueChoice{
		"another review":     {{"c1", "other"}},
		"no approval needed": {{"c3", reviewed["c3"].Review}},
		"twice":              {choices[0], choices[0]},
	} {
		if _, err := f.admin().StartCAReissue(f.confirmed(ctx), "ca", more, refused); !errors.Is(err, ErrConflict) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	for _, in := range []CAReissueInput{{ReissueID: "other"}, {ReissueID: view.ID, KeyPolicy: "rsa-4096"}} {
		if _, err := f.admin().StartCAReissue(f.confirmed(ctx), "ca", in, choices); err == nil {
			t.Fatalf("%+v was accepted", in)
		}
	}
	if production, err := f.admin().CheckCAReissue(ctx, "ca", more, choices); err != nil || !production {
		t.Fatalf("the check does not ask for a confirmation: %v, %v", production, err)
	}
	got, err := f.admin().StartCAReissue(f.confirmed(ctx), "ca", more, choices)
	f.must(err)
	if got.ID != view.ID || got.State != store.ReissueRunning {
		t.Fatalf("another reissue: %+v", got)
	}
	needs("", "", "", "")
	f.schedule()
	f.expect("running", "ordering", "ordering", "waiting", "ordering")
	alert("")
	// All places are taken. A reason that is gone is still noticed.
	f.exec(`UPDATE ca_reissue_items SET reason='Its renewal is paused.' WHERE certificate_id='c2'`)
	needs("", "", "certificate", "")
	f.schedule()
	needs("", "", "", "")
	alert("")

	// VERNIMP pauses it: the same alert, with the reason.
	f.exec(`UPDATE users SET role='operator' WHERE id='admin'`)
	f.schedule()
	alert("The replacement of the certificates of Lab CA is paused. The administrator who ran it no longer has that role. Resume it to continue under your account.")
	f.exec(`UPDATE users SET role='admin' WHERE id='admin'`)
	f.must(f.admin().SetCAReissueState(ctx, view.ID, "stopped"))
	f.schedule()
	alert("")
}

// A standing approval names the CA. Without its end it would match again as
// soon as the certificate came back to that CA.
func TestCAReissueEndsTheStandingApprovalOfTheOldCA(t *testing.T) {
	t.Parallel()
	for name, in := range map[string]CAReissueInput{"another CA": {TargetCAProfileID: "next"}, "another key type": {KeyPolicy: "rsa-3072"}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := caReissue(t, 1)
			ctx := t.Context()
			hash, _, err := approval.StandingReplacement(ctx, f.db.SQL(), f.stored("c0"), f.clk.Now())
			f.must(err)
			grant, err := f.s.Approvals.Create(ctx, "usr_admin", approval.CreateInput{Kind: approval.Standing, CertificateID: "c0", ScopeHash: hash,
				End: f.clk.Now().Add(24 * time.Hour), Actions: []string{approval.ActionRenew}})
			f.must(err)
			f.start(f.confirmed(ctx), in)
			f.schedule()
			f.expect("running", "ordering")
			got, err := f.s.Approvals.Get(ctx, f.db.SQL(), grant.ID)
			f.must(err)
			if ended := got.State == approval.StateRevoked; ended != (in.TargetCAProfileID != "") {
				t.Fatalf("the approval of the old CA is %s", got.State)
			}
		})
	}
}

// adcsTarget turns the CA "next" into an AD CS profile that nothing uses yet.
func (f reissueFixture) adcsTarget() {
	f.t.Helper()
	f.exec(`UPDATE ca_profiles SET source='adcs-agent',environment='production' WHERE id='next'`)
	f.exec(`INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr)
		VALUES('other','other.example.test','192.0.2.9','lab','other-fp','active',0,'')`)
	f.must(store.PutADCSProfile(f.t.Context(), f.db.SQL(), "next", store.ADCSProfile{HostID: "host", CAConfig: `ca.example.test\Issuing`, Template: "Web",
		AllowedSuffixes: []string{"lab.example.test"}, RenewalDays: 30}, false))
}

func TestCAReissueRefusesAStaleReview(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(reissueFixture){
		"renewed": func(f reissueFixture) { f.version("late", "c0", f.clk.Now(), 200*24*time.Hour) },
		"directory": func(f reissueFixture) {
			f.exec(`UPDATE ca_profiles SET directory_url='https://other.example.test/' WHERE id='next'`)
		},
		"CA environment": func(f reissueFixture) { f.exec(`UPDATE ca_profiles SET environment='production' WHERE id='next'`) },
		"AD CS template": func(f reissueFixture) { f.exec(`UPDATE adcs_profiles SET template='Other'`) },
		"consumer":       func(f reissueFixture) { f.exec(`UPDATE consumers SET environment='staging' WHERE id='cons'`) },
	} {
		t.Run(name, func(t *testing.T) {
			f := caReissue(t, 1)
			in := CAReissueInput{TargetCAProfileID: "next"}
			if strings.HasPrefix(name, "AD CS") {
				f.adcsTarget()
			}
			f.bind("c0")
			f.exec(`UPDATE certificates SET environment='production'`)
			seen := f.choices(in)
			if len(seen) != 1 {
				t.Fatalf("the certificate cannot be chosen: %+v", f.review(in))
			}
			change(f)
			if _, err := f.admin().StartCAReissue(f.confirmed(t.Context()), "ca", in, seen); !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "changed since you opened the list") {
				t.Fatalf("the stale review was accepted: %v", err)
			}
		})
	}
}

func (f reissueFixture) bind(certificate string) {
	f.t.Helper()
	f.must(store.CreateBinding(f.t.Context(), f.db.SQL(), store.Binding{ID: "binding_" + certificate, CertificateID: certificate, ConsumerID: "cons", ConnectionProfileID: "conn", Kind: "ldaps", Created: f.clk.Now()}))
}

// delivered records a delivery of a version to the place from bind, and with
// seen that a check found the certificate there.
func (f reissueFixture) delivered(version, certificate, state, failure string, seen bool) {
	f.t.Helper()
	f.exec(`INSERT INTO deployments(id,version_id,consumer_id,certificate_id,state,failure_code,created_ms,updated_ms) VALUES(?1,?1,'cons',?2,?3,?4,1,1)`, version, certificate, state, failure)
	f.exec(`INSERT INTO deployment_bindings(deployment_id,binding_key,binding_id,kind,params,state,endpoints) VALUES(?,'k',?,'ldaps','{}','verified','[{"host":"dc.example.test","port":636,"sni":""}]')`, version, "binding_"+certificate)
	if seen {
		f.exec(`INSERT INTO observations(id,deployment_id,binding_id,host,port,sni,checked_ms,served_leaf_fp,expected_fp,fingerprint_match) VALUES(?1,?1,?2,'dc.example.test',636,'dc.example.test',1,'fp','fp',1)`, version, "binding_"+certificate)
	}
}

func (f reissueFixture) grants(state string) (n int) {
	f.t.Helper()
	list, err := f.s.Approvals.List(f.t.Context())
	f.must(err)
	for _, a := range list {
		if a.Status(f.clk.Now()) == state {
			n++
		}
	}
	return n
}

// Each change arrives after the scheduler has read the certificate and before
// its order is stored: the trigger runs with the row of the job.
func TestCAReissueChecksAgainWithTheOrder(t *testing.T) {
	t.Parallel()
	other, same := CAReissueInput{TargetCAProfileID: "next"}, CAReissueInput{}
	for name, c := range map[string]struct {
		in     CAReissueInput
		change string
		state  string
	}{
		"renewed at the same CA": {same, `UPDATE versions SET certificate_id='c0' WHERE id='v1_spare'`, "delivering"}, // the renewed one is on no system yet
		"renewed before a move":  {other, `UPDATE versions SET certificate_id='c0' WHERE id='v1_spare'`, "skipped"},
		"names":                  {other, `UPDATE certificates SET names='["other.lab.example.test"]' WHERE id='c0'`, "skipped"},
		"bindings":               {other, `DELETE FROM bindings WHERE certificate_id='c0'`, "skipped"},
		"CA directory":           {other, `UPDATE ca_profiles SET directory_url='https://other.example.test/' WHERE id='next'`, "skipped"},
		"CA environment":         {other, `UPDATE ca_profiles SET environment='production' WHERE id='next'`, "skipped"},
		"AD CS template":         {other, `UPDATE adcs_profiles SET template='Other'`, "skipped"},
		"AD CS agent":            {other, `UPDATE adcs_profile_agents SET host_id='other'`, "skipped"},
		"paused":                 {other, `UPDATE certificates SET paused=1 WHERE id='c0'`, "waiting"},
		"role lost":              {other, `UPDATE users SET role='operator' WHERE id='admin'`, "waiting"},
		"account disabled":       {other, `UPDATE users SET disabled=1 WHERE id='admin'`, "waiting"},
		"reissue paused":         {other, `UPDATE ca_reissues SET state='paused'`, "waiting"},
		"resumed by another":     {other, `UPDATE ca_reissues SET actor='admin2',run=run+1`, "waiting"},
	} {
		t.Run(name, func(t *testing.T) {
			f := caReissue(t, 1)
			if strings.HasPrefix(name, "AD CS") {
				f.adcsTarget()
			}
			f.certificate(store.Certificate{ID: "spare", CAProfileID: "next"})
			f.exec(`UPDATE versions SET created_ms=created_ms+1000 WHERE id='v1_spare'`)
			f.bind("c0")
			f.exec(`UPDATE certificates SET environment='production' WHERE id='c0'`)
			f.start(f.confirmed(t.Context()), c.in)
			f.exec(`CREATE TRIGGER meanwhile AFTER INSERT ON jobs BEGIN ` + c.change + `; END`)
			f.schedule()
			f.expect("running", c.state)
			if got := f.stored("c0"); f.orders() != 0 || got.CAProfileID != "ca" {
				t.Fatalf("%d orders, now at %s", f.orders(), got.CAProfileID)
			}
			if want := map[string]int{"waiting": 1}[c.state]; f.grants(approval.StateActive) != want || f.grants(approval.StateUsed) != 0 {
				t.Fatalf("%d active and %d used approvals", f.grants(approval.StateActive), f.grants(approval.StateUsed))
			}
			if c.state != "waiting" {
				return
			}
			// Without the change the same item is ordered once.
			f.exec(`DROP TRIGGER meanwhile`)
			f.schedule()
			f.expect("running", "ordering")
		})
	}
}

// A pass that started before a pause must not act on the run after it.
func TestCAReissueOldPassLeavesTheNextRunAlone(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 9)
	view := f.start(t.Context(), CAReissueInput{TargetCAProfileID: "next"})
	second := f.as("admin2", authz.Admin)
	for n := range 5 {
		f.schedule()
		f.finish(fmt.Sprintf("c%d", n), engine.JobFailed)
	}
	old, err := store.GetCAReissue(t.Context(), f.db.SQL(), view.ID)
	f.must(err)
	f.must(second.SetCAReissueState(t.Context(), view.ID, "paused"))
	f.must(second.SetCAReissueState(t.Context(), view.ID, "running"))
	f.exec(`UPDATE users SET role='operator' WHERE id='admin'`)
	f.must(f.s.runCAReissue(t.Context(), old))
	if state, _ := f.statesAs(second); state != "running" {
		t.Fatalf("the old pass left the reissue %s", state)
	}
	items, err := store.CAReissueItems(t.Context(), f.db.SQL(), view.ID)
	f.must(err)
	if _, _, err := f.s.orderReissue(t.Context(), old, items[8]); items[8].State != "waiting" || !errors.Is(err, errReissueRun) {
		t.Fatalf("the old pass ordered %+v: %v", items[8], err)
	}
}

func TestCAReissueApprovalServesOnlyItsItem(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 0)
	ctx := t.Context()
	for _, id := range []string{"c0", "c1", "c2", "c3", "c4"} {
		f.certificate(store.Certificate{ID: id, Environment: store.EnvProduction})
	}
	view := f.start(f.confirmed(ctx), CAReissueInput{})
	items, err := store.CAReissueItems(ctx, f.db.SQL(), view.ID)
	f.must(err)
	if _, _, err := f.admin().Reissue(ctx, "c0", "by-hand", ReissueChoice{Delivery: approval.ReissueAfter, ApprovalID: items[0].ApprovalID}); !errors.Is(err, approval.ErrRequired) {
		t.Fatalf("a reissue by hand spent the approval of the batch: %v", err)
	}
	if _, _, err := f.admin().ForceRenew(ctx, "c0", "by-hand-too"); !errors.Is(err, approval.ErrRequired) {
		t.Fatalf("a forced renewal spent the approval of the batch: %v", err)
	}
	f.exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,lock_key,state,params,attempt,next_run_ms,last_error,created_ms,updated_ms)
		VALUES('earlier','issue','earlier','certificate','c0','certificate:c0','needs_attention','{"action":"force_renew"}',1,0,'',0,0)`)
	job, err := f.s.Engine.Job(ctx, "earlier")
	f.must(err)
	scope, err := f.s.jobScope(ctx, job)
	f.must(err)
	if err := f.db.Tx(ctx, func(tx *sql.Tx) error { _, err := f.s.admitRetry(ctx, tx, job, scope, "admin"); return err }); !errors.Is(err, approval.ErrRequired) {
		t.Fatalf("the retry of an earlier order spent the approval of the batch: %v", err)
	}
	f.exec(`DELETE FROM jobs`)
	if f.orders() != 0 || f.grants(approval.StateActive) != 5 {
		t.Fatalf("%d orders, %d approvals", f.orders(), f.grants(approval.StateActive))
	}
	// Renewed and left out: their approvals end with them, the others are spent.
	f.version("late", "c0", f.clk.Now(), 200*24*time.Hour)
	f.exec(`UPDATE certificates SET names='["other.lab.example.test"]' WHERE id='c1'`)
	f.schedule()
	f.expect("running", "renewed", "skipped", "ordering", "ordering", "ordering")
	if a, r, u := f.grants(approval.StateActive), f.grants(approval.StateRevoked), f.grants(approval.StateUsed); a != 0 || r != 2 || u != 3 {
		t.Fatalf("%d active, %d revoked and %d used approvals", a, r, u)
	}
	for _, id := range []string{"c2", "c3", "c4"} {
		f.finish(id, engine.JobSucceeded)
	}
	f.schedule()
	f.expect("finished", "renewed", "skipped", "done", "done", "done")
	if n := f.grants(approval.StateActive); n != 0 {
		t.Fatalf("%d approvals outlive the reissue", n)
	}
}

func TestCAReissueShowsTheOpenOneAfterAClockStep(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 1)
	first := f.start(t.Context(), CAReissueInput{})
	f.must(f.admin().SetCAReissueState(t.Context(), first.ID, "stopped"))
	f.exec(`UPDATE ca_reissues SET created_ms=created_ms+3600000`) // the clock was an hour ahead
	second := f.start(t.Context(), CAReissueInput{})
	if second.ID == first.ID || second.State != "running" {
		t.Fatalf("the start returned %s, which is %s", second.ID, second.State)
	}
	f.expect("running", "waiting")
	f.must(f.admin().SetCAReissueState(t.Context(), second.ID, "stopped"))
	if view, err := f.admin().CAReissue(t.Context(), "ca"); err != nil || view.ID != second.ID {
		t.Fatalf("the last reissue is not the one started last: %+v, %v", view, err)
	}
}

func TestCAReissueProgressFollowsItsOwnOrder(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 2)
	f.bind("c0")
	f.start(t.Context(), CAReissueInput{})
	f.schedule()
	f.finish("c0", engine.JobSucceeded)
	f.finish("c1", engine.JobSucceeded)
	f.expect("running", "delivering", "done")
	f.clk.Advance(time.Hour)
	f.version("later", "c0", f.clk.Now(), 200*24*time.Hour)
	f.expect("running", "delivering", "done") // the later one is on no system yet
	f.delivered("later", "c0", deploy.StateSucceeded, "", true)
	f.expect("running", "superseded", "done")
	// The cleanup removes the version that the order had stored.
	f.version("later1", "c1", f.clk.Now(), 200*24*time.Hour)
	f.exec(`DELETE FROM versions WHERE id='v2_c1'`)
	f.expect("running", "superseded", "superseded")
}

// The inventory describes the certificate in use, not the one on order.
func TestInventoryKeepsTheIssuerOfTheVersion(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 1)
	f.start(t.Context(), CAReissueInput{TargetCAProfileID: "next", KeyPolicy: "rsa-3072"})
	f.schedule()
	shown := func(ca, key string) {
		t.Helper()
		rows, err := reports.Inventory(t.Context(), f.db.SQL(), f.clk.Now(), nil, f.s.Adapters)
		f.must(err)
		if len(rows) != 1 || rows[0].CAProfile != ca || rows[0].KeyType != key {
			t.Fatalf("got %+v, want %s with %s", rows, ca, key)
		}
	}
	old, err := store.GetCAProfile(t.Context(), f.db.SQL(), "ca")
	f.must(err)
	shown(old.Name, "ecdsa-p256")
	f.finish("c0", engine.JobFailed)
	shown(old.Name, "ecdsa-p256")
	f.finish("c0", engine.JobSucceeded)
	shown("Next CA", "rsa-3072")
}

// A pass decides to leave a certificate out. Before it writes that, the reissue
// is paused, the change is taken back and another administrator resumes.
func TestCAReissueOldPassSettlesNothing(t *testing.T) {
	t.Parallel()
	for name, change := range map[string][2]string{
		"skip": {`UPDATE certificates SET names='["other.lab.example.test"]' WHERE id='c0'`, `UPDATE certificates SET names='["c0.lab.example.test"]' WHERE id='c0'`},
		"wait": {`UPDATE certificates SET paused=1 WHERE id='c0'`, `UPDATE certificates SET paused=0 WHERE id='c0'`},
	} {
		t.Run(name, func(t *testing.T) {
			f := caReissue(t, 0)
			ctx := t.Context()
			f.certificate(store.Certificate{ID: "c0", Environment: store.EnvProduction})
			view := f.start(f.confirmed(ctx), CAReissueInput{})
			old, err := store.GetCAReissue(ctx, f.db.SQL(), view.ID)
			f.must(err)
			items, err := store.CAReissueItems(ctx, f.db.SQL(), view.ID)
			f.must(err)
			f.exec(change[0])
			state, reason, err := f.s.orderReissue(ctx, old, items[0])
			f.must(err)
			if state == store.ReissueItemOrdered || reason == "" {
				t.Fatalf("the pass decided %s %q", state, reason)
			}
			second := f.as("admin2", authz.Admin)
			f.must(second.SetCAReissueState(ctx, view.ID, "paused"))
			paused := f.s.noteReissueItem(ctx, old, items[0], state, reason)
			f.exec(change[1])
			f.must(second.SetCAReissueState(ctx, view.ID, "running"))
			if resumed := f.s.noteReissueItem(ctx, old, items[0], state, reason); !errors.Is(paused, errReissueRun) || !errors.Is(resumed, errReissueRun) {
				t.Fatalf("the old pass wrote its decision: while paused %v, after the resume %v", paused, resumed)
			}
			if i, err := store.GetCAReissueItem(ctx, f.db.SQL(), items[0].ID); err != nil || i.State != "waiting" || i.Reason != "" || f.grants(approval.StateActive) != 1 {
				t.Fatalf("%+v, %v, %d approvals", i, err, f.grants(approval.StateActive))
			}
			f.schedule()
			f.expect("running", "ordering")
		})
	}
}

// What decides who signs cannot change under an order of a reissue, neither
// while it is open nor before a retry.
func TestCAReissueOrderKeepsItsCA(t *testing.T) {
	t.Parallel()
	for _, source := range []string{store.CASourceACME, store.CASourceADCS} {
		t.Run(source, func(t *testing.T) {
			f := caReissue(t, 1)
			ctx := t.Context()
			change := func(tx *sql.Tx) error { return f.s.checkACMEChange(ctx, tx, "next", true) }
			if source == store.CASourceADCS {
				f.adcsTarget()
				f.exec(`UPDATE certificates SET environment='production'`)
				change = func(tx *sql.Tx) error {
					ca, err := store.GetCAProfile(ctx, tx, "next")
					f.must(err)
					p, err := store.GetADCSProfile(ctx, tx, "next")
					f.must(err)
					p.Template = "Other"
					_, err = updateADCSProfile(ctx, tx, ca, &p)
					return err
				}
			}
			f.must(f.db.Tx(ctx, change))
			f.start(f.confirmed(ctx), CAReissueInput{TargetCAProfileID: "next"})
			f.schedule()
			f.expect("running", "ordering")
			for _, state := range []string{engine.JobQueued, engine.JobRunning, engine.JobNeedsAttention, engine.JobFailed} {
				f.exec(`UPDATE jobs SET state=?`, state)
				if err := f.db.Tx(ctx, change); !errors.Is(err, ErrConflict) {
					t.Errorf("the CA changed under an order that is %s: %v", state, err)
				}
			}
		})
	}
}

// An order the CA may have answered comes first. What a person reads about it
// names the step and no job.
func TestCAReissueNamesThePreviousOrderWithoutItsJob(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 1)
	job, _, err := f.s.Engine.Submit(t.Context(), engine.JobSpec{Kind: acme.Kind, IdempotencyKey: "previous", SubjectType: "certificate", SubjectID: "c0"})
	f.must(err)
	f.exec(`UPDATE jobs SET state='needs_attention' WHERE id=?`, job.ID)
	f.exec(`INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,finalize_sent_ms,created_ms,updated_ms) VALUES('previous','c0',?,'ca','finalizing','key',1,1,1)`, job.ID)
	want := "The previous order was sent to the CA. Retry it to collect its certificate before ordering another."
	if got := f.review(CAReissueInput{})["c0"].Blocker; got != want {
		t.Fatalf("the blocker is %q", got)
	}
}

// The approval has no end date, so it must not outlast the role of the person
// who gave it. Somebody else approves the item, and the first one never counts
// again, not even when the role comes back.
func TestCAReissueApprovalEndsWithTheRoleOfItsGiver(t *testing.T) {
	t.Parallel()
	facts := func(role string) func(reissueFixture) {
		return func(f reissueFixture) {
			f.must(store.SetUserDirectoryFacts(f.t.Context(), f.db.SQL(), "admin", role, "Admin"))
			f.must(f.s.DB.Tx(f.t.Context(), func(tx *sql.Tx) error { return f.admin().OwnAccessChanged(f.t.Context(), tx) }))
		}
	}
	disabled := func(disabled bool) func(reissueFixture) {
		return func(f reissueFixture) { f.must(store.SetUserDisabled(f.t.Context(), f.db.SQL(), "admin", disabled)) }
	}
	for name, c := range map[string]struct{ lose, regain func(reissueFixture) }{
		"role lowered by the directory": {facts("operator"), facts("admin")},
		"account disabled":              {disabled(true), disabled(false)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := caReissue(t, 0)
			ctx, second := t.Context(), f.as("admin2", authz.Admin)
			f.exec(`UPDATE users SET idp_subject='directory-admin' WHERE id='admin'`)
			f.certificate(store.Certificate{ID: "c0", Environment: store.EnvProduction})
			in := CAReissueInput{KeyPolicy: "rsa-3072"}
			view := f.start(f.confirmed(ctx), in)
			items, err := store.CAReissueItems(ctx, f.db.SQL(), view.ID)
			f.must(err)
			given := items[0].ApprovalID
			f.must(second.SetCAReissueState(ctx, view.ID, "paused"))
			f.must(second.SetCAReissueState(ctx, view.ID, "running")) // the run no longer hangs on the giver
			c.lose(f)
			f.clk.Advance(40 * 24 * time.Hour)
			f.schedule()
			got, err := second.CAReissue(ctx, "ca")
			f.must(err)
			if i := got.Items[0]; f.orders() != 0 || got.State != "running" || i.State != "waiting" || i.Needs != "approval" || i.Reason != reissueApprovalEnded {
				t.Fatalf("%d orders, %+v", f.orders(), got)
			}
			// The place that spends it refuses on its own.
			err = f.s.DB.Tx(ctx, func(tx *sql.Tx) error {
				now, err := store.GetCertificate(ctx, tx, "c0")
				f.must(err)
				next := now
				next.KeyPolicy = in.KeyPolicy
				f.must(store.SetCertificateDefinition(ctx, tx, now, next))
				_, err = f.s.Approvals.SpendReissue(ctx, tx, given, "admin2", "job", next, reissueItemRef(items[0]))
				return err
			})
			if !errors.Is(err, approval.ErrRequired) || !strings.Contains(err.Error(), "no longer an administrator") || f.grants(approval.StateUsed) != 0 {
				t.Fatalf("it was spent: %v", err)
			}

			review, err := second.ReviewCAReissue(ctx, "ca", CAReissueInput{ReissueID: view.ID}, nil)
			f.must(err)
			_, err = second.StartCAReissue(f.confirmed(ctx), "ca", CAReissueInput{ReissueID: view.ID}, []CAReissueChoice{{"c0", review.Items[0].Review}})
			f.must(err)
			c.regain(f)
			if n := f.grants(approval.StateActive); n != 1 {
				t.Fatalf("%d approvals for one certificate", n)
			}
			f.schedule()
			if state, items := f.statesAs(second); state != "running" || items["c0"] != "ordering" {
				t.Fatalf("after the new approval: %s %v", state, items)
			}
		})
	}
}
