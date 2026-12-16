package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func progressFixture(t *testing.T) *guest {
	t.Helper()
	g := newGuest(t)
	g.exec(`INSERT INTO users(id,username,password_hash,role,created_ms) VALUES('admin','admin','','admin',0),('viewer','viewer','','viewer',0)`)
	g.exec(`INSERT INTO teams(id,name) VALUES('team','Team')`)
	g.exec(`INSERT INTO connection_profiles(id,name,adapter,host,port,environment,created_ms) VALUES('con','Host','test','host.test',443,'lab',0),('other','Other','test','other.test',443,'lab',0)`)
	g.exec("UPDATE worker_hosts SET connection_id='con' WHERE id='wh_guest'")
	g.exec(`INSERT INTO consumers(id,name,adapter,connection_profile_id,environment,created_ms,owner_team_id) VALUES('dst','Service','test','con','lab',0,'team'),('wrong','Other','test','other','lab',0,'team')`)
	g.exec(`INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms) VALUES('ca','Lab','','lab',0)`)
	g.exec(`INSERT INTO certificates(id,name,names,ca_profile_id,key_policy,environment,created_ms,owner_team_id) VALUES('crt','Cert','["host.test"]','ca','rsa3072','lab',0,'team')`)
	g.exec(`INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,created_ms) VALUES('bnd','dst','con','crt','place',0)`)
	return g
}

func TestRequestProgressExactChain(t *testing.T) {
	g := progressFixture(t)
	ctx := t.Context()
	host, tag := "wh_guest", strings.Repeat("a", 32)
	id := trackedRequestID(host, tag)
	admin := g.s.As(Actor{ID: "admin", Role: authz.Admin})
	g.exec(`INSERT INTO device_requests(id,host_id,destination,created_ms) VALUES(?,?,'auto',0)`, id, host)
	link := func(user, dst, binding string) error {
		return g.db.Tx(ctx, func(tx *sql.Tx) error {
			n := 0
			return g.s.linkRequest(ctx, tx, user, id, "crt", dst, binding, &n)
		})
	}
	if err := link("admin", "dst", ""); !errors.Is(err, ErrConflict) {
		t.Fatal("pending request linked", err)
	}
	g.exec("UPDATE device_requests SET decision='approve',decided_by='admin',decided_ms=1")
	check := func(want string) {
		t.Helper()
		got := deviceRequestDecisions(ctx, g.db.SQL(), host, tag)
		if got != tag+"="+want {
			t.Fatalf("tray got %q want %q", got, want)
		}
		rows, err := admin.DeviceRequests(ctx)
		if err != nil || len(rows) != 1 || rows[0].Progress != want {
			t.Fatalf("admin got %+v, %v want %s", rows, err, want)
		}
		if got := deviceRequestDecisions(ctx, g.db.SQL(), "another", tag); got != tag+"=unknown" {
			t.Fatal("cross-host progress", got)
		}
	}
	check("approved")
	if err := link("viewer", "dst", ""); !errors.Is(err, authz.ErrRole) {
		t.Fatal("viewer linked", err)
	}
	if err := link("admin", "wrong", ""); !errors.Is(err, ErrConflict) {
		t.Fatal("other host linked", err)
	}
	if err := link("admin", "dst", ""); err != nil {
		t.Fatal(err)
	}
	check("defined")
	if err := link("admin", "dst", "bnd"); err != nil {
		t.Fatal(err)
	}
	if err := link("admin", "dst", "other"); !errors.Is(err, ErrConflict) {
		t.Fatal("replaced existing binding", err)
	}
	check("paired")
	g.exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,next_run_ms,state,created_ms,updated_ms) VALUES('job','issue','k','certificate','crt',1,'running',1,1)`)
	if err := g.db.Tx(ctx, func(tx *sql.Tx) error { return g.s.linkRequestIssue(ctx, tx, "crt", "job") }); err != nil {
		t.Fatal(err)
	}
	check("issuing")
	g.exec("UPDATE jobs SET state='needs_attention'")
	check("blocked")
	g.exec("UPDATE jobs SET state='succeeded'")
	g.exec(`INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,created_ms,updated_ms)
 VALUES('order','crt','job','ca','valid','',1,1)`)
	v := store.Version{ID: "v", CertificateID: "crt", OrderID: "order", Fingerprint: "fp", Created: g.clk.Now()}
	if err := store.CreateVersion(ctx, g.db.SQL(), v); err != nil {
		t.Fatal(err)
	}
	check("paired")
	g.exec(`INSERT INTO deployments(id,version_id,consumer_id,certificate_id,state,created_ms,updated_ms) VALUES('dep','v','dst','crt','running',1,1)`)
	deliver := func(version store.Version, b string) {
		t.Helper()
		if err := g.db.Tx(ctx, func(tx *sql.Tx) error { return linkRequestDelivery(ctx, tx, "dep", version, "dst", "con", []string{b}) }); err != nil {
			t.Fatal(err)
		}
	}
	other := v
	other.ID = "other"
	deliver(other, "bnd")
	deliver(v, "unrelated")
	check("paired")
	deliver(v, "bnd")
	check("sending")
	g.exec(`INSERT INTO deployment_bindings(deployment_id,binding_key,binding_id,kind,configured_read_ms,configured_fp,state) VALUES('dep','key','bnd','place',1,'fp','bound')`)
	g.exec("UPDATE deployments SET state='succeeded'")
	check("readback")
	g.exec(`UPDATE deployment_bindings SET state='verified',endpoints='[{"host":"host.test","port":443,"sni":"host.test"}]'`)
	check("bound")
	observe := func(o, b, fp string) {
		g.exec(`INSERT INTO observations(id,deployment_id,binding_id,host,port,sni,checked_ms,served_leaf_fp,expected_fp,fingerprint_match) VALUES(?,'dep',?,'host.test',443,'host.test',1,?,'fp',1)`, o, b, fp)
	}
	observe("other", "different", "fp")
	check("bound")
	observe("live", "bnd", "fp")
	check("verified")
	g.exec(`UPDATE deployment_bindings SET endpoints='[{"host":"host.test","port":443,"sni":""},{"host":"other.test","port":443,"sni":""}]'`)
	check("bound")
	g.exec(`UPDATE deployment_bindings SET endpoints='[{"host":"host.test","port":443,"sni":""}]'`)
	check("verified")
	observe("mismatch", "bnd", "different")
	check("bound")
	g.exec("UPDATE deployments SET state='rolled_back'")
	check("blocked")
	g.exec("DELETE FROM bindings WHERE id='bnd'")
	check("changed")
}

func TestRequestProgressExistingVersion(t *testing.T) {
	g := progressFixture(t)
	ctx := t.Context()
	g.exec(`INSERT INTO device_requests(id,host_id,destination,created_ms,decision,decided_ms,decided_by)
 VALUES('drq_existing','wh_guest','auto',0,'approve',1,'admin')`)
	if err := store.CreateVersion(ctx, g.db.SQL(), store.Version{ID: "first", CertificateID: "crt", OrderID: "order", Created: g.clk.Now()}); err != nil {
		t.Fatal(err)
	}
	pair := func(n int) error {
		return g.db.Tx(ctx, func(tx *sql.Tx) error {
			return g.s.linkRequest(ctx, tx, "admin", "drq_existing", "crt", "dst", "bnd", &n)
		})
	}
	if err := pair(0); !errors.Is(err, ErrConflict) {
		t.Fatal("stale version selected", err)
	}
	if err := pair(1); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateVersion(ctx, g.db.SQL(), store.Version{ID: "replacement", CertificateID: "crt", OrderID: "renewal", Created: g.clk.Now()}); err != nil {
		t.Fatal(err)
	}
	rows, err := g.s.As(Actor{ID: "admin", Role: authz.Admin}).DeviceRequests(ctx)
	if err != nil || len(rows) != 1 || rows[0].VersionID != "first" || rows[0].IssueJobID != "" || rows[0].Progress != "paired" {
		t.Fatalf("unrelated renewal changed selection: %+v %v", rows, err)
	}
}

func TestRequestProgressPortalRecovery(t *testing.T) {
	g := progressFixture(t)
	ctx := t.Context()
	g.s.Engine = engine.New(g.db, g.clk, g.s.Audit, nil)
	g.exec(`INSERT INTO certificate_requests(id,requester_id,team_id,kind,state,environment,production,input,created_ms,updated_ms)
 VALUES('req_test','viewer','team','new_certificate','running','lab',0,'{"certificateId":"crt","consumerId":"dst","connectionId":"con","names":["host.test"],"caProfileId":"ca","keyPolicy":"rsa3072"}',1,1)`)
	get := func() store.CertificateRequest {
		r, err := store.GetCertificateRequest(ctx, g.db.SQL(), "req_test")
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	req := get()
	g.exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,next_run_ms,state,created_ms,updated_ms) VALUES('job','issue','k','certificate','crt',1,'needs_attention',1,1)`)
	if err := g.db.Tx(ctx, func(tx *sql.Tx) error {
		return g.s.linkRequestIssue(context.WithValue(ctx, portalIssueKey{}, req), tx, "crt", "job")
	}); err != nil {
		t.Fatal(err)
	}
	schedule := func(want string) {
		t.Helper()
		if err := g.s.scheduleRequestPortal(ctx); err != nil {
			t.Fatal(err)
		}
		r := get()
		if r.State != want || r.JobID != "job" {
			t.Fatalf("got %+v want %s", r, want)
		}
	}
	if err := g.s.setPortalState(ctx, req, store.RequestFailed, "stale"); !errors.Is(err, store.ErrConflict) {
		t.Fatal("stale dispatch erased the admitted job", err)
	}
	schedule("failed")
	schedule("failed")
	g.exec("UPDATE jobs SET state='queued'")
	schedule("running")
	g.exec("UPDATE jobs SET state='needs_attention'")
	schedule("failed")
	if err := store.CreateVersion(ctx, g.db.SQL(), store.Version{ID: "ver", CertificateID: "crt", OrderID: "job", KeySecretID: "test", Created: g.clk.Now()}); err != nil {
		t.Fatal(err)
	}
	g.exec("UPDATE jobs SET state='succeeded'")
	schedule("done")
	if r := get(); r.Progress != "issued" || r.ResultVersionID != "ver" || r.Reason != "" {
		t.Fatal("failed job did not recover", r)
	}
	if err := g.db.Tx(ctx, func(tx *sql.Tx) error {
		n := 1
		return g.s.linkRequest(ctx, tx, "admin", req.ID, "crt", "dst", "bnd", &n)
	}); err != nil {
		t.Fatal(err)
	}
	if r := get(); r.Progress != "paired" || r.BindingID != "bnd" {
		t.Fatal("lost portal linkage", r)
	}
	g.exec("UPDATE consumers SET owner_team_id=NULL WHERE id='dst'")
	if r := get(); r.BindingID != "" || r.Progress != "changed" {
		t.Fatal("disclosed progress outside team", r)
	}
}
