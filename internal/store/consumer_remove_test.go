package store

import (
	"errors"
	"testing"
	"time"
)

// Each kind of dependency is counted for the consumer it names and for no
// other; what is finished, revoked or expired no longer holds the consumer.
func TestConsumerUseCountsEachDependencyOfThatConsumerOnly(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	q := open(t).SQL()
	at := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := q.ExecContext(ctx, query, args...)
		must(err)
	}
	use := func(id string) ConsumerUse {
		t.Helper()
		u, err := GetConsumerUse(ctx, q, id, at)
		must(err)
		return u
	}
	must(CreateCAProfile(ctx, q, CAProfile{ID: "ca", Name: "ca", Environment: EnvLab, Created: at}))
	must(CreateCertificate(ctx, q, Certificate{ID: "cert", Name: "cert", CAProfileID: "ca", Names: []string{"device.test"},
		KeyPolicy: "ecdsa-p256", Environment: EnvLab, Created: at}))
	must(CreateVersion(ctx, q, Version{ID: "version", CertificateID: "cert", Fingerprint: "fp", Created: at, NotBefore: at, NotAfter: at.Add(time.Hour)}))
	must(CreateConnectionProfile(ctx, q, ConnectionProfile{ID: "connection", Name: "device", Adapter: "test", Host: "lab.test", Port: 443, Environment: EnvLab, Created: at}))
	for _, id := range []string{"cns_target", "cns_other"} {
		must(CreateConsumer(ctx, q, Consumer{ID: id, Name: id, Adapter: "test", ConnectionProfileID: "connection", Environment: EnvLab, Created: at}))
	}
	if u := use("cns_target"); u.InUse() {
		t.Fatalf("a new consumer is in use: %+v", u)
	}

	// Everything below names the other consumer, or no longer holds anything.
	exec(`INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,created_ms) VALUES('b_other','cns_other','connection','cert','service',0)`)
	must(CreateDeployment(ctx, q, Deployment{ID: "dep_other", VersionID: "version", ConsumerID: "cns_other", CertificateID: "cert",
		Mode: "deploy", State: "succeeded", Created: at, Updated: at}))
	job := `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,params,next_run_ms,created_ms,updated_ms) VALUES(?,?,?,?,?,?,?,0,0,0)`
	exec(job, "job_done", "deploy", "k_done", "consumer", "cns_target", "succeeded", `{}`)
	exec(job, "job_failed", "deploy", "k_failed", "certificate", "cert", "failed", `{"plan":"cns_target"}`)
	exec(job, "job_other", "deploy", "k_other", "certificate", "cert", "queued", `{"plan":"cns_other"}`)
	approval := `INSERT INTO approvals(id,kind,state,action,objects,created_by,created_ms,expires_ms) VALUES(?,'single_use',?,'pair',?,'u',0,?)`
	target := `[{"type":"certificate","id":"cert"},{"type":"consumer","id":"cns_target"}]`
	exec(approval, "apr_used", "used", target, Ms(at.Add(time.Hour)))
	exec(approval, "apr_revoked", "revoked", target, Ms(at.Add(time.Hour)))
	exec(approval, "apr_expired", "active", target, Ms(at))
	exec(approval, "apr_other", "active", `[{"type":"consumer","id":"cns_other"}]`, Ms(at.Add(time.Hour)))
	exec(approval, "apr_certificate", "active", `[{"type":"certificate","id":"cns_target"}]`, Ms(at.Add(time.Hour)))
	exec(`INSERT INTO users(id,username,password_hash,role,created_ms) VALUES('u','u','x','admin',0)`)
	exec(`INSERT INTO teams(id,name) VALUES('team','team')`)
	request := `INSERT INTO certificate_requests(id,requester_id,team_id,kind,state,environment,production,input,created_ms,updated_ms) VALUES(?,'u','team','new_certificate',?,'lab',0,?,0,0)`
	for _, state := range []string{RequestDone, RequestFailed, RequestRejected} {
		exec(request, "req_"+state, state, `{"consumerId":"cns_target"}`)
	}
	exec(request, "req_other", RequestSubmitted, `{"consumerId":"cns_other"}`)
	exec(request, "req_none", RequestSubmitted, `{"names":["device.test"]}`)
	exec(`INSERT INTO discovery_sightings(id,source_id,place,host,port,protocol,fingerprint,spki_fingerprint,facts,chain_pem,first_seen_ms,last_seen_ms)
		VALUES(?,'network_scan',?,'h',443,'tls',?,'spki','{}','',0,0)`, "s_other", "p_other", "f_other")
	exec(`INSERT INTO discovery_sightings(id,source_id,place,host,port,protocol,fingerprint,spki_fingerprint,facts,chain_pem,first_seen_ms,last_seen_ms)
		VALUES(?,'network_scan',?,'h',443,'tls',?,'spki','{}','',0,0)`, "s_plain", "p_plain", "f_plain")
	must(CreateCertificate(ctx, q, Certificate{ID: "cert2", Name: "cert2", CAProfileID: "ca", Names: []string{"other.test"},
		KeyPolicy: "ecdsa-p256", Environment: EnvLab, Created: at}))
	exec(`INSERT INTO discovery_claims(sighting_id,certificate_id,draft,claimed_ms) VALUES('s_other','cert','{"mode":"bind","consumerId":"cns_other"}',0)`)
	exec(`INSERT INTO discovery_claims(sighting_id,certificate_id,draft,claimed_ms) VALUES('s_plain','cert2','',0)`)
	if u := use("cns_target"); u.InUse() {
		t.Fatalf("finished, revoked, expired or foreign records hold the consumer: %+v", u)
	}
	if u := use("cns_other"); u != (ConsumerUse{Bindings: 1, Deliveries: 1, OpenJobs: 1, OpenRequests: 1, LiveApprovals: 1, DiscoveryDrafts: 1}) {
		t.Fatalf("the other consumer's dependencies were not each counted once: %+v", u)
	}

	// Now one of each for the target.
	exec(`INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,params,created_ms) VALUES('b_target','cns_target','connection','cert','service','{"n":"2"}',0)`)
	must(CreateDeployment(ctx, q, Deployment{ID: "dep_target", VersionID: "version", ConsumerID: "cns_target", CertificateID: "cert",
		Mode: "import", State: "succeeded", Created: at, Updated: at}))
	exec(job, "job_parked", "deploy", "k_parked", "certificate", "cert", "needs_attention", `{"reissue_delivery":"{\"targets\":[{\"consumerId\":\"cns_target\"}]}"}`)
	exec(job, "job_subject", "inspect", "k_subject", "consumer", "cns_target", "queued", `{}`)
	exec(request, "req_target", RequestApproved, `{"consumerId":"cns_target"}`)
	exec(approval, "apr_live", "active", target, Ms(at.Add(time.Minute)))
	exec(`UPDATE discovery_claims SET draft='{"mode":"bind","consumerId":"cns_target"}' WHERE sighting_id='s_plain'`)
	want := ConsumerUse{Bindings: 1, Deliveries: 1, OpenJobs: 2, OpenRequests: 1, LiveApprovals: 1, DiscoveryDrafts: 1}
	if u := use("cns_target"); u != want {
		t.Fatalf("got %+v, want %+v", u, want)
	}
	// The foreign keys are the last line: the row cannot go while a binding or
	// delivery names it, even if a caller skipped the count.
	if err := DeleteConsumer(ctx, q, "cns_target"); err == nil {
		t.Fatal("a consumer with bindings and deliveries was deleted")
	}
	if _, err := GetConsumer(ctx, q, "cns_target"); err != nil {
		t.Fatalf("the refused delete changed the consumer: %v", err)
	}
}

func TestDeleteConsumerRemovesOnlyTheConsumerRow(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	q := open(t).SQL()
	at := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	if err := CreateConnectionProfile(ctx, q, ConnectionProfile{ID: "connection", Name: "device", Adapter: "test", Host: "lab.test", Port: 443, Environment: EnvLab, Created: at}); err != nil {
		t.Fatal(err)
	}
	if err := CreateConsumer(ctx, q, Consumer{ID: "cns", Name: "device", Adapter: "test", ConnectionProfileID: "connection", Environment: EnvLab, Created: at}); err != nil {
		t.Fatal(err)
	}
	if err := DeleteConsumer(ctx, q, "cns"); err != nil {
		t.Fatal(err)
	}
	if _, err := GetConsumer(ctx, q, "cns"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted consumer still readable: %v", err)
	}
	if _, err := GetConnectionProfile(ctx, q, "connection"); err != nil {
		t.Fatalf("the connection went with the consumer: %v", err)
	}
	if err := DeleteConsumer(ctx, q, "cns"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete: %v, want ErrNotFound", err)
	}
}

// A standing renewal approval stores {scope, ...} instead of a list of
// objects. Reading the consumer's use must neither fail on it nor take it for
// a reference: it holds a consumer only through a binding of that consumer it
// lists, and only while it is live. Text in no form the approval service
// writes holds every consumer, since it might name any.
func TestConsumerUseReadsEveryFormOfApproval(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	q := open(t).SQL()
	at := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := q.ExecContext(ctx, query, args...)
		must(err)
	}
	use := func(id string) ConsumerUse {
		t.Helper()
		u, err := GetConsumerUse(ctx, q, id, at)
		must(err)
		return u
	}
	must(CreateCAProfile(ctx, q, CAProfile{ID: "ca", Name: "ca", Environment: EnvLab, Created: at}))
	must(CreateCertificate(ctx, q, Certificate{ID: "cert", Name: "cert", CAProfileID: "ca", Names: []string{"device.test"},
		KeyPolicy: "ecdsa-p256", Environment: EnvLab, Created: at}))
	must(CreateConnectionProfile(ctx, q, ConnectionProfile{ID: "connection", Name: "device", Adapter: "test", Host: "lab.test", Port: 443, Environment: EnvLab, Created: at}))
	for _, id := range []string{"cns_target", "cns_other", "cns_free"} {
		must(CreateConsumer(ctx, q, Consumer{ID: id, Name: id, Adapter: "test", ConnectionProfileID: "connection", Environment: EnvLab, Created: at}))
	}
	exec(`INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,created_ms) VALUES('b_other','cns_other','connection','cert','service',0)`)
	approval := `INSERT INTO approvals(id,kind,state,action,objects,certificate_id,binding_ids,actions,created_by,created_ms,expires_ms,superseded_by) VALUES(?,?,?,?,?,'cert',?,'["renew","deliver"]','u',0,?,?)`
	live, noEnd := Ms(at.Add(time.Hour)), int64(0)
	record := `{"scope":"0f1e","confirmedBy":"u"}`

	// Live standing renewal approvals of another consumer's binding, with and
	// without an end date, and every finished state of one.
	exec(approval, "std_other", "standing", "active", "", record, `["b_other"]`, live, "")
	exec(approval, "std_other_noend", "standing", "active", "", `{"scope":"0f1e","pairingCheck":"ab"}`, `["b_other"]`, noEnd, "")
	exec(approval, "std_revoked", "standing", "revoked", "", record, `["b_other"]`, live, "")
	exec(approval, "std_expired", "standing", "active", "", record, `["b_other"]`, Ms(at), "")
	exec(approval, "std_superseded", "standing", "active", "", record, `["b_other"]`, live, "std_other")
	// An ACME enrollment grant is standing too, with a list of objects.
	exec(approval, "std_acme", "standing", "active", "acme_enroll", `[{"type":"acme_profile","id":"acme"}]`, `null`, live, "")
	// A single-use approval of the other consumer, in its usual form.
	exec(approval, "su_other", "single_use", "active", "deliver", `[{"type":"certificate","id":"cert"},{"type":"consumer","id":"cns_other"}]`, `null`, live, "")

	if u := use("cns_target"); u.InUse() {
		t.Fatalf("approvals of another consumer hold this one: %+v", u)
	}
	if u := use("cns_other"); u.LiveApprovals != 3 || u.UnreadableApprovals != 0 {
		t.Fatalf("the other consumer's live approvals (two standing, one single-use): %+v", u)
	}

	// The target's own: a binding the standing approval lists, and a
	// single-use approval that names one of its bindings.
	exec(`INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,params,created_ms) VALUES('b_target','cns_target','connection','cert','service','{"n":"2"}',0)`)
	exec(approval, "std_target", "standing", "active", "", record, `["b_other","b_target"]`, noEnd, "")
	exec(approval, "su_binding", "single_use", "active", "rollback", `[{"type":"deployment","id":"dep"},{"type":"binding","id":"b_target"}]`, `null`, live, "")
	if u := use("cns_target"); u != (ConsumerUse{Bindings: 1, LiveApprovals: 2}) {
		t.Fatalf("the target's own approvals: %+v", u)
	}
	exec(approval, "su_first", "single_use", "active", "first_delivery", `[{"type":"binding","id":"b_target"}]`, `["b_target"]`, noEnd, "")
	exec(approval, "su_ended", "single_use", "active", "deliver", `[{"type":"consumer","id":"cns_target"}]`, `null`, noEnd, "")
	if u := use("cns_target"); u != (ConsumerUse{Bindings: 1, LiveApprovals: 3}) {
		t.Fatalf("with an approval of a first delivery, which has no end date: %+v", u)
	}
	exec(`UPDATE approvals SET state='revoked' WHERE id IN ('std_target','su_binding','su_first')`)
	exec(`DELETE FROM bindings WHERE id='b_target'`)
	if u := use("cns_target"); u.InUse() {
		t.Fatalf("revoked approvals hold the consumer: %+v", u)
	}

	// Text in no known form, live: it holds every consumer, and says so.
	for _, bad := range []struct{ id, kind, action, objects, bindings string }{
		{"bad_scalar", "single_use", "deliver", `["cns_target"]`, `null`},
		{"bad_text", "single_use", "deliver", `not json`, `null`},
		{"bad_record", "single_use", "deliver", record, `null`},
		{"bad_bindings", "standing", "", record, `{"b":"x"}`},
		{"bad_field", "standing", "", `{"scope":"x","consumer":"cns_target"}`, `null`},
	} {
		t.Run(bad.id, func(t *testing.T) {
			exec(approval, bad.id, bad.kind, "active", bad.action, bad.objects, bad.bindings, live, "")
			for _, id := range []string{"cns_target", "cns_free"} {
				if u := use(id); u.LiveApprovals != 1 || u.UnreadableApprovals != 1 || !u.InUse() {
					t.Fatalf("%s with an unreadable approval: %+v", id, u)
				}
			}
			exec(`UPDATE approvals SET expires_ms=? WHERE id=?`, Ms(at), bad.id)
			if u := use("cns_free"); u.InUse() {
				t.Fatalf("an expired unreadable approval still holds: %+v", u)
			}
		})
	}
}

// One rule says whether a service reload is settled.
func TestOpenServiceApply(t *testing.T) {
	t.Parallel()
	q := open(t).SQL()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := q.ExecContext(t.Context(), query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms) VALUES('j','deploy','j','deployment','d','succeeded',0,0,0)`)
	for _, tc := range []struct {
		states []string // in the order the job recorded them for one place
		open   int
	}{
		{[]string{"intended"}, 1},
		{[]string{"applied"}, 0},
		{[]string{"confirmed"}, 0},
		{[]string{"superseded"}, 0},
		{[]string{"restart"}, 1},
		{[]string{"restart", "intended"}, 1},
		{[]string{"restart", "applied"}, 0},
	} {
		exec(`DELETE FROM service_apply_journal`)
		for i, state := range tc.states {
			exec(`INSERT INTO service_apply_journal(intent_id,job_id,binding_id,selection,state,intended_ms) VALUES(?,'j','b','s',?,1)`, i, state)
		}
		// The restart of another place settles nothing here.
		exec(`INSERT INTO service_apply_journal(intent_id,job_id,binding_id,selection,state,intended_ms) VALUES('other','j','c','s','applied',1)`)
		var n int
		if err := q.QueryRowContext(t.Context(), `SELECT count(*) FROM service_apply_journal a WHERE `+OpenServiceApply).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != tc.open {
			t.Errorf("%v: %d open, want %d", tc.states, n, tc.open)
		}
	}
}
