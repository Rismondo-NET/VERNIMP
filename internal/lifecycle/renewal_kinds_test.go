package lifecycle

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// renewalKinds has a certificate of every kind and state that makes a renewal
// plan or its approval differ. It returns them with their newest versions and
// how each is planned: the source of the plan, its problem and the approval gap.
func renewalKinds(t *testing.T) (*initFixture, []store.Certificate, map[string]store.VersionHead, map[string][3]string) {
	f := defaultFixture(t)
	ctx, q, now := t.Context(), f.db.SQL(), f.clk.Now()
	f.exec(`DELETE FROM bindings`)
	f.exec(`UPDATE certificates SET archived=1,paused=1`)
	f.exec(`UPDATE consumers SET environment='production'`)
	const directory = "https://acme.invalid/directory"
	for id, source := range map[string]string{"acme": store.CASourceACME, "ahead": store.CASourceACME, "lab": store.CASourceACME,
		"adcs": store.CASourceADCS, "internal": store.CASourceVernimp, "manual": store.CASourceManual} {
		env := store.EnvProduction
		if id == "lab" || id == "manual" {
			env = store.EnvLab
		}
		f.must(store.CreateCAProfile(ctx, q, store.CAProfile{ID: id, Name: id, Environment: env, Source: source, Created: now}))
		f.exec(`UPDATE ca_profiles SET directory_url=?,account_url='https://acme.invalid/account' WHERE id=?`, directory+"/"+id, id)
	}
	f.must(store.PutADCSProfile(ctx, q, "adcs", store.ADCSProfile{HostID: "host", RenewalDays: 40}, false))
	f.exec(`INSERT INTO certificate_templates(id,ca_profile_id,name) VALUES('web','internal','Web server')`)
	f.exec(`INSERT INTO certificate_template_versions(id,template_id,version,policy) VALUES('web-1','web',1,'{}'),('web-2','web',2,'{}')`)
	// The clock is two days ahead of this CA.
	f.must(store.AddCATimeObservation(ctx, q, "ahead", store.CATimeObservation{Sent: now, Received: now, Date: now.Add(-2 * testDay)}, 16))

	want := map[string][3]string{}
	add := func(id, ca string, plan [3]string, change func(*store.Certificate)) {
		c := store.Certificate{ID: id, Name: id, Names: []string{id + ".example.test"}, CAProfileID: ca, Environment: store.EnvLab, KeyPolicy: "ecdsa-p256", Created: now}
		if change != nil {
			change(&c)
		}
		f.must(store.CreateCertificate(ctx, q, c))
		want[id] = plan
	}
	// version stores one as an unattended order of the CA would, sent at nb+late.
	version := func(cert, id string, nb time.Time, lifetime, late time.Duration) {
		var ca string
		f.must(q.QueryRowContext(ctx, `SELECT ca_profile_id FROM certificates WHERE id=?`, cert).Scan(&ca))
		at := nb.Add(late)
		f.must(store.CreateVersion(ctx, q, store.Version{ID: id, CertificateID: cert, OrderID: id, LeafPEM: "-", ChainPEM: "-", KeySecretID: "key",
			Fingerprint: id, NotBefore: nb, NotAfter: nb.Add(lifetime), Serial: id, Created: at, Received: at}))
		f.exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,params,next_run_ms,created_ms,updated_ms)
			VALUES('j-'||?1,'issue','k-'||?1,'certificate',?2,'succeeded',json_object('action','renew'),?3,?3,?3)`, id, cert, store.Ms(at))
		f.exec(`INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,finalize_sent_ms,created_ms,updated_ms,directory_url,account_url)
			VALUES(?1,?2,'j-'||?1,?3,'valid','key',?4,?4,?4,?5,'https://acme.invalid/account')`, id, cert, ca, store.Ms(at), directory+"/"+ca)
	}
	bind := func(cert, consumer, kind string) {
		f.must(store.CreateBinding(ctx, q, store.Binding{ID: cert + "-" + consumer, ConsumerID: consumer, ConnectionProfileID: "conn", CertificateID: cert, Kind: kind,
			Params: map[string]string{"site": cert + " " + consumer}, Endpoints: []store.Endpoint{{Host: cert + ".example.test", Port: 443}}, Created: now}))
	}
	const day, life = testDay, 90 * testDay
	recent := now.Add(-10 * day)
	order := [3]string{"fraction", "", approval.ActionRenew}
	covered := [3]string{"fraction", "", ""}
	days := func(n int) func(*store.Certificate) { return func(c *store.Certificate) { c.RenewBeforeDays = n } }

	add("plain", "acme", order, nil)
	add("lab-only", "lab", covered, nil)
	add("internal", "internal", order, nil)
	add("pinned", "internal", covered, func(c *store.Certificate) { c.TemplateID, c.TemplateVersionID = "web", "web-1" })
	add("template", "adcs", [3]string{"template", "", approval.ActionRenew}, nil)
	add("template-days", "adcs", [3]string{"override", "", approval.ActionRenew}, days(30))
	add("days", "acme", [3]string{"override", "", approval.ActionRenew}, days(30))
	add("days-unfit", "acme", order, days(300))
	add("manual", "manual", [3]string{store.CASourceManual, "", ""}, days(30))
	add("paused", "acme", covered, func(c *store.Certificate) { c.Paused = true })
	add("delivered", "acme", [3]string{"fraction", "", "both"}, nil)
	add("covered", "acme", covered, nil)
	add("half-covered", "acme", [3]string{"fraction", "", approval.ActionDeliver}, nil)
	add("ends-early", "acme", order, nil)
	add("changed-since", "acme", order, nil)
	add("window", "acme", [3]string{"ari", "", approval.ActionRenew}, nil)
	for _, id := range slices.Sorted(maps.Keys(want)) {
		version(id, "v-"+id, recent, life, time.Minute)
	}
	add("unissued", "acme", [3]string{}, nil)
	f.exec(`INSERT INTO renewal_info(version_id,next_read_ms,read_ms,window_start_ms,window_end_ms,pick_ms) VALUES('v-window',0,?,?,?,?)`,
		store.Ms(now), store.Ms(recent.Add(40*day)), store.Ms(recent.Add(50*day)), store.Ms(recent.Add(45*day)))

	// The CA asks for a replacement at once, the first and the second time.
	early := func(id string) {
		f.exec(`INSERT INTO renewal_info(version_id,next_read_ms,read_ms,window_start_ms,window_end_ms,pick_ms) VALUES(?,0,?,?,?,?)`,
			id, store.Ms(now), store.Ms(recent), store.Ms(recent.Add(day)), store.Ms(recent.Add(time.Hour)))
	}
	add("early", "acme", [3]string{"ari", "", approval.ActionRenew}, nil)
	version("early", "early-1", recent, life, time.Minute)
	early("early-1")
	add("early-again", "acme", [3]string{"fraction", conditionRenewalTooSoon, approval.ActionRenew}, nil)
	version("early-again", "again-1", recent.Add(-9*day), life, time.Minute)
	version("early-again", "again-2", recent, life, time.Minute)
	f.exec(`UPDATE versions SET early_replacement=1 WHERE id='again-1'`)
	f.exec(`UPDATE jobs SET params='{}' WHERE id='j-again-1'`) // or the limit of unattended orders applies as well
	early("again-2")

	// Renewals that gain nothing, one shorter one, and two in a row.
	add("capped", "acme", [3]string{"held", conditionRenewalNotExtended, ""}, nil)
	version("capped", "capped-1", now.Add(-60*day), 100*day, time.Minute)
	version("capped", "capped-2", now.Add(-20*day), 60*day, time.Minute)
	add("shorter", "acme", order, nil)
	version("shorter", "shorter-1", now.Add(-60*day), 100*day, time.Minute)
	version("shorter", "shorter-2", now.Add(-5*day), 40*day, time.Minute)
	add("shorter-twice", "acme", [3]string{"held", conditionRenewalNotExtended, ""}, nil)
	version("shorter-twice", "twice-1", now.Add(-90*day), 130*day, time.Minute)
	version("shorter-twice", "twice-2", now.Add(-50*day), 88*day, time.Minute)
	version("shorter-twice", "twice-3", now.Add(-5*day), 40*day, time.Minute)

	// Clocks: the CA's dates disagree, a set-back was seen, the CA's time says
	// ahead, and too many orders for one set of names.
	add("disagrees", "acme", order, nil)
	version("disagrees", "disagrees-1", now.Add(-20*day), life, 12*day)
	add("set-back", "acme", order, nil)
	version("set-back", "set-back-1", now.Add(-20*day), life, 12*day)
	f.exec(`UPDATE versions SET clock_disagreement_ms=1,clock_setback_ms=1 WHERE id='set-back-1'`)
	add("ahead", "ahead", order, nil)
	version("ahead", "ahead-1", now.Add(-22*day), life, 2*day)
	limited := func(c *store.Certificate) { c.Names = []string{"Shared.example.test", "other.example.test"} }
	stop := [3]string{"fraction", "clock_offset", approval.ActionRenew}
	for _, id := range []string{"names-1", "names-2", "names-3", "names-4"} {
		add(id, "acme", order, limited)
		version(id, id, now.Add(-day), life, time.Minute)
	}
	add("names-due", "acme", stop, limited)
	version("names-due", "names-due-1", now.Add(-80*day), life, time.Minute)
	add("too-often", "acme", stop, nil)
	version("too-often", "often-0", now.Add(-30*day), life, time.Minute)
	for i, id := range []string{"often-1", "often-2"} {
		version("too-often", id, now.Add(time.Duration(i-3)*day), life+time.Duration(i)*day, time.Minute)
	}

	// A requester's key that became known.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.must(err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{"leaked.example.test"}}, key)
	f.must(err)
	print, err := pki.PublicKeyFingerprint(key.Public())
	f.must(err)
	add("leaked", "acme", [3]string{"held", "leaked_key", ""}, nil)
	version("leaked", "leaked-1", recent, life, time.Minute)
	f.exec(`INSERT INTO certificate_public_csrs(certificate_id,der) VALUES('leaked',?)`, der)
	f.exec(`INSERT INTO leaked_keys(certificate_id,key_sha256,reported_ms,reported_by) VALUES('leaked',?,1,'admin')`, print)

	f.must(store.CreateConsumer(ctx, q, store.Consumer{ID: "asleep", Name: "Asleep", Adapter: "inittest", ConnectionProfileID: "conn", Environment: store.EnvProduction, Paused: true, Created: now}))
	for _, id := range []string{"delivered", "covered", "half-covered"} {
		bind(id, "cons", "ldaps")
		bind(id, "asleep", "ldaps")
	}
	grant := func(id string, end time.Time, bindings []string, actions ...string) {
		c, err := store.GetCertificate(ctx, q, id)
		f.must(err)
		hash, _, err := approval.StandingReplacement(ctx, q, c, now)
		f.must(err)
		_, err = f.s.Approvals.Create(ctx, "admin", approval.CreateInput{Kind: approval.Standing, CertificateID: id, ScopeHash: hash, End: end, BindingIDs: bindings, Actions: actions})
		f.must(err)
	}
	f.s.Approvals.Preflights = nil
	grant("covered", now.Add(300*day), []string{"covered-cons"}, approval.ActionRenew, approval.ActionDeliver)
	grant("half-covered", now.Add(300*day), nil, approval.ActionRenew)
	grant("pinned", now.Add(300*day), nil, approval.ActionRenew)
	grant("ends-early", now.Add(day), nil, approval.ActionRenew)
	grant("changed-since", now.Add(300*day), nil, approval.ActionRenew)
	f.exec(`UPDATE certificates SET names='["renamed.example.test"]' WHERE id='changed-since'`)

	certs, err := store.ListCertificates(ctx, q)
	f.must(err)
	certs = slices.DeleteFunc(certs, func(c store.Certificate) bool { return c.Archived })
	ids := make([]string, len(certs))
	for i, c := range certs {
		ids[i] = c.ID
	}
	heads, err := store.CertificateVersionHeads(ctx, q, ids)
	f.must(err)
	return f, certs, heads, want
}
