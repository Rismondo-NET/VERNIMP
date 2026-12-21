package store

import (
	"database/sql"
	"fmt"
	"strings"
	"testing"
)

// acmeStock is an invented ACME inventory: one staging CA with a registered
// account, a DNS profile, a device and its consumer, a certificate paired with
// it, a standing renewal grant, an issued version and its verified delivery.
type acmeStock struct {
	ca, dns, con, cns, crt, bnd, pair, apv, issue, deploy, ord, ver, dep, key, fp string
}

func acmeStockEvent(actor, action, kind, id string, detail any) splitLoginEvent {
	e := localSplitLogin()
	e.actor, e.action, e.kind, e.id, e.detail = actor, action, kind, id, JSONString(detail)
	return e
}

// acmeSplitWork writes the rows the lifecycle, issuer and deployer write and
// returns the events between sign-in and sign-out.
func acmeSplitWork(t *testing.T, f inactiveFixture, tx *sql.Tx) (acmeStock, []splitLoginEvent) {
	t.Helper()
	ctx := t.Context()
	s := acmeStock{ca: NewID("ca"), dns: NewID("dns"), con: NewID("con"), cns: NewID("cns"), crt: NewID("crt"),
		bnd: NewID("bnd"), pair: NewID("apv"), apv: NewID("apv"), issue: NewID("job"), deploy: NewID("job"), ord: NewID("ord"),
		ver: NewID("ver"), dep: NewID("dep"), fp: strings.Repeat("c", 64)}
	exec := func(q string, args ...any) {
		t.Helper()
		_, err := tx.ExecContext(ctx, q, args...)
		platformOK(t, err)
	}
	secret := func(owner, purpose string) string {
		id := NewID("sec")
		exec(`INSERT INTO secrets VALUES(?,?,?,1,randomblob(60),randomblob(64),2)`, id, owner, purpose)
		sealTransferFixture(t, tx, id, f.transferFixture.source)
		return id
	}
	account, credential, token := secret(s.ca, "acme-account-key"), secret(s.dns, "dns-credential"), secret(s.con, "device-token")
	s.key = secret(s.ord, "certificate-key")
	const dir = "https://acme.example.test/directory"
	exec(`INSERT INTO ca_profiles(id,name,directory_url,environment,account_url,account_key_secret_id,created_ms,source)
		VALUES(?,'Staging ACME',?,'staging','https://acme.example.test/acct/7',?,2,'acme')`, s.ca, dir, account)
	exec(`INSERT INTO dns_profiles(id,name,provider,credential_secret_id,zones,environment,created_ms)
		VALUES(?,'Example zone','rfc2136',?,'["example.test"]','staging',2)`, s.dns, credential)
	exec(`INSERT INTO connection_profiles(id,name,adapter,host,port,auth_secret_id,environment,created_ms)
		VALUES(?,'Edge firewall','fortios','fw.example.test',443,?,'staging',2)`, s.con, token)
	exec(`INSERT INTO consumers(id,name,adapter,environment,created_ms,connection_profile_id)
		VALUES(?,'Edge admin','fortios','staging',2,?)`, s.cns, s.con)
	exec(`INSERT INTO certificates(id,name,names,ca_profile_id,dns_profile_ids,key_policy,renew_before_days,environment,created_ms)
		VALUES(?,'Edge','["www.example.test"]',?,?,'ecdsa-p256',30,'staging',2)`, s.crt, s.ca, JSONString([]string{s.dns}))
	exec(`INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,params,endpoints,created_ms)
		VALUES(?,?,?,?,'https','{}','[]',2)`, s.bnd, s.cns, s.con, s.crt)
	exec(`INSERT INTO approvals(id,kind,state,action,objects,certificate_id,binding_ids,actions,created_by,created_ms,expires_ms,used_ms,used_by)
		VALUES(?,'single_use','used','pair',?,'','null','null',?,2,9,2,?)`, s.pair, JSONString([]map[string]string{
		{"type": "certificate", "id": s.crt}, {"type": "consumer", "id": s.cns}, {"type": "binding_place", "id": "https {}"}}),
		splitAdminNamed, "binding:"+s.bnd)
	exec(`INSERT INTO approvals(id,kind,state,action,objects,certificate_id,ca_profile_id,binding_ids,actions,created_by,created_ms,expires_ms)
		VALUES(?,'standing','active','',?,?,?,?,'["renew","deliver"]',?,2,0)`,
		s.apv, JSONString(map[string]string{"scope": strings.Repeat("d", 64)}), s.crt, s.ca, JSONString([]string{s.bnd}), splitAdminNamed)
	exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms,approval_id)
		VALUES(?,'issue',?,'certificate',?,'succeeded',2,2,2,?)`, s.issue, "issue:"+s.crt, s.crt, s.apv)
	exec(`INSERT INTO steps(job_id,seq,name,state,idempotency_key) VALUES(?,1,'order','succeeded','order:1')`, s.issue)
	exec(`INSERT INTO journal(job_id,step,attempt,event,at_ms) VALUES(?,'order',1,'outcome',2)`, s.issue)
	exec(`INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,finalize_sent_ms,created_ms,updated_ms,directory_url)
		VALUES(?,?,?,?,'valid',?,2,2,2,?)`, s.ord, s.crt, s.issue, s.ca, s.key, dir)
	exec(`INSERT INTO dns_records(id,order_id,dns_profile_id,name,value,state,created_ms,updated_ms)
		VALUES(?,?,?,'_acme-challenge.www.example.test.','token','removed',2,2)`, NewID("rec"), s.ord, s.dns)
	platformOK(t, CreateVersion(ctx, tx, Version{ID: s.ver, CertificateID: s.crt, OrderID: s.ord, KeySecretID: s.key,
		LeafPEM: "leaf", ChainPEM: "chain", Fingerprint: s.fp, Serial: "2a", NotBefore: T(0), NotAfter: T(6912000000), Created: T(2)}))
	exec(`INSERT INTO renewal_info(version_id,next_read_ms) VALUES(?,2)`, s.ver)
	exec(`INSERT INTO ca_time_observations(ca_profile_id,sent_ms,received_ms,date_ms) VALUES(?,2,2,2)`, s.ca)
	exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms,approval_id)
		VALUES(?,'deploy',?,'deployment',?,'succeeded',2,2,2,?)`, s.deploy, "deploy:"+s.dep, s.dep, s.apv)
	exec(`INSERT INTO deployments(id,version_id,consumer_id,certificate_id,job_id,stage,state,created_ms,updated_ms,verified_ms)
		VALUES(?,?,?,?,?,'verified','succeeded',2,2,2)`, s.dep, s.ver, s.cns, s.crt, s.deploy)
	exec(`INSERT INTO deployment_bindings(deployment_id,binding_key,binding_id,kind,state) VALUES(?,'https',?,'https','verified')`, s.dep, s.bnd)
	exec(`INSERT INTO observations(id,deployment_id,binding_id,host,port,sni,checked_ms,served_leaf_fp,fingerprint_match,expected_fp)
		VALUES(?,?,?,'fw.example.test',443,'www.example.test',2,?,1,?)`, NewID("obs"), s.dep, s.bnd, s.fp, s.fp)
	exec(`UPDATE connection_profiles SET pins=? WHERE id=?`, JSONString(acmePins()[1:]), s.con)
	exec(`INSERT INTO certificate_caa_evidence(certificate_id,checked_ms,results) VALUES(?,2,'[]')`, s.crt)
	exec(`INSERT INTO alerts(id,object_type,object_id,condition,state,message,opened_ms,updated_ms,closed_ms)
		VALUES(?,'system','backup','backup_stale','closed','Backup needed',2,2,2)`, NewID("alr"))
	var inst string
	platformOK(t, tx.QueryRowContext(ctx, `SELECT instance_id FROM instance WHERE id=1`).Scan(&inst))
	alert := NewID("alr")
	exec(`INSERT INTO alerts(id,object_type,object_id,condition,state,message,opened_ms,updated_ms,closed_ms)
		VALUES(?,'certificate',?,'renewal_failed','closed','Renewal failed',2,2,2)`, alert, s.crt)

	admin, system := splitAdminNamed, "system"
	pins := acmePins()
	work := []splitLoginEvent{
		acmeStockEvent(admin, "ca_profile.created", "ca_profile", s.ca, map[string]any{"name": "Staging ACME", "environment": "staging",
			"directory_url": dir, "catalogue": "", "eab": false, "private_directory": false}),
		acmeStockEvent(admin, "dns_profile.created", "dns_profile", s.dns, map[string]any{"name": "Example zone", "provider": "rfc2136",
			"environment": "staging", "zones": []string{"example.test"}}),
		acmeStockEvent(admin, "connection_profile.created", "connection_profile", s.con, map[string]any{"name": "Edge firewall",
			"adapter": "fortios", "host": "fw.example.test", "port": 443, "environment": "staging"}),
		acmeStockEvent(admin, "consumer.created", "consumer", s.cns, map[string]any{"name": "Edge admin", "adapter": "fortios", "environment": "staging"}),
		acmeStockEvent(admin, "certificate.created", "certificate", s.crt, map[string]any{"name": "Edge", "names": []string{"www.example.test"},
			"environment": "staging", "dns_profiles": []string{s.dns}, "dns_plan": []any{}}),
		// The pairing grant as the console writes it (approval.Service.Create).
		acmeStockEvent(admin, "approval.created", "approval", s.pair, map[string]any{"kind": "single_use", "action": "pair",
			"actions": nil, "bindings": nil, "certificate": "", "expires_ms": 9, "reason": "pair edge",
			"authenticated_ms": 2, "authentication": "password", "authentication_reused": false,
			"objects": []map[string]string{{"type": "certificate", "id": s.crt}, {"type": "consumer", "id": s.cns}, {"type": "binding_place", "id": "https {}"}}}),
		acmeStockEvent(admin, "approval.used", "approval", s.pair, map[string]any{"kind": "single_use", "action": "pair", "used_by": "binding:" + s.bnd,
			"named": []map[string]string{{"type": "binding_place", "id": "https {}"}, {"type": "certificate", "id": s.crt}, {"type": "consumer", "id": s.cns}}}),
		acmeStockEvent(admin, "binding.created", "binding", s.bnd, map[string]any{"consumer": s.cns, "certificate": s.crt, "kind": "https",
			"params": map[string]string{}, "receives_private_key": true, "first_delivery": ""}),
		acmeStockEvent(admin, "approval.created", "approval", s.apv, map[string]any{"kind": "standing", "action": "", "objects": nil,
			"certificate": s.crt, "bindings": []string{s.bnd}, "actions": []string{"renew", "deliver"}, "expires_ms": nil, "reason": ""}),
		acmeStockEvent(system, "approval.used", "approval", s.apv, map[string]any{"kind": "standing", "action": "renew", "used_by": s.issue, "named": nil}),
		acmeStockEvent(system, "job.submitted", "job", s.issue, map[string]any{"kind": "issue", "subject_type": "certificate", "subject_id": s.crt}),
		acmeStockEvent(system, "acme.account.registered", "ca_profile", s.ca, map[string]any{}),
		acmeStockEvent(system, "acme.caa.unchecked", "certificate", s.crt, map[string]any{"job": s.issue,
			"warnings": []string{"www.example.test: CAA could not be checked."}}),
		acmeStockEvent(system, "acme.order.intended", "certificate", s.crt, map[string]any{"order": s.ord, "job": s.issue, "ca": s.ca}),
		acmeStockEvent(system, "dns.record.created", "dns_profile", s.dns, map[string]any{"name": "_acme-challenge.www.example.test.",
			"order": s.ord, "domain": "www.example.test", "via_cname": false}),
		acmeStockEvent(system, "acme.finalize.intended", "certificate", s.crt, map[string]any{"order": s.ord, "job": s.issue}),
		acmeStockEvent(system, "version.issued", "certificate", s.crt, map[string]any{"version": s.ver, "fingerprint": s.fp, "not_after": "1970-03-22T00:00:00Z"}),
		acmeStockEvent(system, "dns.record.removed", "dns_profile", s.dns, map[string]any{"name": "_acme-challenge.www.example.test.", "order": s.ord}),
		acmeStockEvent(system, "job.succeeded", "job", s.issue, map[string]any{"kind": "issue", "step": "", "error": ""}),
		acmeStockEvent(system, "alert.opened", "certificate", s.crt, map[string]any{"condition": "renewal_failed"}),
		acmeStockEvent(system, "alert.closed", "certificate", s.crt, map[string]any{"condition": "renewal_failed"}),
		acmeStockEvent(system, "approval.used", "approval", s.apv, map[string]any{"kind": "standing", "action": "deliver", "used_by": s.deploy, "named": nil}),
		acmeStockEvent(system, "job.submitted", "job", s.deploy, map[string]any{"kind": "deploy", "subject_type": "deployment", "subject_id": s.dep}),
		acmeStockEvent(system, "deployment.staged", "deployment", s.dep, map[string]any{"consumer": s.cns, "version": s.ver}),
		acmeStockEvent(system, "deployment.imported", "deployment", s.dep, map[string]any{"consumer": s.cns, "version": s.ver}),
		acmeStockEvent(system, "connection.pins.handover", "connection_profile", s.con, map[string]any{"pins": pins}),
		acmeStockEvent(system, "connection.pins.replaced", "connection_profile", s.con, map[string]any{"pins": pins[1:]}),
		acmeStockEvent(system, "deployment.bound", "deployment", s.dep, map[string]any{"consumer": s.cns, "version": s.ver}),
		acmeStockEvent(system, "deployment.verified", "deployment", s.dep, map[string]any{"consumer": s.cns, "version": s.ver}),
		acmeStockEvent(system, "deployment.state", "deployment", s.dep, map[string]any{"consumer": s.cns, "from": "verifying", "stage": "verified", "to": "succeeded"}),
		acmeStockEvent(system, "binding.probed", "binding", s.bnd, map[string]any{"match": true}),
		acmeStockEvent(system, "job.succeeded", "job", s.deploy, map[string]any{"kind": "deploy", "step": "", "error": ""}),
		acmeStockEvent(system, "alert.opened", "system", "backup", map[string]any{"condition": "backup_stale"}),
		acmeStockEvent(admin, "backup.requested", "instance", inst, map[string]any{}),
	}
	// The sign-in precedes the work: work[i] is audit seq i+7 and its fixture
	// hash is the one appendUsedSplit gives that position.
	request := int64(len(work) + 6)
	return s, append(work,
		acmeStockEvent(admin, "backup.created", "instance", inst, map[string]any{"authenticated": true, "created_at": "1970-01-01T00:00:00Z",
			"head_hash": fmt.Sprintf("%064x", request), "head_rows": request, "head_seq": request,
			"name": "vernimp-" + inst + "-19700101T000000Z-0a1b2c.vbackup", "size_bytes": 4096}),
		acmeStockEvent(system, "alert.closed", "system", "backup", map[string]any{"condition": "backup_stale"}))
}

// acmePins are invented management-key pins: the handover adds the first,
// the replacement retires it.
func acmePins() []string {
	return []string{strings.Repeat("1", 64), strings.Repeat("2", 64)}
}

func acmeSplitFixture(t *testing.T, f inactiveFixture, tx *sql.Tx) []splitLoginEvent {
	t.Helper()
	_, work := acmeSplitWork(t, f, tx)
	_, err := tx.ExecContext(t.Context(), usedSplitSession)
	platformOK(t, err)
	in, out, last := usedSplitEvents()
	return append(append([]splitLoginEvent{in}, work...), out, last)
}

// The ACME stock and the manual profile in one history, as an installation
// that used both carries them.
func acmeManualSplitFixture(t *testing.T, f inactiveFixture, tx *sql.Tx) []splitLoginEvent {
	t.Helper()
	_, work := acmeSplitWork(t, f, tx)
	in, out, _ := usedSplitEvents()
	return append(append(append([]splitLoginEvent{in}, work...), out), manualSplitFixture(t, f, tx)...)
}

var acmeSplitDrift = map[string]string{
	"ca-directory": "UPDATE ca_profiles SET directory_url='https://other.example.test/dir' WHERE source='acme'",
	"ca-account":   "UPDATE ca_profiles SET account_url='' WHERE source='acme'",
	"ca-key-owner": "UPDATE secrets SET object_id='other' WHERE purpose='acme-account-key'",
	"dns-zones":    `UPDATE dns_profiles SET zones='["other.test"]'`,
	"device-host":  "UPDATE connection_profiles SET host='other.example.test'",
	"device-key":   "UPDATE secrets SET purpose='supplied_secret' WHERE purpose='device-token'",
	"consumer":     "UPDATE consumers SET paused=1",
	"names":        `UPDATE certificates SET names='["other.example.test"]' WHERE ca_profile_id IN (SELECT id FROM ca_profiles WHERE source='acme')`,
	"binding":      "UPDATE bindings SET kind='ssh'",
	"grant-scope":  `UPDATE approvals SET binding_ids='["bnd_000000000000000000000000"]' WHERE kind='standing'`,
	"grant-action": `UPDATE approvals SET actions='["renew","export_key"]' WHERE kind='standing'`,
	"grant-revive": `UPDATE approvals SET superseded_by='apv_000000000000000000000000' WHERE kind='standing'`,
	"grant-other":  `UPDATE approvals SET objects=json_set(objects,'$.confirmedBy','usr_000000000000000000000000') WHERE kind='standing'`,
	"job-open":     "UPDATE jobs SET state='queued' WHERE kind='issue'",
	"job-grant":    "UPDATE jobs SET approval_id='' WHERE kind='deploy'",
	"step-open":    "UPDATE steps SET state='unknown'",
	"order-open":   "UPDATE acme_orders SET state='finalizing'",
	"order-key":    "UPDATE acme_orders SET key_secret_id=''",
	"record-open":  "UPDATE dns_records SET state='created'",
	"version-fp":   "UPDATE versions SET fingerprint=lower(hex(randomblob(32))) WHERE order_id IN (SELECT id FROM acme_orders)",
	"version-key":  "UPDATE versions SET key_secret_id=(SELECT id FROM secrets WHERE purpose='device-token') WHERE order_id IN (SELECT id FROM acme_orders)",
	"delivery":     "UPDATE deployments SET state='needs_attention'",
	"place":        "UPDATE deployment_bindings SET state='binding'",
	"alert":        "UPDATE alerts SET state='open',closed_ms=NULL",
	"extra-job": `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms)
		SELECT 'job_000000000000000000000000',kind,'extra',subject_type,subject_id,state,2,2,2 FROM jobs WHERE kind='issue'`,
	"extra-key": "INSERT INTO secrets VALUES('sec_0000000000000000000000ff','other','certificate-key',1,randomblob(60),randomblob(64),2)",
	"extra-grant": `INSERT INTO approvals(id,kind,state,action,created_by,created_ms,expires_ms)
		VALUES('apv_000000000000000000000000','single_use','used','issue',(SELECT id FROM users),2,9)`,
	"orphan-obs": `INSERT INTO observations(id,deployment_id,binding_id,host,port,sni,checked_ms)
		SELECT 'obs_000000000000000000000000',deployment_id,'other',host,port,sni,checked_ms FROM observations`,
}

func TestSplitUsedACMEPhases(t *testing.T) {
	t.Parallel()
	acmeSplitPhases(t, acmeSplitFixture, acmeSplitDrift, []string{"grant-scope", "job-open", "extra-key", "alert"})
}

func TestSplitUsedACMEWithManualPhases(t *testing.T) {
	t.Parallel()
	drift := map[string]string{
		"names": acmeSplitDrift["names"], "order-key": acmeSplitDrift["order-key"],
		"manual-trust": "UPDATE manual_certificate_requests SET chain_trust='untrusted'",
		"manual-key":   "UPDATE versions SET key_secret_id='other' WHERE order_id IN (SELECT id FROM manual_certificate_requests)",
	}
	acmeSplitPhases(t, acmeManualSplitFixture, drift, []string{"names", "manual-key"})
}

// acmeSplitPhases carries one history through preview, admission, B, Q, F,
// the compact reader and C, as manualSplitPhases does for the manual profile.
func acmeSplitPhases(t *testing.T, build func(*testing.T, inactiveFixture, *sql.Tx) []splitLoginEvent, drift map[string]string, completed []string) {
	ctx := t.Context()
	f := splitBootstrapOnly(t, open(t))
	f.staged = open(t)
	tx := inventoryTx(t, f.db.SQL())
	events := build(t, f, tx)
	h0 := int64(5 + len(events))
	prev := appendUsedSplit(t, tx, events)
	checkUsedSplit(t, tx, nil)
	platformOK(t, tx.Commit())
	reader := splitUsersReader(t, f.db)
	checkUsedSplit(t, reader, nil)
	platformOK(t, CheckSplitUsedLocalTeams(ctx, reader, splitAdminNamed, h0))
	if CheckSplitFirstLocalHistory(ctx, reader, splitAdminNamed) != ErrConflict ||
		CheckSplitUsedLocalTeams(ctx, reader, splitAdminNamed, h0-1) != ErrConflict {
		t.Fatal("wrong history boundary accepted")
	}
	platformOK(t, reader.Rollback())
	tx = inventoryTx(t, f.db.SQL())
	f.registerAdmission(t, tx)
	f.appendAdmission(t, tx, prev)
	f.checkAdmission(t, tx, ErrConflict)
	platformOK(t, DeleteUserSessions(ctx, tx, splitAdminNamed))
	f.checkAdmission(t, tx, nil)
	_, err := tx.ExecContext(ctx, `UPDATE split_attempts SET phase='staging_started',revision=3,changed_ms=5`)
	platformOK(t, err)
	f.appendBackupEvents(t, tx)
	platformOK(t, tx.Commit())
	f = stageInactiveFixture(t, f)
	platformOK(t, CheckSplitUsedLocalTeams(ctx, f.source, splitAdminNamed, h0))
	f.check(t, f.platform, DatabaseRole{Role: "platform", Preparing: true}, nil)
	b := DatabaseRole{Role: "combined"}
	f.check(t, f.source, b, nil)
	tx = inventoryTx(t, f.db.SQL())
	t.Run("B", func(t *testing.T) { f.drift(t, tx, b, drift) })
	f.flip(t, tx)
	t.Run("F", func(t *testing.T) { f.drift(t, tx, f.tenant(), drift) })
	platformOK(t, tx.Commit())
	platformOK(t, f.source.Rollback())
	platformOK(t, f.platform.Rollback())
	pinned := splitUsersReader(t, f.db)
	f.check(t, pinned, f.tenant(), nil)
	f.checkCompact(t, pinned, nil)
	platformOK(t, pinned.Rollback())
	img := takeSplitImage(t, f, f.db)
	for _, fault := range append([]string{"valid"}, completed...) {
		t.Run("C/"+fault, func(t *testing.T) {
			c := completionFor(img.openCell(t))
			tx := c.finish(t)
			c.appendCompletion(t, tx, map[string]any{"seq": h0 + 7, "flip_seq": h0 + 6})
			var want error
			if q := drift[fault]; q != "" {
				_, err := tx.ExecContext(t.Context(), q)
				platformOK(t, err)
				want = ErrConflict
			}
			platformOK(t, tx.Commit())
			checkCompleted(t, splitUsersReader(t, c.db), c.terminal, c.tag, want)
		})
	}
}

// Each change leaves the rows intact and alters only the history.
func TestSplitUsedACMEEvents(t *testing.T) {
	t.Parallel()
	f := splitBootstrapOnly(t, open(t))
	// Index 0 is the sign-in; work starts at 1: 6-8 pairing, 9 standing
	// grant, 10-19 issuance, 20-21 alert, 22-32 delivery, 33-36 backup.
	swap := func(e []splitLoginEvent, i int, old, repl string) {
		e[i].detail = strings.Replace(e[i].detail.(string), old, repl, 1)
	}
	for name, change := range map[string]func([]splitLoginEvent){
		"outside-session":  func(e []splitLoginEvent) { e[0], e[1] = e[1], e[0] },
		"other-actor":      func(e []splitLoginEvent) { e[1].actor = NewID("usr") },
		"admin-issues":     func(e []splitLoginEvent) { e[17].actor = splitAdminNamed },
		"system-creates":   func(e []splitLoginEvent) { e[4].actor = "system" },
		"failed-create":    func(e []splitLoginEvent) { e[2].outcome = "failed" },
		"wrong-type":       func(e []splitLoginEvent) { e[3].kind = "dns_profile" },
		"extra-member":     func(e []splitLoginEvent) { swap(e, 4, `{"adapter"`, `{"actingTeamId":"x","adapter"`) },
		"no-environment":   func(e []splitLoginEvent) { swap(e, 4, `,"environment":"staging"`, ``) },
		"missing-create":   func(e []splitLoginEvent) { e[2] = e[0]; e[2].action = "session.sign_out"; e[2].detail = "{}" },
		"renamed":          func(e []splitLoginEvent) { e[5].action = "certificate.renamed" },
		"unknown-action":   func(e []splitLoginEvent) { e[20].action = "dns_profile.test.started" },
		"spend-gap":        func(e []splitLoginEvent) { e[10], e[12] = e[12], e[10] },
		"spend-elsewhere":  func(e []splitLoginEvent) { swap(e, 22, "job_", "jab_") },
		"version-unbound":  func(e []splitLoginEvent) { swap(e, 17, "ver_", "vor_") },
		"no-finalize":      func(e []splitLoginEvent) { e[16] = e[20] },
		"record-kept":      func(e []splitLoginEvent) { e[18] = e[20] },
		"record-early":     func(e []splitLoginEvent) { e[15], e[18] = e[18], e[15] },
		"job-unfinished":   func(e []splitLoginEvent) { e[32] = e[31] },
		"job-parked":       func(e []splitLoginEvent) { e[19].action = "job.needs_attention" },
		"split-grant":      func(e []splitLoginEvent) { swap(e, 9, `"action":""`, `"action":"activate_tenant_separation"`) },
		"duplicate-create": func(e []splitLoginEvent) { e[2] = e[1] },
		"pair-elsewhere":   func(e []splitLoginEvent) { swap(e, 7, `"binding:bnd_`, `"binding:bnx_`) },
		"pair-by-system":   func(e []splitLoginEvent) { e[7].actor = "system" },
		"key-unpaired":     func(e []splitLoginEvent) { e[6], e[7] = e[20], e[21] },
		"account-twice":    func(e []splitLoginEvent) { e[20] = e[12] },
		"caa-after-job":    func(e []splitLoginEvent) { e[20] = e[13] },
		"caa-member":       func(e []splitLoginEvent) { swap(e, 13, `{"job"`, `{"extra":1,"job"`) },
		"caa-no-warning": func(e []splitLoginEvent) {
			swap(e, 13, `"warnings":["www.example.test: CAA could not be checked."]`, `"warnings":[]`)
		},
		"pins-outside":       func(e []splitLoginEvent) { e[20] = e[26] },
		"pins-not-device":    func(e []splitLoginEvent) { swap(e, 27, strings.Repeat("2", 64), strings.Repeat("3", 64)) },
		"pins-malformed":     func(e []splitLoginEvent) { swap(e, 26, strings.Repeat("1", 64), strings.Repeat("G", 64)) },
		"pins-twice":         func(e []splitLoginEvent) { swap(e, 26, strings.Repeat("1", 64), strings.Repeat("2", 64)) },
		"backup-gap":         func(e []splitLoginEvent) { e[33], e[34] = e[34], e[33] },
		"backup-head-seq":    func(e []splitLoginEvent) { swap(e, 35, `"head_seq":`, `"head_seq":1`) },
		"backup-head-hash":   func(e []splitLoginEvent) { swap(e, 35, `"head_hash":"0`, `"head_hash":"f`) },
		"backup-rows":        func(e []splitLoginEvent) { swap(e, 35, `"head_rows":`, `"head_rows":1`) },
		"backup-failed":      func(e []splitLoginEvent) { e[35].action = "backup.failed" },
		"backup-unconfirmed": func(e []splitLoginEvent) { swap(e, 35, `"authenticated":true`, `"authenticated":false`) },
		"backup-elsewhere":   func(e []splitLoginEvent) { swap(e, 35, `"name":"vernimp-`, `"name":"other-`) },
		"backup-path":        func(e []splitLoginEvent) { swap(e, 35, `"name":"vernimp-`, `"name":"../vernimp-`) },
		"backup-empty":       func(e []splitLoginEvent) { swap(e, 35, `"size_bytes":4096`, `"size_bytes":0`) },
		"backup-pending":     func(e []splitLoginEvent) { e[35] = e[36] },
		"backup-detail":      func(e []splitLoginEvent) { e[34].detail = `{"reason":"x"}` },
	} {
		t.Run(name, func(t *testing.T) {
			tx := inventoryTx(t, f.db.SQL())
			ev := acmeSplitFixture(t, f, tx)
			change(ev)
			appendUsedSplit(t, tx, ev)
			checkUsedSplit(t, tx, ErrConflict)
		})
	}
}

// Rows the history does not account for, in the preview snapshot.
func TestSplitUsedACMERows(t *testing.T) {
	t.Parallel()
	f := splitBootstrapOnly(t, open(t))
	tx := inventoryTx(t, f.db.SQL())
	appendUsedSplit(t, tx, acmeSplitFixture(t, f, tx))
	rows := map[string]string{
		"private-acme": `INSERT INTO ca_profiles(id,name,directory_url,environment,source,created_ms) VALUES('ca_x','Private','https://p.example.test','staging','vernimp',2)`,
		"ca-time":      "UPDATE ca_profiles SET created_ms=1 WHERE source='acme'",
		"eab":          "UPDATE ca_profiles SET eab_kid='kid'",
		"loopback":     "UPDATE connection_profiles SET allow_loopback=1",
		"assertion":    "UPDATE connection_profiles SET credential_certificate_pem='pem'",
		"archived":     "UPDATE certificates SET archived=1,paused=1",
		"production":   "UPDATE certificates SET environment='production'",
		"switch":       "INSERT INTO binding_switches(binding_id) SELECT id FROM bindings",
		"revoked":      "UPDATE approvals SET state='revoked',revoked_ms=2,revoked_by=created_by",
		"no-end-past":  "UPDATE approvals SET expires_ms=1",
		"duplicate":    `UPDATE approvals SET actions='["renew","renew"]'`,
		"journal":      "INSERT INTO journal(job_id,step,attempt,event,at_ms) VALUES('other','x',1,'x',2)",
		"step-parked":  "INSERT INTO steps(job_id,seq,name,state,idempotency_key) SELECT job_id,2,'other','waiting','other' FROM steps",
		"shadow":       "CREATE TEMP TABLE jobs AS SELECT * FROM main.jobs",
	}
	for name, q := range acmeSplitDrift {
		rows[name] = q
	}
	for name, q := range rows {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			_, err := tx.ExecContext(ctx, "SAVEPOINT drift")
			platformOK(t, err)
			defer func() {
				_, err := tx.ExecContext(ctx, "ROLLBACK TO drift; RELEASE drift")
				platformOK(t, err)
			}()
			_, err = tx.ExecContext(ctx, q)
			platformOK(t, err)
			checkUsedSplit(t, tx, ErrConflict)
		})
	}
	checkUsedSplit(t, tx, nil)
}
