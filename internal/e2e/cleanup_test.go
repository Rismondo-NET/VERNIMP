package e2e_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	cleanupPath      = "/api/v1/cleanup"
	expiredKeysErase = "/expired-keys/erase"
)

func init() {
	registerEndpointChecks(beforeSignOut, "cleanup", func(w *world, c *client) {
		c.must(200, "GET", cleanupPath, nil)
		c.must(200, "PUT", cleanupPath, map[string]any{"historyDays": 91})
		c.must(200, "POST", cleanupPath+"/review", map[string]any{"policy": retentionOf(periods(90, nil), periods(90, nil), periods(30, 60))})
		c.must(409, "POST", "/api/v1/certificates/"+w.certID+expiredKeysErase, map[string]any{"versionIds": []string{"none"}})
	})
}

// periods are the days for private keys and for records, nil without limit.
func periods(key, record any) map[string]any {
	return map[string]any{"keyDays": key, "recordDays": record}
}

func retentionOf(lab, staging, production map[string]any) map[string]any {
	return map[string]any{"lab": lab, "staging": staging, "production": production}
}

// retain sets the policy the way an administrator does: with the review of what
// it affects, and the password typed again.
func (w *world) retain(lab, staging, production map[string]any) map[string]any {
	w.t.Helper()
	c, policy := w.admin(), retentionOf(lab, staging, production)
	review := c.must(200, "POST", cleanupPath+"/review", map[string]any{"policy": policy})
	return c.must(200, "PUT", cleanupPath, confirmed(map[string]any{"certificates": map[string]any{"policy": policy, "review": review["review"]}}))
}

func expiredReport(c *client) map[string]any {
	return c.must(200, "GET", cleanupPath, nil)["certificates"].(map[string]any)
}

func (w *world) versions() []store.Version {
	w.t.Helper()
	out, err := store.ListVersions(w.ctx, w.app.DB.SQL(), w.certID)
	backupOK(w.t, err)
	return out
}

// anyMap is m as JSON brings it back.
func anyMap(m map[string]any) map[string]any {
	raw, err := json.Marshal(m)
	if err != nil {
		panic(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		panic(err)
	}
	return out
}

func (w *world) keyOf(version string) int {
	w.t.Helper()
	return w.count(`SELECT count(*) FROM versions v JOIN secrets s ON s.id=v.key_secret_id WHERE v.id=?`, version)
}

// cleanupPass moves the clock to the planned pass and runs it.
func (w *world) cleanupPass() error {
	w.t.Helper()
	var next int64
	backupOK(w.t, w.app.DB.SQL().QueryRow(`SELECT retention_next_ms FROM policy`).Scan(&next))
	w.clk.Advance(store.T(next).Sub(w.clk.Now()))
	return w.app.Service.CleanupExpired(w.ctx)
}

// longAfter plans the first pass and lets the retention period of every
// version pass. The pass that comes that late only plans the next one.
func (w *world) longAfter() {
	w.t.Helper()
	backupOK(w.t, w.app.Service.CleanupExpired(w.ctx))
	var last time.Time
	for _, v := range w.versions() {
		if v.NotAfter.After(last) {
			last = v.NotAfter
		}
	}
	w.clk.Advance(last.Sub(w.clk.Now()) + 91*24*time.Hour)
	keys := w.certificateKeys()
	backupOK(w.t, w.app.Service.CleanupExpired(w.ctx))
	if w.certificateKeys() != keys {
		w.t.Fatal("a pass that is long overdue erased keys")
	}
}

// spreadExpiry lets every version last a day longer than the one before. The CA
// double issues them all within a second.
func (w *world) spreadExpiry() {
	w.t.Helper()
	w.exec(`UPDATE versions SET not_after_ms=not_after_ms-86400000*(SELECT count(*) FROM versions later WHERE later.certificate_id=versions.certificate_id
		AND (later.created_ms,later.rowid)>(versions.created_ms,versions.rowid))`)
}

// renewedTwice has three versions: the first is used nowhere, the second is
// the rollback copy, and the third is installed.
func renewedTwice(t *testing.T, w *world) (first, second, third string) {
	t.Helper()
	w.issue()
	w.drive()
	for range 2 {
		w.clk.Advance(time.Hour)
		w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
		w.drive()
	}
	w.spreadExpiry()
	versions := map[string]bool{}
	var order []string
	rows, err := w.app.DB.SQL().Query(`SELECT id FROM versions WHERE certificate_id=? ORDER BY created_ms,rowid`, w.certID)
	backupOK(t, err)
	defer rows.Close()
	for rows.Next() {
		var id string
		backupOK(t, rows.Scan(&id))
		order, versions[id] = append(order, id), true
	}
	if len(order) != 3 || w.keyOf(order[0])+w.keyOf(order[1])+w.keyOf(order[2]) != 3 {
		t.Fatalf("fixture: %v", order)
	}
	return order[0], order[1], order[2]
}

func expiredItem(t *testing.T, c *client, version string) map[string]any {
	t.Helper()
	for _, i := range objects(expiredReport(c)["items"]) {
		if i["versionId"] == version {
			return i
		}
	}
	return nil
}

func TestExpiredKeysAreErasedAfterTheirPeriod(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	first, second, third := renewedTwice(t, w)
	fresh := expiredReport(w.admin())
	defaults := retentionOf(periods(float64(90), nil), periods(float64(90), nil), periods(nil, nil))
	if !reflect.DeepEqual(fresh["policy"], any(anyMap(defaults))) || fresh["nextRunAt"] != nil || len(objects(fresh["items"])) != 0 {
		t.Fatalf("after installation: %v", fresh)
	}
	start := w.clk.Now()
	backupOK(t, w.app.Service.CleanupExpired(w.ctx))
	planned := expiredReport(w.admin())
	next, err := time.Parse(time.RFC3339, planned["nextRunAt"].(string))
	if err != nil || next.Sub(start).Round(time.Second) != 14*24*time.Hour || planned["lastRun"] != nil {
		t.Fatalf("first pass: %v %v", planned, err)
	}

	w.longAfter()
	c := w.admin()
	if i := expiredItem(t, c, first); i == nil || i["state"] != "due" || i["goes"] != "key" || i["decidedBy"] != "lab" || i["versionNumber"] != float64(1) {
		t.Fatalf("unused version: %v", i)
	}
	if i := expiredItem(t, c, second); i == nil || i["state"] != "held" || !strings.Contains(i["reason"].(string), "rollback") {
		t.Fatalf("rollback copy: %v", i)
	}
	if i := expiredItem(t, c, third); i != nil {
		t.Fatalf("the newest version is listed: %v", i)
	}

	// Nothing is lost if the audit log cannot record it.
	w.exec(`CREATE TRIGGER fail BEFORE INSERT ON audit_log WHEN NEW.action IN ('key.erased','key.erasure_reapplied') BEGIN SELECT RAISE(ABORT,'no audit'); END`)
	if err := w.cleanupPass(); err == nil {
		t.Fatal("the failure was not reported")
	}
	if w.keyOf(first) != 1 {
		t.Fatal("a key went without an audit event")
	}
	w.expect(expiredReport(w.admin())["lastRun"].(map[string]any), "failed", float64(1))
	w.exec(`DROP TRIGGER fail`)

	backupOK(t, w.cleanupPass())
	if w.keyOf(first) != 0 || w.keyOf(second) != 1 || w.keyOf(third) != 1 {
		t.Fatalf("keys left: %d %d %d", w.keyOf(first), w.keyOf(second), w.keyOf(third))
	}
	if len(w.versions()) != 3 {
		t.Fatal("the version history was cut")
	}
	c = w.admin()
	if i := expiredItem(t, c, first); i == nil || i["goes"] != "record" || i["state"] != "unlimited" {
		t.Fatalf("its record: %v", i)
	}
	if n := w.count(`SELECT count(*) FROM audit_log WHERE action IN ('key.erased','key.erasure_reapplied')`); n != 1 {
		t.Fatalf("%d erasure events", n)
	}
	w.expect(c.must(200, "GET", "/api/v1/audit/verify", nil), "ok", true)
	w.expect(c.must(200, "GET", "/api/v1/certificates/"+w.certID, nil), "name", "lab wildcard")
}

// Without a period nothing goes. After a shorter one the preview stands for a
// day.
func TestExpiredCertificatePolicy(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	first, _, _ := renewedTwice(t, w)
	c := w.admin()
	none := periods(nil, nil)
	for _, bad := range []map[string]any{periods(0, nil), periods(36501, nil), periods(nil, 30), periods(30, 29), periods(30, 36501)} {
		for _, policy := range []map[string]any{retentionOf(bad, none, none), retentionOf(none, bad, none), retentionOf(none, none, bad)} {
			c.must(400, "POST", cleanupPath+"/review", map[string]any{"policy": policy})
			c.must(400, "PUT", cleanupPath, confirmed(map[string]any{"certificates": map[string]any{"policy": policy, "review": "x"}}))
		}
	}
	for _, bad := range []map[string]any{{"historyDays": 6}, {"historyDays": 36501}, {"historyDays": "all"}, {},
		{"historyDays": 30, "certificates": map[string]any{"policy": retentionOf(none, none, none)}}} {
		c.must(400, "PUT", cleanupPath, bad)
	}
	for _, role := range []string{"operator", "viewer", "scoped"} {
		u := w.user(role)
		u.must(403, "GET", cleanupPath, nil)
		u.must(403, "PUT", cleanupPath, map[string]any{"certificates": map[string]any{"policy": retentionOf(none, none, none)}})
		u.must(403, "PUT", cleanupPath, map[string]any{"historyDays": nil})
		u.must(403, "POST", cleanupPath+"/review", map[string]any{"policy": retentionOf(none, none, none)})
	}
	if n := w.auditActions()["retention.policy.changed"]; n != 0 {
		t.Fatalf("%d changes recorded for refused requests", n)
	}
	w.longAfter()
	report := w.retain(none, none, none)["certificates"].(map[string]any)
	kept := report["keptWithoutLimit"].(map[string]any)["lab"].(map[string]any)
	if report["nextRunAt"] != nil || kept["keys"] != float64(2) || kept["certificates"] != float64(2) {
		t.Fatalf("without limit: %v", report)
	}
	w.clk.Advance(24 * time.Hour)
	backupOK(t, w.app.Service.CleanupExpired(w.ctx))
	if w.keyOf(first) != 1 {
		t.Fatal("erased without a period")
	}
	w.retain(periods(90, nil), none, none)
	backupOK(t, w.app.Service.CleanupExpired(w.ctx))
	if w.keyOf(first) != 1 {
		t.Fatal("erased as soon as there was a period")
	}
	// A longer period applies at once, also when the pass is already planned.
	w.retain(periods(3650, nil), none, none)
	backupOK(t, w.cleanupPass())
	if i := expiredItem(t, w.admin(), first); w.keyOf(first) != 1 || i["state"] != "scheduled" {
		t.Fatalf("after a longer period: %v", i)
	}
	w.retain(periods(90, nil), none, none)
	backupOK(t, w.app.Service.CleanupExpired(w.ctx))
	if w.keyOf(first) != 1 {
		t.Fatal("erased as soon as the period was shorter")
	}
	if n := w.count(`SELECT count(*) FROM audit_log WHERE action='retention.policy.changed' AND object_id='certificates'`); n != 4 {
		t.Fatalf("%d policy events", n)
	}
	backupOK(t, w.cleanupPass())
	if w.keyOf(first) != 0 {
		t.Fatal("not erased a day later")
	}
	if len(w.versions()) != 3 {
		t.Fatal("a record without a period is gone")
	}
}

// Whatever VERNIMP last saw in use keeps its key.
func TestExpiredKeysInUseAreHeld(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	first, _, _ := renewedTwice(t, w)
	w.longAfter()
	var fingerprint string
	for _, v := range w.versions() {
		if v.ID == first {
			fingerprint = v.Fingerprint
		}
	}
	now := store.Ms(w.clk.Now())
	source := `INSERT INTO discovery_sources(id,kind,name) VALUES('src',?,'Test source')`
	sighting := `INSERT INTO discovery_sightings(id,source_id,place,host,port,protocol,fingerprint,spki_fingerprint,facts,chain_pem,first_seen_ms,last_seen_ms)
		VALUES('seen','src','app.example.test:443','app.example.test',443,'tls',?,'','{}','',?,?)`
	job := `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms) VALUES('open','issue','open','certificate',?,'needs_attention',0,?,?)`
	for _, use := range []struct {
		name, reason string
		add          func()
		remove       []string
	}{
		{"open job", "A job for this certificate", func() { w.exec(job, w.certID, now, now) }, []string{`DELETE FROM jobs WHERE id='open'`}},
		{"certificate not collected", "may still hold a certificate", func() {
			w.exec(job, w.certID, now, now)
			w.exec(`UPDATE jobs SET state='failed' WHERE id='open'`)
			w.exec(`INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,finalize_sent_ms,created_ms,updated_ms) VALUES('lost',?,'open',?,'failed','',1,?,?)`, w.certID, w.caID, now, now)
		}, []string{`DELETE FROM acme_orders WHERE id='lost'`, `DELETE FROM jobs WHERE id='open'`}},
		{"discovery", "discovery scan", func() { w.exec(source, "network"); w.exec(sighting, fingerprint, now, now) },
			[]string{`DELETE FROM discovery_sightings`, `DELETE FROM discovery_sources`}},
		{"served by a binding", "endpoint of a binding", func() {
			w.exec(`INSERT INTO observations(id,deployment_id,binding_id,host,port,sni,checked_ms,served_leaf_fp)
				SELECT 'later',deployment_id,binding_id,host,port,sni,?,? FROM observations ORDER BY rowid DESC LIMIT 1`, now, fingerprint)
		}, []string{`DELETE FROM observations WHERE id='later'`}},
	} {
		t.Run(use.name, func(t *testing.T) {
			use.add()
			i := expiredItem(t, w.admin(), first)
			if i == nil || i["state"] != "held" || !strings.Contains(i["reason"].(string), use.reason) {
				t.Fatalf("preview: %v", i)
			}
			backupOK(t, w.cleanupPass())
			if w.keyOf(first) != 1 {
				t.Fatal("the key is gone")
			}
			for _, q := range use.remove {
				w.exec(q)
			}
		})
	}
	backupOK(t, w.cleanupPass())
	if w.keyOf(first) != 0 {
		t.Fatal("not erased once nothing used it")
	}
}

// Production without limit never goes on schedule. A person erases it with an
// approval that names the certificate and each version.
func TestExpiredProductionKeysNeedAnApproval(t *testing.T) { exerciseExpiredKeyErasure(t) }

func exerciseExpiredKeyErasure(t *testing.T) *world {
	t.Helper()
	w := productionWorld(t, options{noBinding: true})
	c := w.admin()
	path := "/api/v1/certificates/" + w.certID
	for range 3 {
		w.singleUse(c, "force_renew", [2]string{"certificate", w.certID})
		c.must(202, "POST", path+"/force-renew", nil)
		w.drive()
	}
	w.longAfter()
	backupOK(t, w.cleanupPass())
	c = w.admin()
	report := expiredReport(c)
	items := objects(report["items"])
	if len(items) == 0 || w.keyOf(items[0]["versionId"].(string)) != 1 {
		t.Fatalf("erased without an approval: %v", report)
	}
	var ids []string
	objectsNamed := [][2]string{{"certificate", w.certID}}
	for _, i := range items {
		if i["state"] != "unlimited" || i["erasable"] != true {
			t.Fatalf("production: %v", i)
		}
		ids = append(ids, i["versionId"].(string))
		objectsNamed = append(objectsNamed, [2]string{"version", i["versionId"].(string)})
	}
	body := map[string]any{"versionIds": ids}
	c.must(403, "POST", path+expiredKeysErase, body)
	c.must(409, "POST", path+expiredKeysErase, map[string]any{"versionIds": []string{}})
	question := c.must(200, "POST", approvals+"/preview", map[string]any{"action": "expired_key_erase", "certificateId": w.certID})
	if question["required"] != "single_use" {
		t.Fatalf("preview: %v", question)
	}
	grant := id(w, w.singleUse(c, "expired_key_erase", objectsNamed...))
	w.user("operator").must(403, "POST", path+expiredKeysErase, body)
	w.expect(c.must(200, "POST", path+expiredKeysErase, body), "erased", float64(len(ids)))
	for _, id := range ids {
		if w.keyOf(id) != 0 {
			t.Fatal("a key is left")
		}
	}
	if used := w.approvals(c)[grant]; used["state"] != "used" {
		t.Fatalf("approval afterwards: %v", used)
	}
	c.must(409, "POST", path+expiredKeysErase, body)
	w.expect(c.must(200, "GET", "/api/v1/audit/verify", nil), "ok", true)
	return w
}

// An archived certificate goes as a whole, but not soon after it was archived.
func TestExpiredArchivedCertificateIsDeleted(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	w.longAfter()
	w.retain(periods(90, 90), periods(nil, nil), periods(nil, nil))
	version := w.versions()[0].ID
	c := w.admin()
	c.must(204, "DELETE", "/api/v1/consumers/"+w.consumerID+"/bindings/"+w.bindingID, nil)
	path := "/api/v1/certificates/" + w.certID
	c.must(204, "PUT", path+"/archived", map[string]any{"archived": true, "confirmName": "lab wildcard"})
	if i := expiredItem(t, c, version); i == nil || i["state"] != "scheduled" || i["goes"] != "key" {
		t.Fatalf("just archived: %v", i)
	}
	for range 13 {
		backupOK(t, w.cleanupPass())
	}
	w.expect(w.admin().must(200, "GET", path, nil), "name", "lab wildcard")
	if w.keyOf(version) != 1 {
		t.Fatal("the key went less than two weeks after archiving")
	}
	// The key and the definition go in one pass, the last version an hour later.
	backupOK(t, w.cleanupPass())
	c = w.admin()
	got := c.must(200, "GET", path, nil)
	if got["deleted"] != true || len(objects(got["versions"])) != 1 || w.certificateKeys() != 0 {
		t.Fatalf("afterwards: %v, %d keys", got, w.certificateKeys())
	}
	before := w.clk.Now()
	backupOK(t, w.cleanupPass())
	c = w.admin()
	if waited := w.clk.Now().Sub(before); waited > time.Hour || len(objects(c.must(200, "GET", path, nil)["versions"])) != 0 {
		t.Fatalf("the last version is still there after %v: %v", waited, expiredItem(t, c, version))
	}
	last := expiredReport(c)["lastRun"].(map[string]any)
	if last["certificates"] != float64(1) || last["failed"] != float64(0) {
		t.Fatalf("last run: %v", last)
	}
	if n := w.count(`SELECT count(*) FROM audit_log WHERE action='certificate.deleted' AND actor=?`, lifecycle.RetentionActor); n != 1 {
		t.Fatalf("%d deletion events", n)
	}
	w.expect(c.must(200, "GET", "/api/v1/audit/verify", nil), "ok", true)
}

// An older version of an archived certificate can still be in use. Its key does
// not go with the definition, even if the newest version has none any more.
func TestArchivedCertificateStaysWhileAnOlderVersionIsUsed(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	first, _, _ := renewedTwice(t, w)
	w.longAfter()
	w.retain(periods(1, 1), periods(nil, nil), periods(nil, nil))
	w.admin().must(204, "PUT", "/api/v1/certificates/"+w.certID+"/archived", map[string]any{"archived": true, "confirmName": "lab wildcard"})
	now := store.Ms(w.clk.Now())
	w.exec(`INSERT INTO discovery_sources(id,kind,name) VALUES('src','network','Test source')`)
	w.exec(`INSERT INTO discovery_sightings(id,source_id,place,host,port,protocol,fingerprint,spki_fingerprint,facts,chain_pem,first_seen_ms,last_seen_ms)
		SELECT 'seen','src','app.example.test:443','app.example.test',443,'tls',fingerprint,'','{}','',?,? FROM versions WHERE id=?`, now, now, first)
	for range 20 {
		backupOK(t, w.cleanupPass())
	}
	if got := w.admin().must(200, "GET", "/api/v1/certificates/"+w.certID, nil); got["deleted"] == true || w.keyOf(first) != 1 || w.certificateKeys() != 1 {
		t.Fatalf("the key of a version in use is gone, %d keys are left", w.certificateKeys())
	}
	newest := w.versions()[0].ID
	if i := expiredItem(t, w.admin(), newest); i["goes"] != "certificate" || i["state"] != "held" || !strings.Contains(i["reason"].(string), "discovery scan") {
		t.Fatalf("the newest version: %v", i)
	}
	w.exec(`DELETE FROM discovery_sightings`)
	w.passes()
	if w.certificateKeys() != 0 || len(w.versions()) != 0 {
		t.Fatalf("%d keys and %d versions are left", w.certificateKeys(), len(w.versions()))
	}
}

// While the outcome of a delivery is unknown the target may need the key.
func TestKeysOfUnsettledDeliveriesStay(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	first, _, _ := renewedTwice(t, w)
	w.longAfter()
	w.admin().must(204, "DELETE", "/api/v1/consumers/"+w.consumerID+"/bindings/"+w.bindingID, nil)
	delivery, job := w.ids(`SELECT id FROM deployments WHERE version_id=?`, first)[0], w.ids(`SELECT job_id FROM deployments WHERE version_id=?`, first)[0]
	w.exec(`INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr) VALUES('host','agent.example.test','192.0.2.1','lab','fp','active',1,X'')`)
	step := `UPDATE steps SET state='%s' WHERE job_id='` + job + `' AND name=(SELECT max(name) FROM steps WHERE job_id='` + job + `' AND name NOT LIKE 'verify%%' AND name<>'plan')`
	const failed, succeeded = `UPDATE deployments SET state='failed' WHERE version_id<>(SELECT version_id FROM deployments ORDER BY created_ms LIMIT 1)`,
		`UPDATE deployments SET state='succeeded' WHERE version_id<>(SELECT version_id FROM deployments ORDER BY created_ms LIMIT 1)`
	operation := `INSERT INTO worker_operations(id,call_key,host_id,job_id,delivery_id,state,operation,offered_ms,lease) VALUES('op','call','host','` + job + `','` + delivery + `','unknown','{}',1,'held')`
	w.exec(`CREATE TEMP TABLE other AS SELECT * FROM certificates; UPDATE other SET id='crt_other',name='Other'; INSERT INTO certificates SELECT * FROM other; DROP TABLE other`)
	w.exec(`UPDATE deployments SET state='failed' WHERE id='` + delivery + `'`)
	w.exec(failed)
	for _, hold := range []struct{ reason, add, remove string }{
		{"A delivery of it is not finished", `UPDATE deployments SET state='pending' WHERE id='` + delivery + `'`, `UPDATE deployments SET state='failed' WHERE id='` + delivery + `'`},
		{"never confirmed", `INSERT INTO service_apply_journal(intent_id,job_id,binding_id,selection,state,intended_ms) VALUES('intent','` + job + `','b','s','intended',1)`, `DELETE FROM service_apply_journal`},
		// A later delivery that succeeded settles what the target has, also if
		// the place has another certificate by now.
		{"never confirmed", operation, succeeded},
		{"never confirmed", failed, `UPDATE deployments SET state='succeeded' WHERE id='` + delivery + `'`},
		{"result of a delivery step is unknown", `DELETE FROM worker_operations; UPDATE deployments SET state='failed' WHERE id='` + delivery + `'; ` + fmt.Sprintf(step, "unknown"), succeeded},
		{"result of a delivery step is unknown", failed, succeeded + `; UPDATE deployments SET certificate_id='crt_other' WHERE id<>'` + delivery + `'`},
	} {
		w.exec(hold.add)
		if i := expiredItem(t, w.admin(), first); i["goes"] != "key" || i["state"] != "held" || !strings.Contains(i["reason"].(string), hold.reason) {
			t.Fatalf("%s: %v", hold.reason, i)
		}
		backupOK(t, w.cleanupPass())
		if w.keyOf(first) != 1 {
			t.Fatalf("%s: the key is gone", hold.reason)
		}
		w.exec(hold.remove)
		if i := expiredItem(t, w.admin(), first); i["state"] != "due" {
			t.Fatalf("%s: still held: %v", hold.reason, i)
		}
	}
	backupOK(t, w.cleanupPass())
	if w.keyOf(first) != 0 {
		t.Fatalf("nothing holds it: %v", expiredItem(t, w.admin(), first))
	}
}

// A policy change during a pass postpones the next one. The end of the pass
// does not take that back.
func TestTheEndOfAPassKeepsALaterPlan(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	w.longAfter()
	w.retain(periods(1, 1), periods(nil, nil), periods(nil, nil))
	w.admin().must(204, "PUT", "/api/v1/certificates/"+w.certID+"/archived", map[string]any{"archived": true, "confirmName": "lab wildcard"})
	later := store.Ms(w.clk.Now().Add(60 * 24 * time.Hour))
	w.exec(fmt.Sprintf(`CREATE TRIGGER changed AFTER INSERT ON audit_log WHEN NEW.action='certificate.deleted' BEGIN UPDATE policy SET retention_next_ms=%d; END`, later))
	for range 15 {
		backupOK(t, w.cleanupPass())
		if w.auditActions()["certificate.deleted"] == 1 {
			break
		}
	}
	if n := w.count(`SELECT retention_next_ms FROM policy`); int64(n) != later || w.auditActions()["certificate.deleted"] != 1 {
		t.Fatalf("the next pass is planned for %v, want %v", store.T(int64(n)), store.T(later))
	}
}

// A backup from before the erasure does not bring the key back.
func TestErasedExpiredKeyStaysErasedAfterRestore(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	first, second, _ := renewedTwice(t, w)
	w.longAfter()
	_, older := w.copyBackup()
	backupOK(t, w.cleanupPass())
	if w.keyOf(first) != 0 {
		t.Fatal("fixture: not erased")
	}
	ledger, err := os.ReadFile(w.cfg.Database + erasure.Suffix)
	backupOK(t, err)
	w.close()
	key, err := os.ReadFile(w.cfg.KEKFile)
	backupOK(t, err)
	dir := t.TempDir()
	w.cfg.Database, w.cfg.KEKFile = filepath.Join(dir, "restored.sqlite"), filepath.Join(dir, "key")
	backupOK(t, os.WriteFile(w.cfg.KEKFile, key, 0o600))
	backupOK(t, os.WriteFile(w.cfg.Database+erasure.Suffix, ledger, 0o600))
	_, err = (&lifecycle.Service{}).As(lifecycle.Actor{ID: "cli", Role: authz.Admin}).Restore(w.ctx, backup.RestoreOptions{
		Database: w.cfg.Database, KEKFile: w.cfg.KEKFile, From: older, Clock: w.clk})
	backupOK(t, err)
	w.open()
	if w.keyOf(first) != 0 || w.keyOf(second) != 1 {
		t.Fatalf("after the restore: %d %d", w.keyOf(first), w.keyOf(second))
	}
	// Until the restore is acknowledged nothing else is erased.
	var before, after int64
	backupOK(t, w.app.DB.SQL().QueryRow(`SELECT retention_next_ms FROM policy`).Scan(&before))
	w.clk.Advance(24 * time.Hour)
	backupOK(t, w.app.Service.CleanupExpired(w.ctx))
	backupOK(t, w.app.DB.SQL().QueryRow(`SELECT retention_next_ms FROM policy`).Scan(&after))
	if before != after {
		t.Fatal("a pass ran during the restore quarantine")
	}
}

// Old finished checks go. Changes, the last check and recent ones stay.
func TestHistoryCleanup(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	kept := w.count(`SELECT count(*) FROM jobs`)
	now := w.clk.Now()
	add := func(id, kind, subject, state string, age time.Duration) {
		at := store.Ms(now.Add(-age))
		w.exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms) VALUES(?,?,?,'test',?,?,0,?,?)`, id, kind, id, subject, state, at, at)
		w.exec(`INSERT INTO steps(job_id,seq,name,state,idempotency_key) VALUES(?,1,'read','succeeded','')`, id)
		w.exec(`INSERT INTO journal(job_id,step,attempt,event,at_ms) VALUES(?,'read',1,'intent',?)`, id, at)
	}
	const day = 24 * time.Hour
	add("scan-old", "discovery_scan", "one", "succeeded", 200*day)
	add("scan-open", "discovery_scan", "one", "needs_attention", 200*day)
	add("scan-new", "discovery_scan", "one", "succeeded", 10*day)
	add("probe-only", "monitor_probe", "two", "failed", 300*day)
	add("change", "retire_import", "three", "succeeded", 300*day)
	add("change-later", "retire_import", "three", "succeeded", day)
	w.exec(`INSERT INTO discovery_scan_attempts(job_id,host,port,protocol,intent_ms,outcome) VALUES('scan-old','app.example.test',443,'tls',1,'observed')`)
	seen := w.count(`SELECT count(*) FROM observations`)
	for _, age := range []int{500, 450, 390} {
		w.exec(`INSERT INTO observations(id,deployment_id,binding_id,host,port,sni,checked_ms) SELECT ?,deployment_id,binding_id,'old.example.test',443,'',? FROM observations LIMIT 1`,
			"old"+(time.Duration(age)*time.Hour).String(), store.Ms(now.Add(-time.Duration(age)*day)))
	}
	backupOK(t, w.app.Service.CleanupHistory(w.ctx))
	w.clk.Advance(14 * day)
	backupOK(t, w.app.Service.CleanupHistory(w.ctx))
	if n := w.count(`SELECT count(*) FROM jobs`); n != kept+5 || w.count(`SELECT count(*) FROM jobs WHERE id='scan-old'`) != 0 {
		t.Fatalf("%d jobs left of %d", n, kept+6)
	}
	if n := w.count(`SELECT count(*) FROM steps WHERE job_id='scan-old'`) + w.count(`SELECT count(*) FROM journal WHERE job_id='scan-old'`) + w.count(`SELECT count(*) FROM discovery_scan_attempts`); n != 0 {
		t.Fatalf("%d records of the deleted job are left", n)
	}
	// Of the three old results the first and the last stay.
	if n := w.count(`SELECT count(*) FROM observations`); n != seen+2 {
		t.Fatalf("%d results left, want %d", n, seen+2)
	}
	raw, err := json.Marshal(w.admin().must(200, "GET", cleanupPath, nil)["history"].(map[string]any)["lastRun"])
	if err != nil || !strings.Contains(string(raw), `"records":2`) {
		t.Fatalf("last run: %s %v", raw, err)
	}
}
