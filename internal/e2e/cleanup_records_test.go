package e2e_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acmeserver"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
)

func (w *world) hasVersion(id string) bool {
	w.t.Helper()
	return w.count(`SELECT count(*) FROM versions WHERE id=?`, id) == 1
}

// passes runs planned passes until one deletes nothing.
func (w *world) passes() {
	w.t.Helper()
	for range 10 {
		backupOK(w.t, w.cleanupPass())
		last := expiredReport(w.admin())["lastRun"].(map[string]any)
		if last["failed"] != float64(0) {
			w.t.Fatalf("a pass failed: %v", last)
		}
		if last["keys"] == float64(0) && last["certificates"] == float64(0) {
			return
		}
	}
	w.t.Fatal("the cleanup does not come to an end")
}

// mentions lists every column that names one of the IDs, but for the audit log
// and what is history on its own: approvals, alerts and jobs.
func (w *world) mentions(ids ...string) []string {
	w.t.Helper()
	type column struct{ table, name string }
	rows, err := w.app.DB.SQL().Query(`SELECT m.name,c.name FROM sqlite_schema m JOIN pragma_table_info(m.name) c
		WHERE m.type='table' AND m.name NOT IN ('audit_log','approvals','alerts','jobs','steps','journal')`)
	backupOK(w.t, err)
	var columns []column
	for rows.Next() {
		var c column
		backupOK(w.t, rows.Scan(&c.table, &c.name))
		columns = append(columns, c)
	}
	backupOK(w.t, rows.Err())
	backupOK(w.t, rows.Close())
	var out []string
	for _, c := range columns {
		for _, id := range ids {
			if w.count(fmt.Sprintf(`SELECT count(*) FROM %q WHERE instr(CAST(%q AS TEXT),?)>0`, c.table, c.name), id) > 0 {
				out = append(out, c.table+"."+c.name)
			}
		}
	}
	return out
}

func (w *world) ids(query string, args ...any) []string {
	w.t.Helper()
	rows, err := w.app.DB.SQL().Query(query, args...)
	backupOK(w.t, err)
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		backupOK(w.t, rows.Scan(&id))
		out = append(out, id)
	}
	backupOK(w.t, rows.Err())
	return out
}

func (w *world) requireSound() {
	w.t.Helper()
	if n := w.count(`SELECT count(*) FROM pragma_foreign_key_check`); n != 0 {
		w.t.Fatalf("%d broken references", n)
	}
	w.expect(w.admin().must(200, "GET", "/api/v1/audit/verify", nil), "ok", true)
}

func versionNumbers(c *client, certificate string) (out []int) {
	for _, v := range objects(c.must(200, "GET", "/api/v1/certificates/"+certificate, nil)["versions"]) {
		out = append(out, int(v["number"].(float64)))
	}
	slices.Sort(out)
	return out
}

// The record goes with its deliveries and orders. What is left works, and the
// other versions keep their numbers.
func TestExpiredRecordsAreDeletedAfterTheirPeriod(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	first, second, third := renewedTwice(t, w)
	w.retain(periods(90, 180), periods(nil, nil), periods(nil, nil))
	w.longAfter()
	backupOK(t, w.cleanupPass())
	c := w.admin()
	if i := expiredItem(t, c, first); w.keyOf(first) != 0 || !w.hasVersion(first) || i["goes"] != "record" || i["state"] != "scheduled" {
		t.Fatalf("after 90 days: %v", i)
	}
	var fingerprint string
	backupOK(t, w.app.DB.SQL().QueryRow(`SELECT fingerprint FROM versions WHERE id=?`, first).Scan(&fingerprint))
	now := store.Ms(w.clk.Now())
	w.exec(`INSERT INTO discovery_sources(id,kind,name) VALUES('src','network','Test source')`)
	w.exec(`INSERT INTO discovery_sightings(id,source_id,place,host,port,protocol,fingerprint,spki_fingerprint,facts,chain_pem,first_seen_ms,last_seen_ms)
		VALUES('seen','src','old.example.test:443','old.example.test',443,'tls',?,'','{}','',1,1),
			('replaced','src','old.example.test:443','old.example.test',443,'tls','another','','{}','',2,2)`, fingerprint)
	w.exec(`INSERT INTO renewal_info(version_id,next_read_ms) VALUES(?,?) ON CONFLICT DO NOTHING`, first, now)
	deliveries := w.ids(`SELECT id FROM deployments WHERE version_id=?`, first)
	jobs := w.ids(`SELECT job_id FROM deployments WHERE version_id=?`, first)
	orders := w.ids(`SELECT order_id FROM versions WHERE id=?`, first)
	if len(deliveries) == 0 || len(jobs) == 0 || len(orders) != 1 {
		t.Fatal("fixture: the version was never delivered")
	}

	w.clk.Advance(90 * 24 * time.Hour)
	backupOK(t, w.app.Service.CleanupExpired(w.ctx)) // overdue, plans only
	// VERNIMP placed a copy on the target and has to be able to remove it.
	if i := expiredItem(t, w.admin(), first); i["state"] != "held" || !strings.Contains(i["reason"].(string), "still on a target") {
		t.Fatalf("with a copy on the target: %v", i)
	}
	w.exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms)
		SELECT 'removed','retire_import','retire_import:'||id,'deployment',id,'succeeded',0,?,? FROM deployments WHERE version_id=?`, now, now, first)
	jobs = append(jobs, "removed")

	// Nothing is lost if the audit log cannot record it.
	w.exec(`CREATE TRIGGER fail BEFORE INSERT ON audit_log WHEN NEW.action='certificate.version_deleted' BEGIN SELECT RAISE(ABORT,'no audit'); END`)
	if err := w.cleanupPass(); err == nil || !w.hasVersion(first) || len(w.ids(`SELECT id FROM deployments WHERE version_id=?`, first)) != len(deliveries) {
		t.Fatalf("a record went without an audit event: %v", err)
	}
	w.exec(`DROP TRIGGER fail`)

	w.passes()
	if w.hasVersion(first) || !w.hasVersion(second) || !w.hasVersion(third) {
		t.Fatal("the wrong versions are left")
	}
	if left := w.mentions(append(append([]string{first}, deliveries...), orders...)...); len(left) != 0 {
		t.Fatalf("still named by %v", left)
	}
	// The next delivery goes on saying which fingerprint it replaced.
	if left := w.mentions(fingerprint); !slices.Equal(left, []string{"deployment_bindings.replaces_fp"}) {
		t.Fatalf("its fingerprint is still in %v", left)
	}
	for _, id := range jobs {
		if w.count(`SELECT count(*) FROM jobs WHERE id=?1`, id)+w.count(`SELECT count(*) FROM steps WHERE job_id=?`, id) != 0 {
			t.Fatal("the job of a deleted delivery is left")
		}
	}
	c = w.admin()
	if got := versionNumbers(c, w.certID); !slices.Equal(got, []int{2, 3}) {
		t.Fatalf("version numbers: %v", got)
	}
	var detail string
	backupOK(t, w.app.DB.SQL().QueryRow(`SELECT detail FROM audit_log WHERE action='certificate.version_deleted' AND object_id=?`, w.certID).Scan(&detail))
	for _, want := range []string{fingerprint, first, `"number":1`, `"environment":"lab"`, `"serial":`, `"not_after":`} {
		if !strings.Contains(detail, want) {
			t.Fatalf("the audit event lacks %s: %s", want, detail)
		}
	}
	w.requireSound()
	for _, path := range []string{"/api/v1/deployments", "/api/v1/jobs", "/api/v1/alerts", "/api/v1/retention", "/api/v1/reports/certificates", "/api/v1/consumers/" + w.consumerID} {
		c.must(200, "GET", path, nil)
	}
	w.restart()
	c = w.admin()
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	if got := versionNumbers(w.admin(), w.certID); !slices.Equal(got, []int{2, 3, 4}) {
		t.Fatalf("version numbers after a renewal: %v", got)
	}
}

// The latest version stays under the shortest periods, with its key.
func TestTheLatestVersionAlwaysStays(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	w.retain(periods(1, 1), periods(1, 1), periods(1, 1))
	w.longAfter()
	w.passes()
	v := w.versions()
	if len(v) != 1 || w.keyOf(v[0].ID) != 1 || expiredItem(t, w.admin(), v[0].ID) != nil {
		t.Fatalf("the latest version: %v", v)
	}
}

// What every combination of the two periods leaves of an unused version.
func TestPeriodsApplyToKeysAndRecordsSeparately(t *testing.T) {
	for _, tc := range []struct {
		name          string
		key, record   any
		keys, records int
	}{
		{"both without limit", nil, nil, 1, 1},
		{"only keys", 30, nil, 0, 1},
		{"both", 30, 30, 0, 0},
		{"record later", 30, 3000, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			w.configure(options{noBinding: true})
			first, _, _ := renewedTwice(t, w)
			w.retain(periods(tc.key, tc.record), periods(1, 1), periods(1, 1))
			w.longAfter()
			backupOK(t, w.app.Service.CleanupExpired(w.ctx))
			if tc.key != nil {
				w.passes()
			}
			records := w.count(`SELECT count(*) FROM versions WHERE id=?`, first)
			if w.keyOf(first) != tc.keys || records != tc.records {
				t.Fatalf("%d keys and %d records are left", w.keyOf(first), records)
			}
			w.requireSound()
		})
	}
}

// productionExpired has three versions of a production certificate, all expired
// for longer than any period used here.
func productionExpired(t *testing.T) (w *world, first, second, third string) {
	t.Helper()
	w = productionWorld(t, options{noBinding: true})
	for range 3 {
		w.clk.Advance(time.Hour)
		c := w.admin()
		w.singleUse(c, "force_renew", [2]string{"certificate", w.certID})
		c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
		w.drive()
	}
	v := w.ids(`SELECT id FROM versions WHERE certificate_id=? ORDER BY created_ms,rowid`, w.certID)
	if len(v) != 3 {
		t.Fatalf("fixture: %v", v)
	}
	w.exec(`UPDATE ca_profiles SET environment='production'`)
	w.spreadExpiry()
	w.longAfter()
	return w, v[0], v[1], v[2]
}

func (w *world) retentionGrant(c *client) map[string]any {
	w.t.Helper()
	for _, a := range w.approvals(c) {
		if a["action"] == "expired_retention" && a["state"] == "active" {
			return a
		}
	}
	return nil
}

// A period for production is its standing approval. It takes a review of what
// it affects and a fresh confirmation, and every deletion is recorded against it.
func TestProductionRetentionIsAStandingApproval(t *testing.T) {
	w, first, second, third := productionExpired(t)
	backupOK(t, w.cleanupPass())
	c := w.admin()
	kept := expiredReport(c)["keptWithoutLimit"].(map[string]any)["production"].(map[string]any)
	if kept["keys"] != float64(2) || kept["certificates"] != float64(2) || w.certificateKeys() != 3 {
		t.Fatalf("without limit: %v", kept)
	}
	lab := periods(90, nil)
	policy := retentionOf(lab, lab, periods(30, 60))
	review := c.must(200, "POST", cleanupPath+"/review", map[string]any{"policy": policy})
	now := review["now"].(map[string]any)["production"].(map[string]any)
	names, _ := review["names"].([]any)
	if now["keys"] != float64(2) || now["certificates"] != float64(2) || len(names) != 1 || names[0] != "lab wildcard" || review["moreNames"] != float64(0) {
		t.Fatalf("review: %v", review)
	}
	if at, err := time.Parse(time.RFC3339, review["firstRunAt"].(string)); err != nil || at.Sub(w.clk.Now()).Round(time.Minute) < 24*time.Hour {
		t.Fatalf("first run: %v %v", review["firstRunAt"], err)
	}
	change := func(p map[string]any, review any) map[string]any {
		return map[string]any{"certificates": map[string]any{"policy": p, "review": review}}
	}
	c.must(400, "PUT", cleanupPath, change(policy, review["review"]))
	c.must(403, "PUT", cleanupPath, with(change(policy, review["review"]), "ownPassword", "wrong"))
	c.must(409, "PUT", cleanupPath, confirmed(change(policy, "")))
	c.must(409, "PUT", cleanupPath, confirmed(change(retentionOf(lab, lab, periods(1, 1)), review["review"])))
	if w.retentionGrant(c) != nil || w.auditActions()["retention.policy.changed"] != 0 {
		t.Fatal("a refused change left something behind")
	}
	c.must(200, "PUT", cleanupPath, confirmed(change(policy, review["review"])))
	grant := w.retentionGrant(c)
	if grant == nil || grant["kind"] != "standing" || grant["expiresAt"] != nil || !strings.Contains(fmt.Sprint(grant["objects"]), "private keys 30 days, certificates 60 days") {
		t.Fatalf("the standing approval: %v", grant)
	}
	// It is not one that can be given on the Approvals page.
	c.must(400, "POST", approvals, map[string]any{"kind": "standing", "action": "expired_retention", "password": adminPassword, "reason": "test",
		"objects": []map[string]any{{"type": "retention_policy", "id": "private keys 1 days, certificates 1 days"}}})

	backupOK(t, w.app.Service.CleanupExpired(w.ctx))
	if w.certificateKeys() != 3 {
		t.Fatal("erased on the day of the change")
	}
	// Without a record of the use nothing goes.
	w.exec(`CREATE TRIGGER fail BEFORE INSERT ON audit_log WHEN NEW.action='approval.used' BEGIN SELECT RAISE(ABORT,'no audit'); END`)
	if err := w.cleanupPass(); err == nil || w.certificateKeys() != 3 {
		t.Fatalf("%d keys left, %v", w.certificateKeys(), err)
	}
	w.exec(`DROP TRIGGER fail`)
	w.passes()
	if w.hasVersion(first) || w.hasVersion(second) || w.keyOf(third) != 1 {
		t.Fatal("the wrong versions are left")
	}
	used := w.ids(`SELECT json_extract(detail,'$.deletes')||' '||json_extract(detail,'$.version') FROM audit_log WHERE action='approval.used' AND object_id=? ORDER BY 1`, grant["id"])
	want := []string{"key " + first, "key " + second, "record " + first, "record " + second}
	slices.Sort(want)
	if !slices.Equal(used, want) {
		t.Fatalf("recorded against the approval: %v", used)
	}
	if n := w.count(`SELECT count(*) FROM audit_log WHERE action='certificate.version_deleted' AND json_extract(detail,'$.approval')=?`, grant["id"]); n != 2 {
		t.Fatalf("%d deletions name the approval", n)
	}
	w.requireSound()

	// A change of the periods replaces the approval, a change elsewhere does not.
	w.retain(periods(10, nil), lab, periods(30, 60))
	if again := w.retentionGrant(w.admin()); again["id"] != grant["id"] {
		t.Fatal("a change for lab replaced the approval for production")
	}
	w.retain(periods(10, nil), lab, periods(40, 60))
	c = w.admin()
	next := w.retentionGrant(c)
	if next == nil || next["id"] == grant["id"] {
		t.Fatalf("the approval after new periods: %v", next)
	}
	// Unlimited withdraws it without a confirmation.
	c.must(200, "PUT", cleanupPath, change(retentionOf(lab, lab, periods(nil, nil)), ""))
	if w.retentionGrant(c) != nil || w.approvals(c)[next["id"].(string)]["state"] != "revoked" {
		t.Fatal("the approval is still in force")
	}
}

// Withdrawing the approval, on either page, stops a pass that is running.
func TestWithdrawalStopsARunningPass(t *testing.T) {
	const none = `retention_production_key_days=NULL,retention_production_record_days=NULL`
	for name, during := range map[string]string{
		"revoked under Approvals": `UPDATE approvals SET state='revoked' WHERE action='expired_retention'`,
		"set to unlimited":        `UPDATE policy SET ` + none,
		"a longer period":         `UPDATE policy SET retention_production_key_days=40`,
	} {
		t.Run(name, func(t *testing.T) {
			w, _, _, _ := productionExpired(t)
			w.retain(periods(nil, nil), periods(nil, nil), periods(30, 60))
			// The change arrives while the first key is erased.
			w.exec(`CREATE TRIGGER during AFTER INSERT ON audit_log WHEN NEW.action='key.erased' BEGIN ` + during + `; END`)
			backupOK(t, w.cleanupPass())
			if n := w.certificateKeys(); n != 2 {
				t.Fatalf("%d keys are left, want 2", n)
			}
			w.exec(`DROP TRIGGER during`)
			w.clk.Advance(24 * time.Hour)
			backupOK(t, w.app.Service.CleanupExpired(w.ctx))
			w.clk.Advance(24 * time.Hour)
			backupOK(t, w.app.Service.CleanupExpired(w.ctx))
			if n := w.certificateKeys(); n != 2 || w.count(`SELECT count(*) FROM versions`) != 3 {
				t.Fatalf("a later pass went on without the approval: %d keys", n)
			}
			w.requireSound()
		})
	}
}

// Revoking the approval on the Approvals page takes the period away, and the
// page says so.
func TestRevokedRetentionApprovalMeansUnlimited(t *testing.T) {
	w, first, _, _ := productionExpired(t)
	w.retain(periods(90, nil), periods(90, nil), periods(30, 60))
	c := w.admin()
	grant := w.retentionGrant(c)["id"].(string)
	c.must(200, "POST", approvals+"/"+grant+"/revoke", w.approvalRevokeBody(grant))
	production := expiredReport(c)["policy"].(map[string]any)["production"].(map[string]any)
	if production["keyDays"] != nil || production["recordDays"] != nil {
		t.Fatalf("the period is still shown: %v", production)
	}
	w.passes()
	if w.keyOf(first) != 1 {
		t.Fatal("erased after the approval was revoked")
	}
	// A period that is only in the policy row gives no approval either.
	w.exec(`UPDATE policy SET retention_production_key_days=1,retention_production_record_days=1`)
	w.passes()
	if w.keyOf(first) != 1 {
		t.Fatal("erased with a period that nobody approved")
	}
}

// Production rules apply as soon as one target is production, and the longest
// period of all environments decides.
func TestMixedEnvironments(t *testing.T) {
	for _, object := range []string{"consumer", "connection", "its CA now", "the CA of an older version"} {
		t.Run(object, func(t *testing.T) {
			w := newWorld(t)
			w.configure(options{})
			first, _, _ := renewedTwice(t, w)
			w.longAfter()
			switch object {
			case "consumer":
				w.exec(`UPDATE consumers SET environment='production'`)
			case "connection":
				w.exec(`UPDATE connection_profiles SET environment='production'`)
			default:
				// The certificate changed its CA. Only one of the two is production.
				w.exec(`CREATE TEMP TABLE other AS SELECT * FROM ca_profiles WHERE id=(SELECT ca_profile_id FROM certificates);
					UPDATE other SET id='ca_other',name='Other CA';
					INSERT INTO ca_profiles SELECT * FROM other;
					DROP TABLE other;
					UPDATE certificates SET ca_profile_id='ca_other'`)
				if object == "its CA now" {
					w.exec(`UPDATE ca_profiles SET environment='production' WHERE id='ca_other'`)
				} else {
					w.exec(`UPDATE ca_profiles SET environment='production' WHERE id<>'ca_other'`)
				}
			}
			i := expiredItem(t, w.admin(), first)
			if i["state"] != "unlimited" || i["decidedBy"] != "production" || i["environment"] != "lab" {
				t.Fatalf("production without limit: %v", i)
			}
			backupOK(t, w.cleanupPass())
			if w.keyOf(first) != 1 {
				t.Fatal("erased after the period for lab")
			}
			// Production has the shorter period now, so the one for lab decides.
			w.retain(periods(3650, nil), periods(1, 1), periods(30, 30))
			if i = expiredItem(t, w.admin(), first); i["state"] != "scheduled" || i["decidedBy"] != "lab" {
				t.Fatalf("lab with the longer period: %v", i)
			}
			// It still counts as production in the review.
			review := w.admin().must(200, "POST", cleanupPath+"/review", map[string]any{"policy": retentionOf(periods(60, nil), periods(1, 1), periods(20, 30))})
			if now := review["now"].(map[string]any)["production"].(map[string]any); now["keys"] != float64(1) || len(review["names"].([]any)) != 1 {
				t.Fatalf("review: %v", review)
			}
			// So shortening lab reaches production certificates as well.
			shorter := map[string]any{"certificates": map[string]any{"policy": retentionOf(periods(60, nil), periods(1, 1), periods(30, 30))}}
			w.admin().must(409, "PUT", cleanupPath, shorter)
			change := shorter["certificates"].(map[string]any)
			change["review"] = w.admin().must(200, "POST", cleanupPath+"/review", map[string]any{"policy": change["policy"]})["review"]
			w.admin().must(400, "PUT", cleanupPath, shorter)
			w.retain(periods(60, nil), periods(1, 1), periods(30, 30))
			grant := w.retentionGrant(w.admin())["id"]
			w.passes()
			if w.keyOf(first) != 0 || !w.hasVersion(first) {
				t.Fatal("the key is left or the record is gone")
			}
			if n := w.count(`SELECT count(*) FROM audit_log WHERE action='approval.used' AND object_id=?`, grant); n != 1 {
				t.Fatalf("%d uses of the approval, want 1", n)
			}
		})
	}
}

// A policy row that is missing or makes no sense deletes nothing.
func TestDamagedRetentionPolicyMeansUnlimited(t *testing.T) {
	for name, damage := range map[string]string{
		"missing":              `DELETE FROM policy`,
		"zero":                 `UPDATE policy SET retention_lab_key_days=0`,
		"negative":             `UPDATE policy SET retention_lab_key_days=-1`,
		"record before key":    `UPDATE policy SET retention_lab_record_days=1`,
		"record without a key": `UPDATE policy SET retention_lab_key_days=NULL,retention_lab_record_days=1`,
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.configure(options{})
			first, _, _ := renewedTwice(t, w)
			w.longAfter()
			var next int64
			backupOK(t, w.app.DB.SQL().QueryRow(`SELECT retention_next_ms FROM policy`).Scan(&next))
			conn, err := w.app.DB.SQL().Conn(w.ctx)
			backupOK(t, err)
			for _, q := range []string{`PRAGMA ignore_check_constraints=ON`, damage, `PRAGMA ignore_check_constraints=OFF`} {
				_, err := conn.ExecContext(w.ctx, q)
				backupOK(t, err)
			}
			backupOK(t, conn.Close())
			w.clk.Advance(store.T(next).Sub(w.clk.Now()))
			if err := w.app.Service.CleanupExpired(w.ctx); err != nil {
				t.Fatal(err)
			}
			lab := expiredReport(w.admin())["policy"].(map[string]any)["lab"].(map[string]any)
			if w.keyOf(first) != 1 || lab["keyDays"] != nil || lab["recordDays"] != nil {
				t.Fatalf("%d keys, shown as %v", w.keyOf(first), lab)
			}
		})
	}
}

// A clock that jumps ahead or back deletes nothing at once.
func TestCleanupAfterAClockChange(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	first, _, _ := renewedTwice(t, w)
	w.longAfter() // years later in one step: the overdue pass only plans
	w.clk.Advance(-400 * 24 * time.Hour)
	backupOK(t, w.app.Service.CleanupExpired(w.ctx))
	var next int64
	backupOK(t, w.app.DB.SQL().QueryRow(`SELECT retention_next_ms FROM policy`).Scan(&next))
	if wait := store.T(next).Sub(w.clk.Now()); wait != lifecycle.CleanupFirstWait || w.keyOf(first) != 1 {
		t.Fatalf("after the clock was set back the next pass is in %v", wait)
	}
	w.clk.Advance(400 * 24 * time.Hour)
	backupOK(t, w.app.Service.CleanupExpired(w.ctx))
	if w.keyOf(first) != 1 {
		t.Fatal("a pass that is long overdue erased a key")
	}
}

// A certificate revoked by a VERNIMP CA stays until a CRL issued after its
// expiry carries it.
func TestRevokedRecordStaysUntilItsLastCRL(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	c := w.admin()
	caID := id(w, c.must(201, "POST", issuingCAsPath, map[string]any{"name": "Retention test CA", "environment": "lab"}))
	v, leaf := issueFromCA(w, caID, "Short lived")
	w.certID = v.CertificateID
	c.must(202, "POST", issuingCAsPath+"/"+caID+"/revocations", w.revocationBody(v, 1))
	w.drive()
	w.clk.Advance(time.Hour)
	w.admin().must(202, "POST", "/api/v1/certificates/"+v.CertificateID+"/force-renew", nil)
	w.drive()
	w.retain(periods(1, 1), periods(nil, nil), periods(nil, nil))
	w.longAfter()
	generation, _, list := issuingGeneration(w, caID+"-g1")
	if len(list.RevokedCertificateEntries) != 1 || list.ThisUpdate.After(leaf.NotAfter) {
		t.Fatalf("fixture: the CRL of %v", list.ThisUpdate)
	}
	backupOK(t, w.cleanupPass())
	if i := expiredItem(t, w.admin(), v.ID); w.keyOf(v.ID) != 0 || i["state"] != "held" || !strings.Contains(i["reason"].(string), "revocation list") {
		t.Fatalf("before a later CRL: %v", i)
	}
	backupOK(t, w.app.Service.IssuingCA.RefreshCRLs(w.ctx))
	w.drive()
	after, _, last := issuingGeneration(w, caID+"-g1")
	if after.CRLNumber <= generation.CRLNumber || !last.ThisUpdate.After(leaf.NotAfter) || len(last.RevokedCertificateEntries) != 1 {
		t.Fatalf("the CRL after the expiry: %v with %d entries", last.ThisUpdate, len(last.RevokedCertificateEntries))
	}
	w.passes()
	if w.hasVersion(v.ID) {
		t.Fatalf("still there: %v", expiredItem(t, w.admin(), v.ID))
	}
	w.requireSound()
	if left := w.mentions(v.ID); len(left) != 0 {
		t.Fatalf("still named by %v", left)
	}
}

// A restore from before the deletion brings the record back without its key,
// and production without its standing approval.
func TestDeletedRecordAfterRestore(t *testing.T) {
	w, first, second, third := productionExpired(t)
	w.retain(periods(90, nil), periods(90, nil), periods(30, 60))
	_, older := w.copyBackup()
	w.passes()
	if w.hasVersion(first) || w.hasVersion(second) {
		t.Fatal("fixture: not deleted")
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
	if !w.hasVersion(first) || w.keyOf(first)+w.keyOf(second) != 0 || w.keyOf(third) != 1 {
		t.Fatalf("after the restore: %v, %d keys", w.hasVersion(first), w.certificateKeys())
	}
	c := w.admin()
	production := expiredReport(c)["policy"].(map[string]any)["production"].(map[string]any)
	if production["keyDays"] != nil || w.retentionGrant(c) != nil {
		t.Fatalf("the standing approval survived the restore: %v", production)
	}
	// While the restore is not acknowledged production cannot be set.
	policy := retentionOf(periods(90, nil), periods(90, nil), periods(30, 60))
	review := c.must(200, "POST", cleanupPath+"/review", map[string]any{"policy": policy})
	c.must(409, "PUT", cleanupPath, confirmed(map[string]any{"certificates": map[string]any{"policy": policy, "review": review["review"]}}))
}

const cleanupReauthRoute = "POST /api/v1/cleanup/reauth"

// exerciseCleanupReauth sets a period for production as a directory
// administrator, whose confirmation is a new sign-in for exactly this change.
func exerciseCleanupReauth(t *testing.T) *world {
	t.Helper()
	w, d, c, _ := approvalWorld(t)
	policy := retentionOf(periods(90, nil), periods(90, nil), periods(30, 60))
	review := c.must(200, "POST", cleanupPath+"/review", map[string]any{"policy": policy})["review"]
	change := map[string]any{"policy": policy, "review": review}
	c.must(409, "POST", cleanupPath+"/reauth", with(change, "review", "another"))
	proof, _ := confirm(w, d, c, cleanupPath+"/reauth", change, entradouble.Admin)
	other := retentionOf(periods(90, nil), periods(90, nil), periods(29, 60))
	otherReview := c.must(200, "POST", cleanupPath+"/review", map[string]any{"policy": other})["review"]
	c.must(403, "PUT", cleanupPath, map[string]any{"certificates": map[string]any{"policy": other, "review": otherReview}, "reauthId": proof})
	proof, _ = confirm(w, d, c, cleanupPath+"/reauth", change, entradouble.Admin)
	c.must(200, "PUT", cleanupPath, map[string]any{"certificates": change, "reauthId": proof})
	if w.count(`SELECT count(*) FROM approvals WHERE action='expired_retention' AND state='active'`) != 1 {
		t.Fatal("no standing approval")
	}
	return w
}

func TestDirectoryAdministratorSetsProductionRetention(t *testing.T) { exerciseCleanupReauth(t) }

// Clients that renew by themselves are still recognized after the record of
// their first certificate is gone.
func TestClientRenewedRecordsAreDeleted(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	protocol := acmeserver.New(w.app.Service.IssuingCA, w.app.Engine, acmeserver.Options{
		Origin: w.srv.URL, Validate: func(context.Context, acmeserver.Profile, acmeserver.Proof) error { return nil },
	})
	w.app.API.Enrollment, w.app.Service.Enrollment = protocol, protocol
	admin := w.admin()
	caID := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{"name": "Enrollment CA", "environment": "lab"}))
	profile := admin.must(201, "POST", "/api/v1/acme-profiles", enrollmentProfileInput("Enrollment profile", caID))
	credential := admin.must(201, "POST", "/api/v1/acme-profiles/"+profile["id"].(string)+"/eab", map[string]any{"label": "Client"})
	core := newACMERouteClient(t, w, profile["directory"].(string), credential)
	const host = "route-enrollment.example.test"
	var drafts []string
	enroll := func() {
		t.Helper()
		acmesFinalizeRouteOrder(t, w, core, host)
		c := w.admin()
		draft := id(w, map[string]any{"id": c.must(201, "POST", "/api/v1/csr-requests", map[string]any{"caId": caID, "pem": acmesCSRPem(t, host), "validityDays": 30})["certificateId"]})
		c.must(200, "POST", "/api/v1/csr-requests/"+draft+"/sign", nil)
		drafts = append(drafts, draft)
	}
	enroll()
	w.clk.Advance(20 * 24 * time.Hour)
	enroll()
	certificates := w.ids(`SELECT certificate_id FROM csr_enrollments ORDER BY source`)
	if len(certificates) != 2 || w.count(`SELECT count(*) FROM versions`) != 4 {
		t.Fatalf("fixture: %v, %d versions", certificates, w.count(`SELECT count(*) FROM versions`))
	}
	w.retain(periods(1, 1), periods(nil, nil), periods(nil, nil))
	w.clk.Advance(14 * 24 * time.Hour)
	backupOK(t, w.app.Service.CleanupExpired(w.ctx)) // plans the first pass
	first := w.ids(`SELECT version_id FROM csr_enrollments WHERE source<>'csr'`)[0]
	later := w.ids(`SELECT version_id FROM acmes_orders WHERE version_id<>?`, first)[0]
	validation := w.ids(`SELECT h.job_id FROM acmes_challenges h JOIN acmes_authorizations a ON a.id=h.authorization_id
		JOIN acmes_orders o ON o.id=a.order_id WHERE o.version_id=? AND h.job_id IS NOT NULL`, first)[0]
	for _, hold := range []struct{ reason, id, add, remove string }{
		{"An ACME client is recognized by it", later, `UPDATE acmes_orders SET version_id=NULL WHERE version_id=?`,
			`UPDATE acmes_orders SET version_id=? WHERE version_id IS NULL`},
		{"An ACME validation for it is not finished", validation, `UPDATE jobs SET state='needs_attention' WHERE id=?`,
			`UPDATE jobs SET state='succeeded' WHERE id=?`},
	} {
		w.exec(hold.add, hold.id)
		w.passes()
		if i := expiredItem(t, w.admin(), first); !w.hasVersion(first) || i["state"] != "held" || !strings.Contains(i["reason"].(string), hold.reason) {
			t.Fatalf("%s: %v", hold.reason, i)
		}
		w.exec(hold.remove, hold.id)
	}
	w.passes()
	if n := w.count(`SELECT count(*) FROM versions`); n != 2 {
		t.Fatalf("%d versions are left: %v", n, expiredReport(w.admin())["items"])
	}
	for _, certificate := range certificates {
		if got := versionNumbers(w.admin(), certificate); !slices.Equal(got, []int{2}) {
			t.Fatalf("version numbers: %v", got)
		}
	}
	// An already answered request is never signed again.
	before := w.count(`SELECT count(*) FROM versions`)
	for _, draft := range drafts[1:] {
		w.admin().do("POST", "/api/v1/csr-requests/"+draft+"/sign", nil, nil)
	}
	if w.count(`SELECT count(*) FROM versions`) != before {
		t.Fatal("an answered request was signed again")
	}
	enroll()
	for _, certificate := range certificates {
		if got := versionNumbers(w.admin(), certificate); !slices.Equal(got, []int{2, 3}) {
			t.Fatalf("the client was not recognized: %v", got)
		}
	}
	w.requireSound()
}

// An MCP token has the role of its account, but changes no retention.
func TestMCPChangesNoRetention(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin := w.app.Service.As(lifecycle.Actor{ID: w.userID("admin"), Role: authz.Admin})
	ctx := approval.WithMCPToken(w.ctx, "token", string(authz.Admin))
	if err := admin.SetRetention(ctx, lifecycle.RetentionPolicy{}, ""); !errors.Is(err, authz.ErrRole) {
		t.Fatalf("policy: %v", err)
	}
	if _, err := admin.ReviewRetention(ctx, lifecycle.RetentionPolicy{}); !errors.Is(err, authz.ErrRole) {
		t.Fatalf("review: %v", err)
	}
	if err := admin.SetHistoryRetention(ctx, nil); !errors.Is(err, authz.ErrRole) {
		t.Fatalf("history: %v", err)
	}
	if w.auditActions()["retention.policy.changed"] != 0 {
		t.Fatal("a change was recorded")
	}
	if err := admin.SetRetention(w.ctx, lifecycle.RetentionPolicy{}, ""); err != nil {
		t.Fatalf("without MCP: %v", err)
	}
	// Whatever calls it, production needs the fresh confirmation.
	production := lifecycle.RetentionPolicy{Production: lifecycle.RetentionPeriods{KeyDays: new(30)}}
	review, err := admin.ReviewRetention(w.ctx, production)
	backupOK(t, err)
	if err := admin.SetRetention(w.ctx, production, review.Review); !errors.Is(err, approval.ErrInvalid) {
		t.Fatalf("without a confirmation: %v", err)
	}
}

// Everything that still needs the record keeps it, and the page says what.
func TestRecordsThatAreNeededAreKept(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	first, _, third := renewedTwice(t, w)
	w.retain(periods(1, 1), periods(nil, nil), periods(nil, nil))
	w.longAfter()
	now := store.Ms(w.clk.Now())
	w.exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms)
		SELECT 'removed','retire_import','retire_import:'||id,'deployment',id,'succeeded',0,?,? FROM deployments WHERE version_id=?`, now, now, first)
	w.exec(`INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr) VALUES('host','agent.example.test','192.0.2.1','lab','fp','active',1,X'')`)
	delivery, job := w.ids(`SELECT id FROM deployments WHERE version_id=?`, first)[0], w.ids(`SELECT job_id FROM deployments WHERE version_id=?`, first)[0]
	later := w.ids(`SELECT id FROM deployments WHERE version_id=?`, third)[0]
	operation := func(state, lease string) string {
		return `INSERT INTO worker_operations(id,call_key,host_id,job_id,delivery_id,state,operation,offered_ms,lease) VALUES('op','call','host','` + job + `','` + delivery + `','` + state + `','{}',1,'` + lease + `')`
	}
	for _, hold := range []struct {
		reason string
		add    []string
		remove []string
	}{
		{"still on a target", []string{`UPDATE jobs SET state='failed' WHERE id='removed'`}, []string{`UPDATE jobs SET state='succeeded' WHERE id='removed'`}},
		{"An order at the CA is not settled", []string{`UPDATE dns_records SET state='created'`}, []string{`UPDATE dns_records SET state='removed'`}},
		{"A delivery of it is not finished", []string{`UPDATE deployment_bindings SET state='restoring' WHERE deployment_id='` + delivery + `'`},
			[]string{`UPDATE deployment_bindings SET state='verified' WHERE deployment_id='` + delivery + `'`}},
		{"never confirmed", []string{operation("unknown", "held"), `UPDATE deployments SET state='failed'`},
			[]string{`DELETE FROM worker_operations`, `UPDATE deployments SET state='succeeded'`}},
		{"never confirmed", []string{`INSERT INTO service_apply_journal(intent_id,job_id,binding_id,selection,state,intended_ms) VALUES('intent','` + job + `','b','s','intended',1)`},
			[]string{`DELETE FROM service_apply_journal`}},
		{"latest report of a host agent", []string{operation("reported", ""),
			`INSERT INTO worker_observations(operation_id,host_id,job_id,observed_ms,kind,binding,result) VALUES('op','host','` + job + `',1,'read_binding','b','{}')`},
			[]string{`DELETE FROM worker_observations`, `DELETE FROM worker_operations`}},
		{"later delivery", []string{`UPDATE deployments SET superseded_by='` + delivery + `' WHERE id='` + later + `'`}, []string{`UPDATE deployments SET superseded_by='' WHERE id='` + later + `'`}},
		{"open alert", []string{`INSERT INTO alerts(id,object_type,object_id,condition,state,message,opened_ms,updated_ms) VALUES('alert','deployment','` + delivery + `','test','open','x',1,1)`},
			[]string{`UPDATE alerts SET state='closed',closed_ms=1 WHERE id='alert'`}},
		{"Its revocation at the CA is not confirmed", []string{`INSERT INTO acme_revocations(version_id,fingerprint,reason,state,requested_ms) VALUES('` + first + `','x',0,'unknown',1)`},
			[]string{`DELETE FROM acme_revocations`}},
		{"does not last longer", []string{`UPDATE versions SET not_after_ms=not_after_ms-86400000*5 WHERE id='` + third + `'`}, []string{`UPDATE versions SET not_after_ms=not_after_ms+86400000*5 WHERE id='` + third + `'`}},
	} {
		for _, q := range hold.add {
			w.exec(q)
		}
		backupOK(t, w.cleanupPass())
		i := expiredItem(t, w.admin(), first)
		if !w.hasVersion(first) || i["state"] != "held" || !strings.Contains(i["reason"].(string), hold.reason) {
			t.Fatalf("%s: %v", hold.reason, i)
		}
		// The private key is not kept for the sake of the record.
		if w.keyOf(first) != 0 {
			t.Fatalf("%s: the key is still there", hold.reason)
		}
		for _, q := range hold.remove {
			w.exec(q)
		}
	}
	w.passes()
	if w.hasVersion(first) {
		t.Fatalf("nothing holds it: %v", expiredItem(t, w.admin(), first))
	}
	w.requireSound()
}
