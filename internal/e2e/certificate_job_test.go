package e2e_test

import (
	"reflect"
	"testing"
)

func TestCertificateLatestIssueOutsideRecentJobs(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin := w.admin()
	scoped := w.user("scoped")
	path := "/api/v1/certificates/" + w.certID
	detail := path + "?include=destinations"
	if _, ok := admin.must(200, "GET", detail, nil)["latestIssueJob"]; ok {
		t.Fatal("an unissued certificate without a job should not show a job")
	}
	team := id(w, admin.must(201, "POST", "/api/v1/teams", map[string]any{
		"name": "Readers", "memberSources": []map[string]any{{"source": "local", "principal": w.userID("scoped-user"), "access": "manage"}},
		"connectionProfileIds": []string{w.connID},
	}))
	scoped.must(404, "GET", detail, nil)
	admin.must(204, "PUT", path+"/owner-team", map[string]any{"teamId": team})
	w.issue()
	var want map[string]any
	for _, job := range objects(scoped.must(200, "GET", "/api/v1/jobs", nil)["jobs"]) {
		if job["subjectId"] == w.certID {
			want = job
			break
		}
	}
	if want == nil || want["state"] != "queued" {
		t.Fatal("expected a visible queued issuance")
	}
	// Fill the global recent list with unrelated completed work.
	_, err := w.app.DB.SQL().ExecContext(w.ctx, `WITH RECURSIVE n(i) AS (
		SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<500)
		INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms)
		SELECT 'later-'||i,'fixture','later-'||i,'certificate','other','succeeded',0,0,0 FROM n`)
	backupOK(t, err)
	if _, ok := admin.must(200, "GET", path, nil)["latestIssueJob"]; ok {
		t.Fatal("default API response changed")
	}
	for _, c := range []*client{admin, scoped} {
		if got := c.must(200, "GET", detail, nil)["latestIssueJob"]; !reflect.DeepEqual(got, want) {
			t.Fatal("certificate detail lost or changed the issue job outside the recent list")
		}
	}
	// A retry reuses its row. An intervening stopped job must not hide it.
	_, err = w.app.DB.SQL().ExecContext(w.ctx, `UPDATE jobs SET kind='issue',subject_id=?,state='failed' WHERE id='later-1'`, w.certID)
	backupOK(t, err)
	if got := scoped.must(200, "GET", detail, nil)["latestIssueJob"]; !reflect.DeepEqual(got, want) {
		t.Fatal("a later stopped order masked the active job")
	}
	_, err = w.app.DB.SQL().ExecContext(w.ctx, `UPDATE jobs SET state='failed' WHERE id=?`, want["id"])
	backupOK(t, err)
	_, err = w.app.DB.SQL().ExecContext(w.ctx, `INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,finalize_sent_ms,created_ms,updated_ms)
		SELECT 'old-order',id,?,ca_profile_id,'failed','key',1,1,1 FROM certificates WHERE id=?`, want["id"], w.certID)
	backupOK(t, err)
	job := scoped.must(200, "GET", detail, nil)["latestIssueJob"].(map[string]any)
	w.expect(job, "id", want["id"])
	w.expect(job, "issueRecovery", "collect")
}
