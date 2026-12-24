package e2e_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
)

// A removed host nobody depends on goes for good, with the connection that was
// made for its key. The same machine can then enroll as a new host.
func TestDeletingARemovedHost(t *testing.T) {
	w := newWorldWith(t, worldOptions{workers: true, noCA: true, noDev: true})
	s := workerServer(t, w)
	c := w.admin()
	item, _ := createEnrollmentCode(t, c, map[string]any{"name": "Rollout", "environment": "lab"})
	d := pendingWorker(t, w, s, "gone.lab.test", "lab")
	path := "/api/v1/hosts/" + d.ID
	connection := activateWorker(t, w, d)
	connections := func(id string) int { return w.count(`SELECT COUNT(*) FROM connection_profiles WHERE id=?`, id) }
	c.must(409, "POST", path+"/delete", nil)
	c.must(204, "POST", path+"/revoke", typedName(d.Name))
	w.exec(`UPDATE worker_hosts SET enrollment_method='bulk',bulk_code_id=? WHERE id=?`, str(item["id"]), d.ID)
	c.must(204, "DELETE", enrollmentCodes+"/"+str(item["id"])+"/record", nil)

	w.exec(`CREATE TRIGGER stop_delete BEFORE INSERT ON audit_log WHEN NEW.action='connection_profile.deleted' BEGIN SELECT RAISE(ABORT,'test failure'); END`)
	c.must(500, "POST", path+"/delete", nil)
	c.must(200, "GET", path, nil)
	if connections(connection) != 1 || w.count(`SELECT COUNT(*) FROM audit_log WHERE action='worker.deleted'`) != 0 {
		t.Fatal("a failed deletion left something behind")
	}
	w.exec(`DROP TRIGGER stop_delete`)

	// An unsettled update keeps its place in the production rollout, and only
	// the host leads to it.
	w.exec(`UPDATE worker_hosts SET environment='production' WHERE id=?`, d.ID)
	w.exec(`INSERT INTO worker_agent_updates(id,host_id,release,version,sha256,previous_version,automatic,state,created_ms,updated_ms) VALUES('update',?,'r','2.0.0','x','1.0.0',0,'unknown',1,1)`, d.ID)
	c.must(409, "POST", path+"/delete", nil)
	c.must(200, "GET", path, nil)
	w.exec(`DELETE FROM worker_agent_updates`)
	w.exec(`UPDATE worker_hosts SET environment='lab' WHERE id=?`, d.ID)

	w.user("operator").must(403, "POST", path+"/delete", nil)
	c.must(204, "POST", path+"/delete", nil)
	c.must(404, "GET", path, nil)
	c.must(404, "POST", path+"/delete", nil)
	if connections(connection) != 0 {
		t.Fatal("the unused connection was kept")
	}
	if hosts := objects(c.must(200, "GET", "/api/v1/hosts", nil)["hosts"]); len(hosts) != 0 {
		t.Fatalf("hosts after the deletion: %v", hosts)
	}
	if w.count(`SELECT COUNT(*) FROM worker_hosts`) != 0 || w.count(`SELECT COUNT(*) FROM worker_bulk_codes`) != 0 {
		t.Fatal("a row nothing refers to was kept")
	}
	if w.count(`SELECT COUNT(*) FROM audit_log WHERE action='worker.deleted' AND object_id=? AND detail LIKE '%gone.lab.test%'`, d.ID) != 1 {
		t.Fatal("the deletion does not name the host in the audit log")
	}
	status, _, err := d.Request(w.ctx, workerPrefix+"poll", struct{}{}, &d.Peer)
	wantWorkerStatus(t, 401, status, err)

	code := c.must(201, "POST", "/api/v1/hosts/enrolments", map[string]string{"hostname": d.Name, "address": "127.0.0.1", "environment": "lab"})["code"].(string)
	old := d.ID
	status, err = d.Enrol(w.ctx, code)
	wantWorkerStatus(t, 202, status, err)
	if d.ID == old || activateWorker(t, w, d) == "" {
		t.Fatal("the same key did not come back as a new host")
	}
}

// What still depends on the host keeps it. History keeps an unlisted row, so
// an old delivery stays readable.
func TestDeletingAHostWithDependentsAndHistory(t *testing.T) {
	w := workerSetupBinding(t, false, adapters.Binding{Kind: "iis", Params: map[string]string{"site": "Default Web Site", "ip": "*", "port": "443", "hostname": "agent.lab.example.test"}})
	w.issue()
	w.run(func() bool { return w.dep().State == "succeeded" })
	delivery := "/api/v1/deployments/" + w.dep().ID
	c := w.admin()
	path := "/api/v1/hosts/" + w.worker.ID
	c.must(204, "POST", path+"/revoke", typedName(w.worker.Name))
	w.exec(`UPDATE consumers SET name='Intranet portal' WHERE id=?`, w.consumer)
	if refused := fmt.Sprint(c.must(409, "POST", path+"/delete", nil)); !strings.Contains(refused, "1 consumer still uses the connection of this host: Intranet portal.") {
		t.Fatalf("the refusal does not name the consumer: %s", refused)
	}
	c.must(200, "GET", path, nil)
	if w.count(`SELECT COUNT(*) FROM connection_profiles WHERE id=?`, w.connection) != 1 {
		t.Fatal("a refused deletion removed the connection")
	}

	// As the removal of the consumer leaves it.
	w.exec(`DELETE FROM bindings WHERE consumer_id=?`, w.consumer)
	w.exec(`UPDATE consumers SET paused=1,removed_name=name,name='removed:'||id,connection_profile_id=NULL WHERE id=?`, w.consumer)
	w.clk.Advance(time.Second)
	c.must(204, "POST", path+"/delete", nil)
	c.must(404, "GET", path, nil)
	if w.count(`SELECT COUNT(*) FROM connection_profiles WHERE id=?`, w.connection) != 0 {
		t.Fatal("the unused connection was kept")
	}
	c.must(404, "POST", path+"/delete", nil)
	c.must(200, "GET", delivery, nil)
	if hosts := objects(c.must(200, "GET", "/api/v1/hosts", nil)["hosts"]); len(hosts) != 0 {
		t.Fatalf("hosts after the deletion: %v", hosts)
	}
	if w.count(`SELECT COUNT(*) FROM worker_hosts WHERE id=? AND deleted_ms IS NOT NULL AND connection_id IS NULL`, w.worker.ID) != 1 {
		t.Fatal("the history of the host lost its row")
	}
}
