package e2e_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
)

func alertConditions(t *testing.T, w *world, query string) []string {
	t.Helper()
	var out []string
	for _, a := range objects(w.admin().must(200, "GET", "/api/v1/alerts"+query, nil)["alerts"]) {
		out = append(out, a["state"].(string)+" "+a["condition"].(string))
	}
	slices.Sort(out)
	return out
}

func TestAlertListFiltersByState(t *testing.T) {
	w := newWorld(t)
	raise := func(condition string) {
		t.Helper()
		backupOK(t, w.app.Audit.RaiseAlert(w.ctx, w.app.DB.SQL(), "system", "test", condition, "test"))
	}
	raise("expiring")
	raise("audit_chain")
	backupOK(t, w.app.Audit.CloseAlert(w.ctx, w.app.DB.SQL(), "system", "test", "audit_chain"))
	for query, want := range map[string]string{
		"":              "closed audit_chain,open expiring",
		"?state=open":   "open expiring",
		"?state=closed": "closed audit_chain",
	} {
		if got := strings.Join(alertConditions(t, w, query), ","); got != want {
			t.Errorf("%q: %s, want %s", query, got, want)
		}
	}
	c := w.admin()
	for _, bad := range []string{"all", "", "Open"} {
		if status, out := c.do("GET", "/api/v1/alerts?state="+bad, nil, nil); status != 400 {
			t.Errorf("state=%q: %d %v", bad, status, out)
		}
	}
}

// A system alert is titled and summarised in words, not by its condition name or
// by the sentence of an unknown failure.
func TestSystemAlertsHaveTitlesAndSummaries(t *testing.T) {
	w := newWorld(t)
	conditions := []string{"console_names", "console_certificate", "audit_chain", "update_check_failed",
		"update_failed", "update_hold_stuck", "update_forward_retrying", "backup_stale", "backup_retention:0123456789abcdef", "disk_space", "tenant_unavailable"}
	for _, condition := range conditions {
		backupOK(t, w.app.Audit.RaiseAlert(w.ctx, w.app.DB.SQL(), "system", "test", condition, "The details of "+condition+"."))
	}
	listed := objects(w.get("/api/v1/alerts")["alerts"])
	if len(listed) < len(conditions) {
		t.Fatalf("%d alerts", len(listed))
	}
	for _, a := range listed {
		title, _ := a["title"].(string)
		if title == "" || title == a["condition"] || strings.Contains(title, "_") {
			t.Errorf("%v: title %q", a["condition"], title)
		}
		cv, _ := a["cause"].(map[string]any)
		summary, _ := cv["summary"].(string)
		if summary == "" || summary == "The work failed." {
			t.Errorf("%v: summary %q", a["condition"], summary)
		}
	}
}

// confirm_worker can be previewed like the other gated actions, and the
// preview names the host it would be about.
func TestApprovalPreviewKnowsConfirmWorker(t *testing.T) {
	w := newWorldWith(t, worldOptions{labNetworks: []string{"127.0.0.1/32"}, productionDevices: []string{"127.0.0.2/32"}, loopback: true, workers: true, noCA: true, noDev: true})
	s := workerServer(t, w)
	d := pendingWorker(t, w, s, "preview.lab.test", "production")
	c := w.admin()
	question := map[string]any{"action": approval.ActionConfirmWorker, "workerHostId": d.ID}
	p := c.must(200, "POST", "/api/v1/approvals/preview", question)
	if !strings.Contains(fmt.Sprint(p), d.ID) || !strings.Contains(fmt.Sprint(p), approval.ActionConfirmWorker) {
		t.Fatalf("preview does not name the action and host: %v", p)
	}
	if status, out := c.do("POST", "/api/v1/approvals/preview", map[string]any{"action": approval.ActionConfirmWorker, "workerHostId": "wrk_unknown"}, nil); status != 404 && status != 400 {
		t.Fatalf("unknown host: %d %v", status, out)
	}
	if status, out := c.do("POST", "/api/v1/approvals/preview", map[string]any{"action": "no_such_action", "workerHostId": d.ID}, nil); status != 400 {
		t.Fatalf("unknown action: %d %v", status, out)
	}
}

// A host connection is named by the host name; a second one of that name is
// numbered, and no id appears in it.
func TestHostConnectionNameHasNoID(t *testing.T) {
	w := newWorldWith(t, worldOptions{workers: true, noCA: true, noDev: true})
	s := workerServer(t, w)
	name := func(connection string) string {
		t.Helper()
		var out string
		backupOK(t, w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT name FROM connection_profiles WHERE id=?`, connection).Scan(&out))
		return out
	}
	first := pendingWorker(t, w, s, "twin.lab.test", "lab")
	if got := name(activateWorker(t, w, first)); got != "twin.lab.test" {
		t.Fatalf("first name %q", got)
	}
	w.admin().must(204, "POST", "/api/v1/hosts/"+first.ID+"/revoke", typedName(first.Name))
	second := pendingWorker(t, w, s, "twin.lab.test", "lab")
	if got := name(activateWorker(t, w, second)); got != "twin.lab.test 2" {
		t.Fatalf("second name %q", got)
	}
}
