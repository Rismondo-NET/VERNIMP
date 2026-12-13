package e2e_test

import (
	"reflect"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
)

func TestRetryPreviewPreservesRemovalScope(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	admin := w.admin()
	for range 2 {
		admin.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
		w.drive()
	}
	admin.must(200, "PUT", retentionPath, map[string]any{"graceDays": 1, "automatic": true})
	items := objects(admin.must(200, "GET", retentionPath, nil)["items"])
	old := items[2]
	w.clk.Advance(time.Hour)
	w.drive()
	w.dev.SetFaults(fortiosdouble.Faults{LeafOnly: true})
	w.clk.Advance(24 * time.Hour)
	w.drive()
	admin = w.admin()
	items = objects(admin.must(200, "GET", retentionPath, nil)["items"])
	if items[2]["cleanupJobId"] == nil || items[2]["cleanupJobId"] == "" || w.dev.Calls(fortiosdouble.CallDelete) != 0 {
		t.Fatalf("expected a held retirement job, got %v, %v", items[2]["state"], items[2]["cleanupState"])
	}
	if _, err := w.app.DB.SQL().Exec("UPDATE certificates SET environment='production' WHERE id=?", w.certID); err != nil {
		t.Fatal(err)
	}
	const preview = "/api/v1/approvals/preview"
	named := admin.must(200, "POST", preview, map[string]any{"action": "retire_import", "deploymentId": old["receiptId"]})
	retry := admin.must(200, "POST", preview, map[string]any{"action": "retry", "jobId": items[2]["cleanupJobId"]})
	if retry["action"] != "retire_import" || retry["production"] != true || !reflect.DeepEqual(retry["named"], named["named"]) {
		t.Fatalf("retry preview must preserve exact removal authority, got %v", retry["action"])
	}
}
