package e2e_test

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/cloudflaredouble"
)

func TestCloudflareLostDeleteAnswerResumesOnlyCleanup(t *testing.T) {
	w, _ := cloudflareWorld(t)
	w.cf.SetFaults(cloudflaredouble.Faults{LoseDeleteAnswer: true})
	w.issued()
	if w.cf.Calls("POST /zones/") != 1 || w.cf.Calls("DELETE /zones/") != 1 || w.versionCount() != 1 {
		t.Fatalf("cleanup retried a completed operation: creates %d, deletes %d, versions %d", w.cf.Calls("POST /zones/"), w.cf.Calls("DELETE /zones/"), w.versionCount())
	}
	if r := w.records(); len(r) != 1 || r[0].State != "removed" || w.cf.Records() != 0 {
		t.Fatalf("cleanup did not reconcile: %v", r)
	}
}
