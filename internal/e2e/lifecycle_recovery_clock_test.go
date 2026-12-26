package e2e_test

import (
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

func TestLifecycleRecoveryClockNearExpiry(t *testing.T) {
	s := newClockSim(t, 6*renewalDay)
	s.setRenewalPolicy(3, 60)
	s.issueFirst()
	s.clk.Set(renewalVersion(s.world).NotAfter.Add(-5 * time.Hour))
	s.setAhead(8 * time.Hour)
	s.ca.Inject(pebbletest.Fault{Path: pebbletest.PathCertificate, Mode: pebbletest.RespondUnavailable, Times: 8})
	s.pass()
	if s.ca.Requests(pebbletest.PathFinalize) != 2 || s.versionCount() != 1 {
		t.Fatal("no pending collection")
	}
	s.setAhead(0)
	s.run(5*time.Hour, 15*time.Minute)
	if s.versionCount() != 2 {
		t.Fatal("collection delayed past expiry")
	}
	checkRenewalCalls(s.world, 2)
}

func TestLifecycleRecoveryClockCRL(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	id := id(w, w.admin().must(201, "POST", issuingCAsPath, map[string]any{"name": "Clock issuer", "environment": "lab"}))
	g, _, _ := issuingGeneration(w, id+"-g1")
	w.clk.Set(g.CRLRefresh.Add(time.Minute))
	w.clk.StepAhead(8 * time.Hour)
	next := w.clk.Now().Add(time.Minute)
	backupOK(t, store.RecordIssuingCRLFailure(w.ctx, w.app.DB.SQL(), g.KeySecretID, id, store.IssuingCRLFailure{Attempts: 2, Next: next, Message: "test"}))
	scheduleRenewal(w)
	w.clk.StepBack(8 * time.Hour)
	scheduleRenewal(w)
	w.clk.Advance(50 * time.Second)
	scheduleRenewal(w)
	before, _, _ := issuingGeneration(w, g.ID)
	if before.CRLNumber != g.CRLNumber {
		t.Fatal("retried a signing operation early")
	}
	w.clk.Advance(20 * time.Second)
	scheduleRenewal(w)
	after, _, _ := issuingGeneration(w, g.ID)
	if after.CRLNumber != max(g.CRLNumber+1, w.clk.Now().Unix()) || after.CRLThis.Before(g.CRLThis) ||
		w.count("SELECT count(*) FROM audit_log WHERE action='issuing_ca.crl_published' AND object_id=?", id) != 1 {
		t.Fatal("the signing retry did not publish exactly once on the corrected clock")
	}
}
