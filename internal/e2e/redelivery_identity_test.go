package e2e_test

import (
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// A delivery that stopped because the identity of the agent ended, or because a
// restore paused the host, waits while that lasts, uses up no attempt, and
// continues with its own job afterwards.
func TestAStoppedDeliveryContinuesWhenTheHostHasAnIdentityAgain(t *testing.T) {
	for _, restored := range []bool{false, true} {
		w := workerSetup(t, false)
		w.worker.RootReport = workerchan.AgentRootReady
		_, status, err := w.worker.Poll(w.ctx)
		wantWorkerStatus(t, 204, status, err)
		w.worker.Faults.NeverPoll = true
		w.issue()
		w.run(func() bool { return w.dep().ID != "" })
		id := w.dep().ID
		want := cause.HostIdentityExpired
		if restored {
			want = cause.HostSuspended
			_, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE worker_hosts SET suspension_reason=? WHERE id=?`, want, w.worker.ID)
			backupOK(t, err)
		} else {
			w.clk.Advance(internalca.WorkerValidity)
		}
		w.run(func() bool { return w.dep().State == "needs_attention" })
		if got := w.dep().FailureCode; got != want {
			t.Fatalf("cause %s, want %s", got, want)
		}
		w.clk.Advance(2 * 24 * time.Hour)
		for range 5 {
			backupOK(t, w.app.Service.Workers.Sweep(w.ctx)) // what it was offered before ends
			_, err := w.step()
			backupOK(t, err)
			w.clk.Advance(time.Minute)
		}
		r, _ := w.bindingView(w.consumer, w.binding)["redelivery"].(map[string]any)
		w.expect(r, "state", "held")
		w.expect(r, "reason", "host_identity")
		w.expect(r, "attempts", float64(0))
		if w.dep().State != "needs_attention" {
			t.Fatal("it went on without the host")
		}
		w.worker.Faults.NeverPoll = false
		if restored {
			w.admin().must(200, "POST", "/api/v1/hosts/"+w.worker.ID+"/reinstate", map[string]string{"fingerprint": w.worker.Fingerprint()})
		}
		status, err = w.worker.Renew(w.ctx)
		wantWorkerStatus(t, 200, status, err)
		if restored {
			w.admin().must(200, "POST", "/api/v1/hosts/"+w.worker.ID+"/mode", map[string]string{"mode": "deliver"})
		}
		w.run(func() bool { return w.dep().State == "succeeded" })
		if w.dep().ID != id {
			t.Fatal("another delivery instead of the stopped one")
		}
	}
}
