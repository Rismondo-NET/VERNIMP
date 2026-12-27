package e2e_test

import (
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// serviceDone is a delivery to a service of its own whose write the agent has
// just reported done. The server has not read the service since.
func serviceDone(t *testing.T, binding adapters.Binding, payload string) npsDelivery {
	t.Helper()
	w := npsDelivery{workerDelivery: workerSetup(t, false), binding: binding, writes: 2}
	system, body := w.serviceConsumer(w.binding, payload)
	w.system = system
	w.pairService(system, w.binding, body)
	w.former = w.worker.Selected(w.binding)
	w.issue()
	w.run(func() bool { return w.worker.Selected(w.binding) != w.former })
	return w
}

const replacedByHand = cause.BindingReplaced

// F72: a person who selects the former certificate again right after a write
// that the agent reported done keeps it. The same attempt does not write again;
// it stops for a person, and Check again or a new delivery is that person's decision.
func TestWindowsWorkerTargetsChangedBackAtOnceStays(t *testing.T) {
	service := adapters.Binding{Kind: workerchan.ManagementServiceBinding, Params: map[string]string{}}
	t.Run("delivery", func(t *testing.T) {
		w := serviceDone(t, service, "1.1.41")
		delivered := w.worker.Selected(w.binding)
		w.worker.Select(w.binding, w.former)
		w.steps(60, 2*time.Second)
		d := w.waits(replacedByHand, w.former)
		// Check again is the person's decision, and one write.
		w.writes++
		w.checkAgain(d.JobID, "succeeded")
		if w.worker.Writes[workerchan.Bind] != w.writes || w.worker.Selected(w.binding) != delivered {
			t.Fatalf("Check again: %d writes, the service has %s", w.worker.Writes[workerchan.Bind], w.worker.Selected(w.binding))
		}
	})
	t.Run("roll back", func(t *testing.T) {
		w := serviceDone(t, service, "1.1.41")
		w.settled()
		delivered := w.worker.Selected(w.binding)
		w.admin().must(202, "POST", "/api/v1/deployments/"+w.latest().ID+"/rollback", nil)
		w.run(func() bool { return w.worker.Selected(w.binding) == w.former })
		w.writes++
		w.worker.Select(w.binding, delivered)
		w.steps(60, 2*time.Second)
		w.waits(replacedByHand, delivered)
	})
	// L5: the cause says what was seen, not who did it.
	t.Run("no certificate afterwards", func(t *testing.T) {
		w := serviceDone(t, service, "1.1.41")
		w.worker.ClearSelection(w.binding)
		w.steps(60, 2*time.Second)
		d := w.waits(replacedByHand, "")
		said := cause.Sentence(cause.Cause{Code: d.FailureCode, Evidence: d.FailureEvidence}, false)
		if d.FailureEvidence["selected"] != "none" || !strings.Contains(said, "had no certificate") || strings.Contains(said, "omebody") {
			t.Fatalf("evidence %v: %s", d.FailureEvidence, said)
		}
	})
	t.Run("a write without an answer is read back and repeated", func(t *testing.T) {
		w := npsDelivery{workerDelivery: workerSetup(t, false), binding: service}
		system, body := w.serviceConsumer(w.binding, "1.1.41")
		w.system = system
		w.pairService(system, w.binding, body)
		w.former = w.worker.Selected(w.binding)
		// The agent takes the change and never answers: the lease ends unanswered.
		w.worker.Faults = workerdouble.Faults{Only: service.Kind, DropLease: workerchan.Bind}
		w.issue()
		dropped := false
		w.run(func() bool {
			if l := w.worker.Last.Operation; !dropped && l.Kind == workerchan.Bind && l.Binding != nil && l.Binding.Kind == service.Kind {
				dropped, w.worker.Faults = true, workerdouble.Faults{}
			}
			return dropped && w.consumerJob(w.consumer).State == engine.JobSucceeded && w.latest().State == "succeeded"
		})
		if w.worker.Selected(w.binding) == w.former {
			t.Fatalf("the service still has the former certificate after %d writes", w.worker.Writes[workerchan.Bind])
		}
	})
}
