package e2e_test

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// The agent removed its own NTDS entry but could not show the state from
// before (binding_ldaps_initialize_return_unproven). Whether the place then
// reads as approved (same selection) or serves something else (changed
// selection), the job parks with that code: initialize_binding is offered
// exactly once, the place is not restored, nothing is verified.
func TestLDAPSReturnUnprovenParksAndNeverResends(t *testing.T) {
	for _, tc := range []struct {
		name, detail string
		change       func(m *workerdouble.LDAPS)
	}{
		{"same selection", "unknown", nil},
		{"changed selection", "changed", func(m *workerdouble.LDAPS) {
			other := otherFingerprint("served after the undo")
			m.Selected, m.Leaves[other] = other, workerdouble.EligibleLeaf(other, false)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := ldapsInitSetup(t)
			c := l.admin()
			in := offerOf(t, l.preflight(c, l.version.ID))
			l.worker.UpdateLDAPS(func(m *workerdouble.LDAPS) {
				m.FailInitialize, m.FailInitializeDetail, m.AfterFailInitialize = "binding_ldaps_initialize_return_unproven", tc.detail, tc.change
			})
			started := c.must(201, "POST", l.path+"/initialization", startBody(in, "first setup"))
			job, _ := started["job"].(map[string]any)
			dep, _ := started["deployment"].(map[string]any)
			l.run(func() bool { return settled(l.jobState(str(job["id"]))) })
			j, err := l.app.Engine.Job(l.ctx, str(job["id"]))
			backupOK(t, err)
			if j.State != engine.JobNeedsAttention || j.CauseCode != "binding_ldaps_initialize_return_unproven" {
				t.Fatalf("job %s %s %s\n%s", j.State, j.CauseCode, j.LastError, l.jobs())
			}
			if j.CauseEvidence["hostDetail"] != tc.detail {
				t.Fatalf("evidence %v", j.CauseEvidence)
			}
			if n := len(l.initializeOperations()); n != 1 {
				t.Fatalf("initialize_binding offered %d times", n)
			}
			if len(l.worker.LDAPSState().NTDS) != 0 {
				t.Fatalf("NTDS %v", l.worker.LDAPSState().NTDS)
			}
			if obs := l.observations(str(dep["id"])); len(obs) != 0 {
				t.Fatalf("probed as if set up: %+v", obs)
			}
			view := c.must(200, "GET", "/api/v1/deployments/"+str(dep["id"]), nil)
			if view["state"] == "succeeded" || view["stage"] == "verified" || view["stage"] == "bound" || view["verifiedAt"] != nil {
				t.Fatalf("deployment %v", view)
			}
			places := objects(view["bindings"])
			if len(places) != 1 {
				t.Fatalf("the setup must still show its one binding, got %d", len(places))
			}
			for _, p := range places {
				if p["state"] == store.BindRestored || p["state"] == store.BindVerified || p["state"] == store.BindBound {
					t.Fatalf("place %v", p)
				}
			}
		})
	}
}

// A leaf in Local Computer Personal whose subject CN alone is the
// controller's name is a candidate Windows could select: the preflight offers
// no first activation, and the start refuses with that reason.
func TestLDAPSCommonNameOnlyCandidateBlocksFirstActivation(t *testing.T) {
	l := ldapsInitSetup(t)
	c := l.admin()
	in := offerOf(t, l.preflight(c, l.version.ID))
	cn := otherFingerprint("named only by its CN")
	l.worker.UpdateLDAPS(func(m *workerdouble.LDAPS) {
		leaf := workerdouble.EligibleLeaf(cn, false)
		leaf.NamesDC, leaf.CNNamesDC = false, true
		m.Leaves[cn] = leaf
	})
	newer := l.preflight(c, l.version.ID)
	if as, _ := newer["assessment"].(map[string]any); as["reason"] != workerchan.ReasonCandidatesPresent || newer["offer"] != nil {
		t.Fatalf("CN-only candidate: %v", newer)
	}
	facts, _ := newer["facts"].(map[string]any)
	machine, _ := facts["machine"].(map[string]any)
	candidates := objects(machine["candidates"])
	if len(candidates) != 1 || candidates[0]["fingerprint"] != cn || candidates[0]["cn_names_dc"] != true || candidates[0]["names_dc"] != false {
		t.Fatal("the inspection must distinguish a possible Windows selection from a leaf eligible for pinning")
	}
	l.wantBlocked(c, with(in, "preflight", newer["preflight"]), workerchan.ReasonCandidatesPresent)
	l.wantNothingWritten()
}
