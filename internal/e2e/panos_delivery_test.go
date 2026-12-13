package e2e_test

import (
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/panos"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/panosdouble"
)

func panosWorld(t *testing.T, environment string) (*world, *panosdouble.Double) {
	t.Helper()
	w := newWorld(t)
	w.configure(options{noBinding: true})
	d := panosdouble.Start(t, w.clk)
	networkTarget(w, panos.New(), d.Port, d.Credential, d.Pin, environment)
	return w, d
}

func TestPANOSOnePartialCommitResumesAndRollbackRestoresBothProfiles(t *testing.T) {
	w, d := panosWorld(t, "lab")
	d.SetFaults(panosdouble.Faults{LoseImport: true, LoseCommit: true})
	w.bindKind(panos.KindTLSProfile, map[string]string{"name": panosdouble.Gateway},
		[]endpoint{{d.Port, "gateway.lab.example.test"}})
	portal := w.bindKind(panos.KindTLSProfile, map[string]string{"name": panosdouble.Portal},
		[]endpoint{{d.Port, "portal.lab.example.test"}})
	w.issue()
	w.drive()
	w.expect(w.deployment(), "state", "succeeded")
	for _, place := range objects(w.deployment()["bindings"]) {
		w.expect(place, "state", "verified")
	}
	if d.RunningProfile(panosdouble.Gateway) == panosdouble.Factory || d.RunningProfile(panosdouble.Portal) == panosdouble.Factory {
		t.Fatal("commit did not activate both profiles")
	}
	pins := stringsOf(w.admin().must(200, "GET", "/api/v1/connection-profiles/"+w.connID+"/pins", nil)["pins"])
	if len(pins) != 1 || pins[0] != d.Pin {
		t.Fatal("GlobalProtect delivery expanded management trust")
	}
	if d.Count("import") != 1 || d.Count("edit") != 2 || d.Count("commit") != 1 {
		t.Fatalf("delivery repeated a write: import=%d, edits=%d, commits=%d", d.Count("import"), d.Count("edit"), d.Count("commit"))
	}
	d.SetFaults(panosdouble.Faults{})
	path := "/api/v1/consumers/" + w.consumerID
	w.admin().must(202, "POST", path+"/rollback", map[string]any{"bindingId": portal})
	w.drive()
	w.expect(w.deployment(), "state", "rolled_back")
	if d.Count("commit") != 2 || d.Count("import") != 1 || d.RunningProfile(panosdouble.Gateway) != panosdouble.Factory ||
		d.RunningProfile(panosdouble.Portal) != panosdouble.Factory {
		t.Fatal("rollback must select the previous keypair and commit once")
	}
	if strings.Contains(w.logs.String(), d.Credential) {
		t.Fatal("PAN-OS credential reached the logs")
	}
}

func TestPANOSCommitLockAndPartialApply(t *testing.T) {
	for _, test := range []struct {
		name    string
		faults  panosdouble.Faults
		commits int
		state   string
	}{
		{"locked", panosdouble.Faults{Busy: true}, 0, "needs_attention"},
		{"partial", panosdouble.Faults{PartialCommit: true}, 1, "needs_attention"},
		{"missing running update", panosdouble.Faults{PartialCommit: true, ClearPartialJournal: true}, 1, "needs_attention"},
		{"unsupported key", panosdouble.Faults{RejectKey: true}, 0, "failed"},
		{"own foreign edit", panosdouble.Faults{ForeignCandidate: true}, 0, "failed"},
		{"shared edit", panosdouble.Faults{CollidingCandidate: true}, 0, "failed"},
		{"auth refused", panosdouble.Faults{RefuseAuth: true}, 0, "needs_attention"},
		{"missing serial", panosdouble.Faults{NoSerial: true}, 0, "failed"},
	} {
		t.Run(test.name, func(t *testing.T) {
			w, d := panosWorld(t, "lab")
			w.setPolicy(false)
			w.bindKind(panos.KindManagementProfile, map[string]string{"name": panosdouble.Management}, []endpoint{{d.Port, "lab.example.test"}})
			d.SetFaults(test.faults)
			w.issue()
			w.drive()
			w.expect(w.deployment(), "state", test.state)
			if d.Count("commit") != test.commits || w.probe(d.Port).ServedLeafFingerprint != d.FactoryFP {
				t.Fatal("failure changed the running management certificate or repeated a commit")
			}
			if test.faults.ClearPartialJournal && w.deploymentFor(w.consumerID).FailureCode != cause.ServiceApplyUnknown {
				t.Fatal("candidate changes were mistaken for an active selection")
			}
		})
	}
}

func TestPANOSDoesNotCommitAgainAfterPartialSiblingApply(t *testing.T) {
	w, d := panosWorld(t, "lab")
	w.setPolicy(false)
	w.bindKind(panos.KindTLSProfile, map[string]string{"name": panosdouble.Gateway}, []endpoint{{d.Port, "gateway.lab.example.test"}})
	w.bindKind(panos.KindTLSProfile, map[string]string{"name": panosdouble.Portal}, []endpoint{{d.Port, "portal.lab.example.test"}})
	d.SetFaults(panosdouble.Faults{PartialSibling: true})
	w.issue()
	w.drive()
	w.expect(w.deployment(), "state", "needs_attention")
	if d.Count("commit") != 1 || d.RunningProfile(panosdouble.Gateway) == panosdouble.Factory {
		t.Fatal("partial apply must park after one commit, even if the first profile is already active")
	}
}

func TestPANOSRestartAgainAfterFailedCommit(t *testing.T) {
	w, d := panosWorld(t, "lab")
	w.setPolicy(false)
	w.bindKind(panos.KindTLSProfile, map[string]string{"name": panosdouble.Portal}, []endpoint{{d.Port, "portal.lab.example.test"}})
	d.SetFaults(panosdouble.Faults{FailedJob: true})
	w.issue()
	w.drive()
	first := w.deploymentFor(w.consumerID)
	if first.State != "needs_attention" || first.FailureCode != cause.ServiceApplyUnknown || d.Count("commit") != 1 {
		t.Fatalf("failed commit = %s/%s, writes = %d", first.State, first.FailureCode, d.Count("commit"))
	}
	d.SetFaults(panosdouble.Faults{})
	w.admin().must(202, "POST", "/api/v1/jobs/"+first.JobID+"/retry",
		map[string]any{"applyIntent": first.FailureEvidence["applyIntent"], "applyResolution": "restart_again"})
	w.drive()
	w.expect(w.deployment(), "state", "succeeded")
	if d.Count("commit") != 2 || d.Count("import") != 1 || d.Count("edit") != 1 {
		t.Fatalf("authorized restart submitted %d commits, %d imports and %d edits", d.Count("commit"), d.Count("import"), d.Count("edit"))
	}
}

func TestPANOSRefusesForeignCandidateAfterBinding(t *testing.T) {
	for _, tt := range []struct{ owner, history string }{{"alice", "alice"}, {"vernimp", "vernimp,alice"}} {
		t.Run(tt.history, func(t *testing.T) {
			w, d := panosWorld(t, "lab")
			w.setPolicy(false)
			w.bindKind(panos.KindTLSProfile, map[string]string{"name": panosdouble.Portal}, []endpoint{{d.Port, "portal.lab.example.test"}})
			d.SetFaults(panosdouble.Faults{AfterEditOwner: tt.owner, AfterEditHistory: tt.history})
			w.issue()
			w.drive()
			w.expect(w.deployment(), "state", "failed")
			if got := w.deploymentFor(w.consumerID).FailureCode; got != cause.PANOSCandidateScope ||
				d.Count("import") != 1 || d.Count("edit") != 1 || d.Count("commit") != 0 ||
				d.RunningProfile(panosdouble.Portal) != panosdouble.Factory {
				t.Fatalf("scope refusal cause = %s, import/edit/commit = %d/%d/%d", got, d.Count("import"), d.Count("edit"), d.Count("commit"))
			}
		})
	}
}

func TestPANOSInterfaceControlBindingHandsOverManagementPin(t *testing.T) {
	w, d := panosWorld(t, "lab")
	d.SetFaults(panosdouble.Faults{SelfInterface: true})
	w.bindKind(panos.KindManagementProfile, map[string]string{"name": panosdouble.Portal}, []endpoint{{d.Port, "portal.lab.example.test"}})
	w.issue()
	w.drive()
	w.expect(w.deployment(), "state", "succeeded")
	pins := stringsOf(w.admin().must(200, "GET", "/api/v1/connection-profiles/"+w.connID+"/pins", nil)["pins"])
	if len(pins) != 1 || pins[0] == d.Pin || d.Count("commit") != 1 {
		t.Fatalf("management pin was not handed over, commit calls = %d", d.Count("commit"))
	}
}

func TestPANOSProductionAndIdentityGate(t *testing.T) {
	t.Run("production", func(t *testing.T) {
		w, d := panosWorld(t, "production")
		b := w.bindKind(panos.KindManagementProfile, map[string]string{"name": panosdouble.Management}, []endpoint{{d.Port, "lab.example.test"}})
		w.issue()
		w.drive()
		w.refusedFor(w.admin(), "POST", "/api/v1/consumers/"+w.consumerID+"/deploy", map[string]any{"bindingId": b}, "deliver")
		if d.Count("import") != 0 {
			t.Fatal("unapproved delivery imported a key")
		}
	})
	t.Run("replaced device", func(t *testing.T) {
		w, d := panosWorld(t, "lab")
		b := w.bindKind(panos.KindManagementProfile, map[string]string{"name": panosdouble.Management}, []endpoint{{d.Port, "lab.example.test"}})
		w.issue()
		w.drive()
		w.expect(w.deployment(), "state", "succeeded")
		d.ChangeIdentity()
		w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", map[string]any{"bindingId": b, "versionNumber": 1})
		w.drive()
		w.expect(w.deployment(), "state", "failed")
		if d.Count("commit") != 1 || d.Count("import") != 1 {
			t.Fatal("another device received a write")
		}
	})
	t.Run("removed profile", func(t *testing.T) {
		w, d := panosWorld(t, "lab")
		b := w.bindKind(panos.KindTLSProfile, map[string]string{"name": panosdouble.Portal}, []endpoint{{d.Port, "portal.lab.example.test"}})
		w.issue()
		w.drive()
		w.expect(w.deployment(), "state", "succeeded")
		d.RemovePortal()
		w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", map[string]any{"bindingId": b, "versionNumber": 1})
		w.drive()
		w.expect(w.deployment(), "state", "failed")
		if d.Count("edit") != 1 || d.Count("commit") != 1 {
			t.Fatal("the missing profile was recreated")
		}
	})
}

func TestPANOSManagementCannotBePartOfAServiceCommit(t *testing.T) {
	for _, mixed := range []bool{false, true} {
		t.Run(map[bool]string{false: "misclassified profile", true: "mixed phases"}[mixed], func(t *testing.T) {
			w, d := panosWorld(t, "lab")
			kind := panos.KindTLSProfile
			if mixed {
				kind = panos.KindManagementProfile
				w.bindKind(panos.KindTLSProfile, map[string]string{"name": panosdouble.Portal}, []endpoint{{d.Port, "portal.lab.example.test"}})
			}
			w.bindKind(kind, map[string]string{"name": panosdouble.Management}, []endpoint{{d.Port, "lab.example.test"}})
			w.issue()
			w.drive()
			w.expect(w.deployment(), "state", "failed")
			if d.Count("import") != 0 || d.Count("edit") != 0 || d.Count("commit") != 0 {
				t.Fatal("an unsafe management plan reached a write")
			}
		})
	}
}
