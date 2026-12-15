package e2e_test

import (
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func startPinCurrent(t *testing.T) (*ldapsInit, string) {
	t.Helper()
	l := ldapsInitSetup(t)
	c := l.admin()
	l.worker.UpdateLDAPS(func(m *workerdouble.LDAPS) {
		m.Selected = otherFingerprint("current")
		m.Leaves[m.Selected] = workerdouble.EligibleLeaf(m.Selected, false)
	})
	in := offerOf(t, l.preflight(c, l.version.ID))
	if in["mode"] != "pin_current" {
		t.Fatal("expected preparation")
	}
	started := c.must(201, "POST", l.path+"/initialization", startBody(in, "prepare later delivery"))
	return l, str(started["job"].(map[string]any)["id"])
}

func TestLDAPSPinCurrentRequiresFreshApprovalAfterStoppedPreparation(t *testing.T) {
	for _, closed := range []bool{false, true} {
		name := "changed before a write"
		if closed {
			name = "worker removed its entry but could not confirm what is served"
		}
		t.Run(name, func(t *testing.T) {
			l, job := startPinCurrent(t)
			c := l.admin()
			l.worker.UpdateLDAPS(func(m *workerdouble.LDAPS) {
				if closed {
					m.FailInitialize, m.FailInitializeDetail = "binding_ldaps_initialize_return_unproven", "unknown"
				} else {
					m.Selected = otherFingerprint("selected after approval")
					m.Leaves[m.Selected] = workerdouble.EligibleLeaf(m.Selected, false)
				}
			})
			l.run(func() bool { return settled(l.jobState(job)) })
			l.worker.UpdateLDAPS(func(m *workerdouble.LDAPS) { m.FailInitialize = "" })
			in := offerOf(t, l.preflight(c, l.version.ID))
			p := c.must(200, "POST", l.path+"/initialization/preview", in)
			if p["ready"] != true || !strings.Contains(str(p["steps"].([]any)[0]), job) || l.jobState(job) != engine.JobNeedsAttention {
				t.Fatalf("expected a read-only review identifying the old preparation: %v", p)
			}
			started := c.must(201, "POST", l.path+"/initialization", startBody(in, "reviewed again"))
			next := str(started["job"].(map[string]any)["id"])
			if l.jobState(job) != engine.JobCancelled || l.initializationApprovals()["used"] != 2 {
				t.Fatal("fresh setup must retire the old preparation under a separate approval")
			}
			c.must(409, "POST", "/api/v1/jobs/"+job+"/retry", nil)
			l.run(func() bool { return settled(l.jobState(next)) })
			if l.jobState(next) != engine.JobSucceeded || l.worker.Writes[workerchan.InitializeBinding] != 1 {
				t.Fatalf("fresh setup did not pin exactly once: %s", l.jobs())
			}
		})
	}
}

func TestLDAPSPinCurrentUnresolvedWriteKeepsTheBinding(t *testing.T) {
	l, job := startPinCurrent(t)
	l.worker.UpdateLDAPS(func(m *workerdouble.LDAPS) {
		m.FailInitialize = "binding_ldaps_initialize_recovery_unproven"
	})
	l.run(func() bool { return settled(l.jobState(job)) })
	c := l.admin()
	in := offerOf(t, l.preflight(c, l.version.ID))
	l.wantBlocked(c, in, job)
	c.must(409, "DELETE", l.path, nil)
	if l.jobState(job) != engine.JobNeedsAttention || len(l.initializeOperations()) != 1 {
		t.Fatal("an unresolved write must keep the place reserved for recovery")
	}
	l.clk.Advance(approval.RetryWindow + time.Minute)
	out := l.admin().must(409, "POST", "/api/v1/jobs/"+job+"/retry", nil)
	if !strings.Contains(str(out["error"]), "unresolved write") {
		t.Fatalf("expired retry must identify the outstanding write: %v", out)
	}
}

func TestLDAPSPinCurrentRefusalCannotClaimIndependentSelection(t *testing.T) {
	l, job := startPinCurrent(t)
	l.worker.UpdateLDAPS(func(m *workerdouble.LDAPS) {
		m.FailInitialize = "binding_initialize_prestate_changed"
		m.AfterFailInitialize = func(m *workerdouble.LDAPS) { m.NTDS = []string{m.Selected} }
	})
	l.run(func() bool { return settled(l.jobState(job)) })
	if l.jobState(job) == engine.JobSucceeded || len(l.initializeOperations()) != 1 {
		t.Fatal("a refused pin must not claim a selection made by someone else")
	}
}

func TestLDAPSPinCurrentStopsWhenTheHostChanges(t *testing.T) {
	for name, change := range map[string]func(*workerdouble.LDAPS){
		"changed leaf": func(m *workerdouble.LDAPS) {
			m.Selected = otherFingerprint("another eligible leaf")
			m.Leaves[m.Selected] = workerdouble.EligibleLeaf(m.Selected, false)
		},
		"key no longer usable": func(m *workerdouble.LDAPS) {
			s := m.Leaves[m.Selected]
			s.KeyUsable = false
			m.Leaves[m.Selected] = s
		},
		"consent revoked": func(m *workerdouble.LDAPS) { m.Consent = false },
		"unrelated pending adoption of the same leaf": func(m *workerdouble.LDAPS) {
			m.Pending = &workerchan.PendingInitialization{Mode: workerchan.InitializeAdoptServed, Fingerprint: m.Selected, Phase: workerchan.PendingIntent}
		},
		"entry added independently": func(m *workerdouble.LDAPS) { m.NTDS = []string{m.Selected} },
	} {
		t.Run(name, func(t *testing.T) {
			l, job := startPinCurrent(t)
			l.worker.UpdateLDAPS(change)
			l.run(func() bool { return settled(l.jobState(job)) })
			if l.jobState(job) != engine.JobNeedsAttention || len(l.initializeOperations()) != 0 ||
				l.worker.Writes[workerchan.ImportPFX] != 0 || l.binds() != 0 {
				t.Fatalf("changed place should park before any write: %v\n%s", l.worker.Trace, l.jobs())
			}
		})
	}
}

func TestLDAPSPinCurrentReconcilesWithoutAnotherWrite(t *testing.T) {
	t.Run("lost report", func(t *testing.T) {
		l, job := startPinCurrent(t)
		l.worker.Faults.DropReport = workerchan.InitializeBinding
		l.run(func() bool { return l.worker.Writes[workerchan.InitializeBinding] == 1 })
		l.worker.Faults = workerdouble.Faults{}
		l.run(func() bool { return settled(l.jobState(job)) })
		if l.jobState(job) != engine.JobSucceeded || len(l.initializeOperations()) != 1 {
			t.Fatalf("lost report must settle by read-back: %v\n%s", l.worker.Trace, l.jobs())
		}
	})
	t.Run("return unproven", func(t *testing.T) {
		l, job := startPinCurrent(t)
		l.worker.UpdateLDAPS(func(m *workerdouble.LDAPS) {
			m.FailInitialize, m.FailInitializeDetail = "binding_ldaps_initialize_return_unproven", "unknown"
		})
		l.run(func() bool { return settled(l.jobState(job)) })
		j, err := l.app.Engine.Job(l.ctx, job)
		backupOK(t, err)
		if j.State != engine.JobNeedsAttention || j.CauseCode != "binding_ldaps_initialize_return_unproven" {
			t.Fatalf("unproven recovery: %s %s", j.State, j.CauseCode)
		}
		l.user("operator").must(403, "POST", "/api/v1/jobs/"+job+"/retry", nil)
		l.admin().must(202, "POST", "/api/v1/jobs/"+job+"/retry", nil)
		l.run(func() bool { return settled(l.jobState(job)) })
		if l.jobState(job) != engine.JobNeedsAttention || len(l.initializeOperations()) != 1 {
			t.Fatalf("operator retry must leave unproven recovery on hold: %v\n%s", l.worker.Trace, l.jobs())
		}
	})
}
