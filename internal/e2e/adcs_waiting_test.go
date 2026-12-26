package e2e_test

import (
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// An order that waits days for the administrator of the CA is no failure, even
// though the alert of the order before it stays open until one succeeds.
func TestADCSOrderWaitingAtTheCAIsNoFailure(t *testing.T) {
	a := newADCSAgents(t, "lab")
	path, job := a.issue("waits.svc.lab.test")
	certificate := strings.TrimPrefix(path, "/api/v1/certificates/")
	want := func(when, level, code, next string, row bool) {
		t.Helper()
		a.c = a.admin()
		for _, v := range objects(a.c.must(200, "GET", "/api/v1/certificates", nil)["certificates"]) {
			if v["id"] != certificate {
				continue
			}
			status, n := v["status"].(map[string]any), v["next"].(map[string]any)
			if status["level"] != level || status["code"] != code || n["kind"] != next {
				t.Errorf("%s: status %v, next %v, want %s %s %s", when, status, n, level, code, next)
			}
		}
		var ids []string
		for _, i := range objects(a.c.must(200, "GET", "/api/v1/incidents", nil)["incidents"]) {
			if about := objects(i["certificates"]); len(about) == 1 && about[0]["id"] == certificate {
				ids = append(ids, i["id"].(string))
				if i["level"] != level || i["failed"] != (level == "red") {
					t.Errorf("%s: row %v", when, i)
				}
			}
		}
		if row != (len(ids) == 1) || len(ids) > 1 {
			t.Errorf("%s: rows %v", when, ids)
		}
	}
	answer := func(kind, state string, id int32) {
		t.Helper()
		l := a.first.poll(a.world, kind)
		adcsReport(a.world, a.first.peer, l, workerchan.EnrollmentResult{State: state, RequestID: id, Disposition: map[string]string{"denied": "Denied by the test CA."}[state]})
		a.clk.Advance(5 * time.Second)
		adcsTick(a.world)
	}
	adcsTick(a.world)
	answer(workerchan.SubmitCSR, "pending", 81)
	want("first order", "amber", "ca_decides", "ca_decides", true)
	a.clk.Advance(2 * time.Minute)
	adcsTick(a.world)
	answer(workerchan.RetrieveRequest, "denied", 81)
	want("denied", "red", "failed", "repair", true)

	job = a.c.must(202, "POST", path+"/issue", nil)["jobId"].(string)
	adcsTick(a.world)
	answer(workerchan.SubmitCSR, "pending", 82)
	want("new order", "amber", "ca_decides", "ca_decides", true)
	started := func() string {
		t.Helper()
		r := a.c.must(200, "GET", path, nil)["adcsRequest"].(map[string]any)
		at, _ := r["startedAt"].(string)
		if _, err := time.Parse(time.RFC3339, at); err != nil || r["jobId"] != job {
			t.Fatalf("missing start of the current request: %v", r)
		}
		return at
	}
	first := started()
	a.clk.Advance(24 * time.Hour)
	adcsTick(a.world)
	if j, err := a.app.Engine.Job(a.ctx, job); err != nil || j.State != engine.JobNeedsAttention {
		t.Fatalf("job %+v, %v", j, err)
	}
	want("after a day", "amber", "ca_decides", "ca_decides", true)
	if started() != first {
		t.Fatal("polling reset the start of the request")
	}
	a.c.must(202, "POST", "/api/v1/jobs/"+job+"/retry", nil)
	want("asked again", "amber", "ca_decides", "ca_decides", true)
	adcsTick(a.world)
	answer(workerchan.RetrieveRequest, "denied", 82)
	want("denied again", "red", "failed", "repair", true)
}
