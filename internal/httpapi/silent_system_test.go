package httpapi

import (
	"context"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// A computer that no longer asks for work says so in Systems as it does in
// Agents, whether or not a certificate is used there, from the moment its alert opens.
func TestASilentComputerIsNotUnused(t *testing.T) {
	t.Parallel()
	s := factServer(t)
	now := s.Service.Clock.Now()
	s.Service.Workers = &workerchan.Channel{DB: s.Service.DB, Clock: s.Service.Clock, Audit: s.Audit, Started: now.Add(-time.Hour)}
	// A certificate is used at computer 1, and none at computer 2.
	run(t, s, `DELETE FROM bindings WHERE consumer_id='2'`)
	seen := func(at time.Time) {
		run(t, s, `DELETE FROM worker_hosts`)
		run(t, s, `INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,last_seen_ms,expires_ms,agent_version,csr,connection_id) VALUES
			('host-1','web-01.example.test','192.0.2.10','lab','f1','active',0,?1,?2,'1.1.43','','1'),
			('host-2','new-02.example.test','192.0.2.11','lab','f2','active',0,?1,?2,'1.1.43','','2')`, store.Ms(at), store.Ms(now.Add(90*24*time.Hour)))
	}
	seen(now.Add(-time.Minute))
	calm := systemsOf(t, s, t.Context(), everybody)
	if calm["2"].Status != (statusView{levelGrey, "unused"}) {
		t.Fatalf("a computer that reports: %+v", calm["2"])
	}
	seen(now.Add(-time.Hour))
	check := func(when string) {
		t.Helper()
		got := systemsOf(t, s, t.Context(), everybody)
		for _, id := range []string{"1", "2"} {
			if v := got[id]; v.Status.Level == levelGrey || v.Status.Level == levelGreen {
				t.Errorf("%s: system %s is %+v", when, id, v.Status)
			}
		}
		if v := got["2"]; v.Status != (statusView{levelAmber, "act"}) || v.Reason == nil || v.Reason.Text != "Agent does not contact VERNIMP" {
			t.Errorf("%s: the computer without a certificate is %+v, %+v", when, v.Status, v.Reason)
		}
	}
	// State and alert begin together.
	if v := systemsOf(t, s, t.Context(), everybody)["2"]; v.Status.Code != "unused" || v.Reason != nil {
		t.Errorf("before the alert: %+v, %+v", v.Status, v.Reason)
	}
	if err := s.Service.Workers.Sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	check("with the alert")
	started := s.Service.Workers.Started
	s.Service.Workers.Started = now
	check("with the alert, just after a start")
	s.Service.Workers.Started = started
	// Nobody could report before this server ran.
	s.Service.Workers.Started = now
	run(t, s, `DELETE FROM alerts`)
	if v := systemsOf(t, s, t.Context(), everybody)["2"]; v.Status.Code != "unused" {
		t.Errorf("just after the start: %+v", v.Status)
	}
}
