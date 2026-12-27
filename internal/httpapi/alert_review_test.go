package httpapi

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestExpirySummaryKeepsReportedDate(t *testing.T) {
	s := servedServer(t)
	const date = "2027-01-03T10:00:00Z"
	a := store.Alert{ObjectType: "certificate", ObjectID: "0", Condition: cause.Expiring, State: "open",
		Message: "The newest manual certificate version is due to expire.", RenewalEvidence: map[string]any{"expires_at": date}}
	cv, _, _, err := s.describeAlert(t.Context(), a, lifecycle.Schedules(t.Context(), s.db()))
	if err != nil {
		t.Fatal(err)
	}
	if cv.Summary != "The newest certificate version was close to expiry." || cv.Evidence["expiresAt"] != date {
		t.Errorf("expiry cause: %+v", cv)
	}
}

func TestOrderFailureAndDispatchAreSeparate(t *testing.T) {
	s := factServer(t)
	ctx := t.Context()
	raise(t, s, "certificate", "0", cause.IssuanceFailed, map[string]any{"orderCause": cause.SecretStoreUnreachable, "orderStep": "authorize", "orderJob": "first"})
	run(t, s, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms)
 VALUES ('retry','issue','retry','certificate','0','queued',1000,1,1),('other','issue','other','certificate','1','running',1,1,1)`)
	run(t, s, `WITH RECURSIVE n(i) AS (SELECT 2 UNION ALL SELECT i+1 FROM n WHERE i<=503)
 INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms)
 SELECT i,'issue',i,'certificate','0','succeeded',i,i,i FROM n`)
	alerts, err := store.ListAlerts(ctx, s.db())
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"admin", "viewer", "operator", "scoped"} {
		reader, user := ctx, store.User{ID: "reader", Role: role}
		if role == "scoped" {
			reader, user = inTeam(ctx, "a")
		}
		c := factCall(reader, user, "")
		s.Service.Engine.CanRun = func(context.Context) (bool, error) { return role != "viewer", nil }
		list, err := s.alertViews(c, alerts)
		if err != nil || len(list) != 1 {
			t.Fatalf("%s: %v %v", role, list, err)
		}
		incidents := incidentsOf(t, s, reader, user)
		if len(incidents) == 0 {
			t.Fatal("missing incident")
		}
		v, i := list[0], incidents[0]
		page := "certificates/0"
		if role == "admin" {
			page = "settings/secret-stores"
		}
		if v.Page != page || v.Cause.Page != page || i.Page != page || !strings.Contains(v.Cause.Summary, "secret store") || v.NextStep != i.NextStep || (role != "admin" && !strings.Contains(v.NextStep, "Ask an administrator to test")) {
			t.Errorf("%s: %s %s %s %s", role, v.Page, v.Cause.Summary, i.Page, v.NextStep)
		}
		raw := store.JSONString(v)
		var wire struct {
			OrderJob     string
			OrderAttempt struct {
				ID, State, NextRunAt string
				Held                 bool
			}
		}
		if err := json.Unmarshal([]byte(raw), &wire); err != nil {
			t.Fatal(err)
		}
		a := wire.OrderAttempt
		if wire.OrderJob != "first" || a.ID != "retry" || a.State != "queued" || a.Held != (role == "viewer") || a.NextRunAt == "" || strings.Contains(raw, "other") {
			t.Errorf("%s attempt: %+v", role, a)
		}
	}
}

func TestChannelActivityBeyondHistoryPage(t *testing.T) {
	s := factServer(t)
	run(t, s, `INSERT INTO notification_channels(id,name,kind,settings) VALUES ('relay','Relay','smtp','{}');
 INSERT INTO notification_outbox(id,channel_id,channel_name,event,event_id,payload,actor,state,created_ms,updated_ms,next_ms)
 VALUES ('failed','relay','Relay','test','failure','{}','admin','parked',1,5,NULL),
 ('old','relay','Relay','test','sent','{}','admin','sent',2,2,NULL),
 ('retry','relay','Relay','test','retry','{}','admin','retrying',3,4,99),
 ('queue','relay','Relay','test','queue','{}','admin','pending',6,6,6);
 INSERT INTO notification_outbox(id,channel_id,channel_name,event,event_id,payload,actor,state,created_ms,updated_ms)
 VALUES ('member','relay','Relay','failure','grouped','{}','system','pending',7,7);
 WITH RECURSIVE n(i) AS (SELECT 7 UNION ALL SELECT i+1 FROM n WHERE i<=110)
 INSERT INTO notification_outbox(id,channel_id,channel_name,event,event_id,payload,actor,state,created_ms,updated_ms)
 SELECT i,'relay','Relay','test',i,'{}','admin','cancelled',i,i FROM n`)
	c := factCall(t.Context(), everybody, "")
	c.r.URL.RawQuery = "activity=true"
	code, body, err := s.notificationOutbox(c)
	if err != nil || code != 200 {
		t.Fatalf("%v %d", err, code)
	}
	got := body.(map[string]any)["messages"].([]notify.OutboxEntry)
	if len(got) != 3 || got[0].ID != "queue" || got[1].ID != "failed" || got[2].ID != "retry" || got[2].NextAt == nil {
		t.Errorf("last result, queue and outstanding retry: %d rows", len(got))
	}
}
