package httpapi

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Who may read a system reads the alert about its window, also without the right
// to every certificate there. So it gives no number of them, also if an earlier
// version stored one with it.
func TestTheAlertAboutTheWindowOfASystemGivesNoNumber(t *testing.T) {
	s := factServer(t)
	run(t, s, `UPDATE consumers SET config='{"deliveryWindow":{"days":"daily","startUtc":"10:00","endUtc":"10:01"}}' WHERE id='0'`)
	// Certificate 1 is of the other team, which keeps its own window to itself.
	run(t, s, `INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,params,endpoints,created_ms) VALUES('sealed','0','0','1','other','{}','[]',1)`)
	run(t, s, `INSERT INTO delivery_windows VALUES('0','1','{"days":"off"}')`)
	raise(t, s, "consumer", "0", "delivery_window_invalid", nil)
	run(t, s, `UPDATE alerts SET message='Automatic delivery is blocked for 1 of 2 certificates. The others have a window of their own. The maintenance window of this consumer is shorter than 15 minutes, so no change fits. Make it longer.'`)
	const says = "The maintenance window of this system is shorter than 15 minutes, so no change fits. Make it longer." +
		" Certificates that follow the system's window wait. Certificates with a window of their own are not affected."
	for _, state := range []string{"open", "closed"} {
		run(t, s, `UPDATE alerts SET state=?,closed_ms=iif(?='closed',2,closed_ms)`, state, state)
		for _, team := range []string{"a", ""} {
			ctx, user := inTeam(t.Context(), team)
			if team == "" {
				ctx, user = t.Context(), everybody
			}
			for at, read := range map[string]func(*call) (int, any, error){"alerts": s.listAlerts, "incidents": s.listIncidents, "consumers": s.listConsumers, "systems": s.listSystems, "system": s.getConsumer} {
				c := factCall(ctx, user, "0")
				c.r.URL.RawQuery = "state=" + state
				_, body, err := read(c)
				if err != nil {
					t.Fatalf("%s: %v", at, err)
				}
				raw, _ := json.Marshal(body)
				if strings.Contains(string(raw), "1 of 2") || strings.Contains(string(raw), "The others have") {
					t.Errorf("%s, team %q: the %s give the numbers", state, team, at)
				}
				if at == "alerts" && !strings.Contains(string(raw), says) {
					t.Errorf("%s, team %q: the alert says %s", state, team, raw)
				}
			}
		}
	}
}

// A window of one minute never lets a delivery start, also while it is open. The
// hold then has no end. The console draws these two answers, from the same file,
// in place-window.test.mjs.
func TestAWindowOfOneMinuteIsAHoldWithoutAnEnd(t *testing.T) {
	s := factServer(t) // it is 12:00
	// A system upgraded with this rule can still have the old warning.
	// The page must explain the hold without reporting old follower counts.
	raise(t, s, "consumer", "0", "delivery_window_invalid", nil)
	run(t, s, `UPDATE alerts SET message='Automatic delivery is blocked for 1 of 2 certificates. The maintenance window of this consumer is shorter than 15 minutes, so no change fits. Make it longer.'`)
	got := map[string]any{}
	for name, window := range map[string]string{"inside": `{"days":"daily","startUtc":"12:00","endUtc":"12:01"}`, "outside": `{"days":"daily","startUtc":"22:00","endUtc":"22:01"}`} {
		run(t, s, `UPDATE consumers SET config=json_object('deliveryWindow',json(?)) WHERE id='0'`, window)
		run(t, s, `INSERT OR REPLACE INTO delivery_windows VALUES('0','0',?)`, window)
		_, body, err := s.getConsumer(factCall(t.Context(), everybody, "0"))
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(body)
		if strings.Contains(string(raw), "1 of 2") || !strings.Contains(string(raw), "Make it longer.") {
			t.Errorf("%s: the system must explain the short window without a count", name)
		}
		type rule struct {
			DeliveryWindow map[string]any `json:"deliveryWindow"`
			DeliveriesHeld map[string]any `json:"deliveriesHeld"`
		}
		var out struct {
			rule
			Bindings []rule `json:"bindings"`
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		if len(out.Bindings) != 1 {
			t.Fatalf("%s: got %d places, want one", name, len(out.Bindings))
		}
		for _, r := range []rule{out.rule, out.Bindings[0]} {
			if until, held := r.DeliveriesHeld["until"]; !held || until != nil {
				t.Errorf("%s: the hold is %v", name, r.DeliveriesHeld)
			}
		}
		got[name] = map[string]any{"system": out.rule, "place": out.Bindings[0]}
	}
	file, err := os.ReadFile("../../web/brand/_review/one-minute-window.json")
	if err != nil {
		t.Fatal(err)
	}
	var have, want any
	if err := errors.Join(json.Unmarshal([]byte(store.JSONString(got)), &have), json.Unmarshal(file, &want)); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(have, want) {
		t.Errorf("the console is tested with another answer than\n%s", store.JSONString(have))
	}
}

// Everything that one answer says about many deliveries takes one reading of the
// windows: first deliveries that wait, alerts, what stopped, and setups.
func TestTheWindowsAreReadOnceForMixedWork(t *testing.T) {
	s := factServer(t)
	run(t, s, `UPDATE consumers SET config='{"deliveryWindow":{"days":"daily","startUtc":"10:00","endUtc":"10:01"}}'`)
	run(t, s, `INSERT INTO delivery_windows VALUES('0','3','{"days":"off"}')`)
	for _, id := range []string{"1", "2", "3", "4", "5"} {
		run(t, s, `INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,params,endpoints,created_ms) VALUES('more-'||?1,'0','0',?1,'k-'||?1,'{}','[]',1)`, id)
	}
	run(t, s, `UPDATE bindings SET first_delivery='automatic'`)
	run(t, s, `UPDATE ca_profiles SET source='acme',directory_url='https://ca.example.test/directory'`)
	now := s.Service.Clock.Now()
	var jobs []string
	for _, id := range []string{"0", "1", "2"} { // three deliveries that stopped, on three systems
		job := "stopped-" + id
		jobs = append(jobs, "jobId="+job)
		if err := store.CreateDeployment(t.Context(), s.db(), store.Deployment{ID: "d-" + id, VersionID: id + "-1", ConsumerID: id, CertificateID: id, JobID: job, Mode: "deploy", Stage: "issued", State: "needs_attention", FailureCode: "credential_rejected", Created: now}); err != nil {
			t.Fatal(err)
		}
		if err := store.CreateDeploymentBinding(t.Context(), s.db(), store.DeploymentBinding{DeploymentID: "d-" + id, Key: "sample", BindingID: id, Kind: "sample", State: store.BindPlanned}); err != nil {
			t.Fatal(err)
		}
		run(t, s, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,lock_key,state,params,attempt,next_run_ms,last_error,created_ms,updated_ms,priority,cause_code)
			VALUES(?1,'deploy',?1,'deployment','d-'||?2,?1,'needs_attention','{}',1,0,'refused',1,1,0,'credential_rejected')`, job, id)
		raise(t, s, "consumer", id, "delivery_window_invalid", nil)
		raise(t, s, "consumer", id, "deploy_failed:"+id, nil)
	}
	for _, id := range []string{"4", "5", "6"} { // three setups whose place waits for its first delivery
		run(t, s, `DELETE FROM deployment_bindings WHERE binding_id=?`, id)
		run(t, s, `DELETE FROM deployments WHERE certificate_id=?`, id)
		if err := store.CreateSystemSetup(t.Context(), s.db(), store.SystemSetup{ID: "setup-" + id, ConnectionProfileID: id, CertificateID: id, State: store.SetupOpen, Created: now, Updated: now,
			Plan: store.SetupPlan{CertificateID: id, Places: []store.SetupPlace{{Kind: "sample", BindingID: id, ConsumerID: id}}}}); err != nil {
			t.Fatal(err)
		}
	}
	count := countWindowReads(t, s)
	setups := func(c *call) (int, any, error) {
		all, err := s.as(c).SystemSetups(c.r.Context(), s.schedules(c))
		if len(all) != 3 {
			t.Errorf("%d setups", len(all))
		}
		return 200, all, err
	}
	for name, read := range map[string]func(*call) (int, any, error){"the systems": s.listSystems, "the certificates": s.listCertificates, "the incidents": s.listIncidents, "the alerts": s.listAlerts, "the repair": s.readRepair, "the setups": setups} {
		got := count(func() {
			c := factCall(t.Context(), everybody, "")
			if name == "the repair" {
				c.r = httptest.NewRequestWithContext(t.Context(), "GET", "/?"+strings.Join(jobs, "&"), nil)
			}
			_, body, err := read(c)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if raw, _ := json.Marshal(body); name == "the repair" && strings.Count(string(raw), `"jobId"`) < 3 {
				t.Errorf("the repair: %s", raw)
			}
		})
		want := int64(1)
		if name == "the alerts" {
			want = 0 // none of these texts needs a window
		}
		if got != want {
			t.Errorf("%s read the windows %d times", name, got)
		}
	}
}
