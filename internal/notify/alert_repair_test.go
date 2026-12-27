package notify

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestOrderFailureTellsTheNextStep(t *testing.T) {
	for _, tc := range []struct{ code, step, why, next string }{
		{cause.CAAForbidden, "order", "CAA", "CAA record"},
		{cause.DeviceRefused, "validate", "validation", "DNS"},
		{cause.DeviceRateLimited, "order", "rate limit", "before retrying"},
		{cause.SecretStoreUnreachable, "authorize", "secret store", "Secret stores"},
		{cause.DNSProviderAuth, "authorize", "Example zone", "Replace credential"},
		{cause.CredentialRejected, "authorize", "DNS provider Example zone", "Replace credential"},
	} {
		t.Run(tc.code, func(t *testing.T) {
			s := alertFixture(t)
			ctx := t.Context()
			facts := map[string]any{"orderJob": "issue-a", "orderCause": tc.code, "orderStep": tc.step}
			if tc.code == cause.DNSProviderAuth || tc.code == cause.CredentialRejected {
				facts["profileCause"], facts["profileEvidence"] = tc.code, map[string]any{"dnsProfileId": "dns", "dnsProfile": "Example zone"}
			}
			m, err := s.alert(ctx, s.db.SQL(), "certificate", "a", "issuance_failed", facts)
			checkRouting(t, err)
			words, err := s.Explain(ctx, s.db.SQL(), store.Alert{ObjectType: "certificate", ObjectID: "a", Condition: "issuance_failed", State: "open", RenewalEvidence: facts})
			checkRouting(t, err)
			if words.NextStep != m.NextAction || !strings.HasSuffix(m.URL, "#"+words.Page) || (facts["profileCause"] == nil && words.Summary != m.Cause.Summary) {
				t.Errorf("console contradicts order alert: %+v", words)
			}
			if !strings.Contains(m.Cause.Summary, tc.why) || !strings.Contains(m.NextAction, tc.next) ||
				strings.Contains(m.plainText(), "untrusted") || strings.Contains(m.plainText(), "()") || strings.Contains(m.plainText(), "do not want to wait") {
				t.Errorf("unsafe or unclear message: %s", m.plainText())
			}
			if tc.code == cause.SecretStoreUnreachable && (!strings.HasSuffix(m.URL, "#settings/secret-stores") || strings.Contains(m.plainText(), "tries again by itself")) {
				t.Errorf("stopped job: %s", m.plainText())
			}
		})
	}
}

func TestAlertMailDatesAndLinks(t *testing.T) {
	s := alertFixture(t)
	ctx := t.Context()
	s.SetMessageHint("north")
	_, err := s.db.SQL().ExecContext(ctx, `INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms) VALUES('v','a','v','','','','',0,?,'',0)`, store.Ms(time.Date(2027, 1, 3, 10, 0, 0, 0, time.UTC)))
	checkRouting(t, err)
	m, err := s.alert(ctx, s.db.SQL(), "certificate", "a", "expiring", nil)
	checkRouting(t, err)
	if !strings.Contains(m.plainText(), "3 January 2027, 10:00 UTC") || m.Cause.Evidence["expires_at"] == "" {
		t.Errorf("no expiry in mail or webhook: %s", m.plainText())
	}
	due := "2027-01-02T03:04:05Z"
	id := "crt_0123456789abcdef01234567"
	m, err = s.alert(ctx, s.db.SQL(), "certificate", "a", ApprovalDue, map[string]any{"due_at": due, "renewal_starts_at": due, "certificate": id, "approval_kind": "standing"})
	checkRouting(t, err)
	if body := m.plainText(); !strings.Contains(body, "Approval needed by") || strings.Count(body, "2 January 2027") != 1 || strings.Contains(body, id) || strings.Contains(body, "approvalKind") || m.Cause.Evidence["certificate"] != id {
		t.Errorf("deadline buried in internal evidence: %s", body)
	}
	group := Message{Group: &AlertGroup{Count: 1, Alerts: []DigestItem{{Object: *m.Object, Cause: m.Cause, Detail: m.Cause.Summary, URL: m.URL}}}}
	if body := group.plainText(); !strings.Contains(body, "Approval needed by: 2 January 2027") || strings.Contains(body, id) {
		t.Errorf("group lost the individual deadline: %s", body)
	}
	for _, condition := range []string{"live_stale:bind", "live_expiring:bind", "delivery_window_expiry:bind"} {
		m, err = s.alert(ctx, s.db.SQL(), "consumer", "target", condition, nil)
		checkRouting(t, err)
		if !strings.HasSuffix(m.URL, "#consumers/target?binding=bind&linkHint=north") {
			t.Errorf("%s leads to %s", condition, m.URL)
		}
	}
	m, err = s.alert(ctx, s.db.SQL(), "notification_channel", "relay", ConditionFailed, map[string]any{"delivery_cause": "notification_rejected"})
	checkRouting(t, err)
	if !strings.Contains(m.Cause.Summary, "rejected") || strings.Contains(m.plainText(), "notification_rejected") || !strings.Contains(m.NextAction, "Send a test message") {
		t.Errorf("refusal: %s", m.plainText())
	}
}

func TestAlertUsesOnlyTheLatestLiveCheck(t *testing.T) {
	runbook, err := os.ReadFile("../../docs/RUNBOOK.md")
	checkRouting(t, err)
	_, mapping, _ := strings.Cut(string(runbook), "### Webhook v1")
	mapping, _, _ = strings.Cut(mapping, "\n##")
	s := alertFixture(t)
	s.Adapters = adapters.NewRegistry()
	ctx := t.Context()
	_, err = s.db.SQL().ExecContext(ctx, `
	UPDATE worker_hosts SET connection_id='p' WHERE id='host-1';
	INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms) VALUES('v','b','v','','','','',0,9,'',0);
	INSERT INTO deployments(id,consumer_id,certificate_id,version_id,object_name,mode,state,created_ms,updated_ms) VALUES('d','target','b','v','x','deploy','needs_attention',5,5);
	INSERT INTO deployment_bindings(deployment_id,binding_key,binding_id,kind,params,state,endpoints) VALUES('d','key','bind','test','{}','bound','[{"host":"web.example.test","port":443}]');`)
	checkRouting(t, err)
	read := func() Message {
		m, err := s.alert(ctx, s.db.SQL(), "consumer", "target", "not_serving:b", nil)
		checkRouting(t, err)
		return m
	}
	// Match the receiver's JSON keys, including the absence of fingerprints
	// when there was no comparison.
	checkV1 := func(m Message, code, suffix, certificate, served, expected string) {
		t.Helper()
		body, err := json.Marshal(m)
		checkRouting(t, err)
		var wire struct {
			Version int    `json:"version"`
			URL     string `json:"url"`
			Cause   struct {
				Code     string            `json:"code"`
				Evidence map[string]string `json:"evidence"`
			} `json:"cause"`
		}
		checkRouting(t, json.Unmarshal(body, &wire))
		if !strings.Contains(mapping, "`"+wire.Cause.Code+"`") {
			t.Errorf("RUNBOOK webhook v1 mapping omits %q", wire.Cause.Code)
		}
		if wire.Version != 1 || wire.Cause.Code != code || !strings.HasSuffix(wire.URL, "#consumers/target"+suffix) {
			t.Errorf("webhook classification or link: %s", body)
		}
		for key, want := range map[string]string{"certificateName": certificate, "servedFingerprint": served, "expectedFingerprint": expected} {
			if got, present := wire.Cause.Evidence[key]; got != want || present != (want != "") {
				t.Errorf("%s in %s", key, body)
			}
		}
	}
	checkV1(read(), "not_serving", "", "", "", "")
	o := store.Observation{ID: "first", DeploymentID: "d", BindingID: "bind", Checked: s.clk.Now(), Host: "web.example.test", Port: 443, Expected: strings.Repeat("a", 64), ServedLeafFP: strings.Repeat("b", 64)}
	checkRouting(t, store.CreateObservation(ctx, s.db.SQL(), o))
	m := read()
	checkV1(m, "served_other_certificate", "?binding=bind", "", o.ServedLeafFP, o.Expected)
	if m.Cause.Code != cause.ServedOtherCertificate || m.Cause.Evidence["servedFingerprint"] != o.ServedLeafFP ||
		m.Cause.Evidence["host"] != "web-01.example.test" || !strings.HasSuffix(m.URL, "?binding=bind") {
		t.Errorf("mismatch: %s", m.plainText())
	}
	o.ID, o.ServedLeafFP, o.Error = "second", "", "timeout"
	checkRouting(t, store.CreateObservation(ctx, s.db.SQL(), o))
	m = read()
	checkV1(m, "endpoint_not_observable", "?binding=bind", "", "", "")
	if m.Cause.Code != cause.EndpointNotObservable || m.Cause.Evidence["servedFingerprint"] != "" || strings.Contains(m.Title, "does not serve") || !strings.Contains(m.NextAction, "Check live") {
		t.Errorf("no comparison possible: %s", m.plainText())
	}
	o.ID, o.Error, o.FingerprintMatch, o.ServedLeafFP = "third", "", true, o.Expected
	checkRouting(t, store.CreateObservation(ctx, s.db.SQL(), o))
	if m = read(); m.Cause.Code == cause.ServedOtherCertificate || strings.Contains(m.Title, "does not serve") {
		t.Errorf("old result reused: %s", m.plainText())
	}
	checkV1(m, "not_serving", "", "", "", "")
	for _, state := range []string{"rolled_back", "rolling_back", "needs_attention"} {
		_, err = s.db.SQL().ExecContext(ctx, `UPDATE deployments SET state=?,failure_code=? WHERE id='d'`, state, cause.ServedOtherCertificate)
		checkRouting(t, err)
		m, err = s.alert(ctx, s.db.SQL(), "consumer", "target", "deploy_failed:b", nil)
		checkRouting(t, err)
		checkV1(m, "served_other_certificate", "", "Bravo", "", "")
		if m.Cause.Evidence["certificateName"] != "Bravo" || !strings.Contains(m.plainText(), "Bravo") || strings.Contains(m.Title, "Bravo") ||
			(state == "rolled_back") != strings.Contains(m.Title, "rolled back") || (state != "needs_attention" && strings.Contains(m.NextAction, "retry the delivery")) {
			t.Errorf("%s: %s", state, m.plainText())
		}
	}
}
