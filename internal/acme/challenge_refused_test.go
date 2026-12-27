package acme

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

type onlyValidate struct{ *Issuer }

func (h onlyValidate) Steps(engine.Job) []engine.Step {
	return []engine.Step{{Name: stepValidate, Do: h.validate}}
}

// A CA that rejects a challenge turns the whole order invalid. The order does
// not say why, so the alert needs the answer of the authorization. Without it
// nobody may be sent to look at DNS records.
func TestAlertKnowsARejectedChallengeOnlyFromTheCA(t *testing.T) {
	const (
		invalidOrder = `{"status":"invalid"}`
		rejected     = `{"status":"invalid","identifier":{"type":"dns","value":"renew.example.test"},"challenges":[{"type":"dns-01","status":"invalid","url":"https://127.0.0.1/c","token":"t","error":{"type":"urn:ietf:params:acme:error:dns","detail":"no TXT record"}}]}`
		caa          = `{"status":"invalid","identifier":{"type":"dns","value":"renew.example.test"},"challenges":[{"type":"dns-01","status":"invalid","url":"https://127.0.0.1/c","token":"t","error":{"type":"urn:ietf:params:acme:error:caa","detail":"not allowed"}}]}`
		unanswered   = `{"status":"deactivated","identifier":{"type":"dns","value":"renew.example.test"},"challenges":[{"type":"dns-01","status":"pending","url":"https://127.0.0.1/c","token":"t"}]}`
	)
	for name, tc := range map[string]struct {
		order, authorization string
		status               int
		rejected             bool
	}{
		"authorization rejected":        {"", rejected, 200, true},
		"order invalid after a check":   {invalidOrder, rejected, 200, true},
		"order invalid without a check": {invalidOrder, unanswered, 200, false},
		"order invalid, no answer":      {invalidOrder, `{"type":"urn:ietf:params:acme:error:malformed","detail":"gone"}`, 404, false},
		"CAA record":                    {invalidOrder, caa, 200, false},
		"authorization withdrawn":       {"", unanswered, 200, false},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			ca := pebbletest.Start(t)
			s, job := recoveryIssuer(t, store.CAProfile{DirectoryURL: ca.DirectoryURL, TLSRootsPEM: ca.TLSRootsPEM})
			if err := s.account(ctx, job); err != nil {
				t.Fatal(err)
			}
			if err := s.order(ctx, job); err != nil {
				t.Fatal(err)
			}
			if tc.order != "" {
				ca.Inject(pebbletest.Fault{Path: pebbletest.PathOrder, Mode: pebbletest.RespondWith, Status: 200, Body: tc.order})
			}
			ca.Inject(pebbletest.Fault{Path: "/authZ/", Mode: pebbletest.RespondWith, Status: tc.status, Body: tc.authorization})
			eng := engine.New(s.DB, s.Clock, s.Audit, s.Log)
			eng.Concurrency = 1
			eng.Register(Kind, onlyValidate{s})
			if _, err := eng.Tick(ctx); err != nil {
				t.Fatal(err)
			}
			got, err := eng.Job(ctx, job.ID)
			if err != nil || got.State != engine.JobFailed {
				t.Fatalf("the order did not fail: %s %s %v", got.State, got.LastError, err)
			}
			alerts, err := store.ListAlerts(ctx, s.DB.SQL())
			if err != nil || len(alerts) != 1 {
				t.Fatalf("%d alerts, %v", len(alerts), err)
			}
			facts := alerts[0].RenewalEvidence
			if facts["orderJob"] != job.ID || (facts["challengeRefused"] == true) != tc.rejected || (facts["orderCause"] == cause.DeviceRefused) != tc.rejected {
				t.Errorf("facts %v of %s", facts, got.LastError)
			}
		})
	}
}
