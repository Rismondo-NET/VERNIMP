package acme

import (
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

type onlyValidate struct{ *Issuer }

func (h onlyValidate) Steps(engine.Job) []engine.Step {
	return []engine.Step{{Name: stepValidate, Do: h.validate}}
}

func validationFailure(t *testing.T, order string, authorization pebbletest.Fault) (store.Alert, int, time.Duration) {
	t.Helper()
	ctx := t.Context()
	ca := pebbletest.Start(t)
	s, job := recoveryIssuer(t, store.CAProfile{DirectoryURL: ca.DirectoryURL, TLSRootsPEM: ca.TLSRootsPEM})
	if err := s.account(ctx, job); err != nil {
		t.Fatal(err)
	}
	if err := s.order(ctx, job); err != nil {
		t.Fatal(err)
	}
	if order != "" {
		ca.Inject(pebbletest.Fault{Path: pebbletest.PathOrder, Mode: pebbletest.RespondWith, Status: 200, Body: order})
	}
	authorization.Path = "/authZ/"
	before := ca.Requests(authorization.Path)
	ca.Inject(authorization)
	eng := engine.New(s.DB, s.Clock, s.Audit, s.Log)
	eng.Concurrency = 1
	eng.Random = func() float64 { return 0.5 }
	eng.Register(Kind, onlyValidate{s})
	for range 2 {
		if _, err := eng.Tick(ctx); err != nil {
			t.Fatal(err)
		}
	}
	got, err := eng.Job(ctx, job.ID)
	if err != nil || got.State != engine.JobFailed || order != "" && !strings.Contains(got.LastError, "marked the order invalid") {
		t.Fatalf("lost terminal order failure: %s %s %v", got.State, got.LastError, err)
	}
	if ca.Requests(pebbletest.PathNewOrder) != 1 || ca.Requests(pebbletest.PathFinalize) != 0 {
		t.Fatal("diagnosis repeated issuance")
	}
	alerts, err := store.ListAlerts(ctx, s.DB.SQL())
	if err != nil || len(alerts) != 1 || alerts[0].RenewalEvidence["orderJob"] != job.ID {
		t.Fatalf("alerts for %s: %v, %v", job.ID, alerts, err)
	}
	until, err := eng.PausedUntil(ctx, DirectoryPauseKey(ca.DirectoryURL))
	if err != nil {
		t.Fatal(err)
	}
	var delay time.Duration
	if !until.IsZero() {
		delay = until.Sub(store.T(store.Ms(s.Clock.Now())))
	}
	return alerts[0], ca.Requests(authorization.Path) - before, delay
}

func TestInvalidOrderDiagnosticLimit(t *testing.T) {
	for name, tc := range map[string]struct {
		order, retry string
		reads        int
		delay        time.Duration
	}{
		"known problem": {`{"status":"invalid","error":{"type":"urn:ietf:params:acme:error:badCSR"}}`, "600", 0, 0},
		"retry after":   {`{"status":"invalid"}`, "600", 1, 10 * time.Minute},
		"backoff":       {`{"status":"invalid"}`, "1", 1, engine.DefaultPolicy.BaseDelay},
	} {
		t.Run(name, func(t *testing.T) {
			alert, reads, delay := validationFailure(t, tc.order, pebbletest.Fault{Mode: pebbletest.RespondRateLimited, RetryAfter: tc.retry})
			if reads != tc.reads || delay != tc.delay || alert.RenewalEvidence["orderCause"] != nil {
				t.Errorf("authorization reads %d, directory pause %v, facts %v", reads, delay, alert.RenewalEvidence)
			}
		})
	}
}

func TestInvalidOrderProblemTakesPrecedence(t *testing.T) {
	for name, tc := range map[string]struct {
		order, method string
		want          any
	}{
		"CAA":             {`{"status":"invalid","error":{"type":"urn:ietf:params:acme:error:caa"}}`, "dns-01", cause.CAAForbidden},
		"unknown problem": {`{"status":"invalid","error":{"type":"urn:example:policy"}}`, "dns-01", nil},
		"other method":    {`{"status":"invalid"}`, "http-01", nil},
	} {
		t.Run(name, func(t *testing.T) {
			body := `{"status":"invalid","identifier":{"type":"dns","value":"renew.example.test"},"challenges":[{"type":"` + tc.method + `","status":"invalid"}]}`
			alert, _, _ := validationFailure(t, tc.order, pebbletest.Fault{Mode: pebbletest.RespondWith, Status: 200, Body: body})
			if facts := alert.RenewalEvidence; facts["challengeRefused"] != nil || facts["orderCause"] != tc.want {
				t.Errorf("wrong diagnosis: %v", facts)
			}
		})
	}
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
			alert, _, _ := validationFailure(t, tc.order, pebbletest.Fault{Mode: pebbletest.RespondWith, Status: tc.status, Body: tc.authorization})
			facts := alert.RenewalEvidence
			if (facts["challengeRefused"] == true) != tc.rejected || (facts["orderCause"] == cause.DeviceRefused) != tc.rejected {
				t.Errorf("facts %v of %s", facts, alert.Message)
			}
		})
	}
}
