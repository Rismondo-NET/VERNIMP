package monitor

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestTrustSummaryUsesOnlyLatestAttemptOfCurrentRevision(t *testing.T) {
	s, _ := testService(t)
	ctx := t.Context()
	db := s.DB.SQL()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	list := func() Endpoint {
		t.Helper()
		rows, err := s.List(ctx)
		if err != nil || len(rows) != 1 {
			t.Fatalf("list returned %d rows, error %v", len(rows), err)
		}
		return rows[0]
	}
	exec(`INSERT INTO monitored_endpoints(id,name,host,port,protocol,sni,interval_seconds,thresholds,paused,next_probe_ms)
 VALUES('e','Test','service.example',443,'tls','',3600,'[]',0,0)`)
	if e := list(); e.LastTrust != nil || e.LastCheckedAt != nil {
		t.Fatal("an endpoint without checks has evidence")
	}
	for _, id := range []string{"first", "second"} {
		exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms)
 VALUES(?, 'monitor_probe', ?, 'monitored_endpoint','e','succeeded',0,0,0)`, id, id)
	}
	at := store.Ms(s.Clock.Now())
	exec(`INSERT INTO monitor_observations(endpoint_id,job_id,revision,checked_ms,status,fingerprint,facts,chain_pem)
 VALUES('e','first',1,?,'observed','fp',?,'omitted-chain')`, at,
		`{"issuer":"CN=Test","chainResult":"trusted","nameMatches":false,"trustRoots":["installation_ca"],"notAfter":"2027-01-01T00:00:00Z","serial":"omitted-serial"}`)
	e := list()
	trust := e.LastTrust
	if e.LastCheckedAt == nil || store.Ms(*e.LastCheckedAt) != at || trust == nil || trust.Issuer != "CN=Test" ||
		trust.ChainResult != "trusted" || trust.NameMatches == nil || *trust.NameMatches ||
		len(trust.TrustRoots) != 1 || trust.TrustRoots[0] != "installation_ca" {
		t.Fatal("incomplete or conflated probe evidence")
	}
	body, err := json.Marshal(e)
	if err != nil || strings.Contains(string(body), "omitted-") || strings.Contains(string(body), "verified") {
		t.Fatal("summary exposed detail fields")
	}
	// The clock can move back. Observation order still decides which attempt wins.
	exec(`INSERT INTO monitor_observations(endpoint_id,job_id,revision,checked_ms,status)
 VALUES('e','second',1,?,'unreachable')`, at-1)
	e = list()
	if e.LastTrust != nil || e.LastStatus != "unreachable" || e.LastExpiry == "" || e.LastCheckedAt == nil || store.Ms(*e.LastCheckedAt) != at-1 {
		t.Fatal("failure must clear trust but retain the historical expiry")
	}
	exec(`UPDATE monitored_endpoints SET revision=2 WHERE id='e'`)
	if e = list(); e.LastTrust != nil || e.LastExpiry != "" || e.LastCheckedAt != nil || e.LastStatus != "" {
		t.Fatal("revision inherited old evidence")
	}
}
