package httpapi

import (
	"context"
	"database/sql"
	"fmt"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func historyServer(t testing.TB, certificates, consumers int) *Server {
	t.Helper()
	s := certificateListServer(t, 0)
	s.Service.Adapters = adapters.NewRegistry(planAdapter{})
	ctx := t.Context()
	err := s.Service.DB.Tx(ctx, func(tx *sql.Tx) error {
		for i := 8; i < consumers; i++ {
			id := fmt.Sprint(i)
			if err := store.CreateConnectionProfile(ctx, tx, store.ConnectionProfile{ID: id, Name: id, Adapter: "sample", Host: id + ".invalid", Port: 443, Environment: "lab"}); err != nil {
				return err
			}
			if err := store.CreateConsumer(ctx, tx, store.Consumer{ID: id, Name: id, Adapter: "sample", ConnectionProfileID: id, Environment: "lab"}); err != nil {
				return err
			}
		}
		for i := 8; i < certificates; i++ {
			id, target := fmt.Sprint(i), fmt.Sprint(i%consumers)
			if err := store.CreateCertificate(ctx, tx, store.Certificate{ID: id, Name: "Cert " + id, CAProfileID: "ca", Environment: "lab", RenewBeforeDays: 30}); err != nil {
				return err
			}
			if err := store.CreateBinding(ctx, tx, store.Binding{ID: id, ConsumerID: target, ConnectionProfileID: target, CertificateID: id, Kind: "sample", Params: map[string]string{"slot": id}}); err != nil {
				return err
			}
			if err := store.CreateVersion(ctx, tx, store.Version{ID: id + "-1", CertificateID: id, OrderID: id, Fingerprint: id, NotAfter: s.Service.Clock.Now().AddDate(0, 3, 0)}); err != nil {
				return err
			}
		}
		_, err := store.RaiseAlert(ctx, tx, "consumer", "0", "deploy_failed:0", "Delivery failed", s.Service.Clock.Now())
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func addHistory(t testing.TB, s *Server, certificates, consumers, n int) {
	t.Helper()
	ctx := t.Context()
	err := s.Service.DB.Tx(ctx, func(tx *sql.Tx) error {
		var start int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM jobs`).Scan(&start); err != nil {
			return err
		}
		for _, step := range []struct {
			query string
			args  []any
		}{
			{`WITH RECURSIVE seq(i) AS (SELECT ? UNION ALL SELECT i+1 FROM seq WHERE i+1<?)
			 INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms)
			 SELECT 'job'||i,'deploy','job'||i,'deployment','d'||i,'succeeded',i,i,i FROM seq`, []any{start, start + n}},
			{`INSERT INTO deployments(id,job_id,certificate_id,version_id,consumer_id,stage,state,created_ms,updated_ms)
			 SELECT subject_id,id,created_ms%?,(created_ms%?)||'-1',created_ms%?,'bound','succeeded',created_ms,updated_ms
			 FROM jobs WHERE created_ms>=?`, []any{certificates, certificates, consumers, start}},
			{`INSERT INTO deployment_bindings(deployment_id,binding_id,binding_key,kind,state)
			 SELECT id,certificate_id,'sample','sample','bound' FROM deployments WHERE created_ms>=?`, []any{start}},
		} {
			if _, err := tx.ExecContext(ctx, step.query, step.args...); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func historyCall(ctx context.Context) *call {
	c := certificateListCall(ctx)
	c.user.Role = "viewer"
	c.r.URL.RawQuery = "state=open"
	c.r.SetPathValue("id", "0")
	return c
}

// Run with -benchtime=1x to compare one request per handler on the same fleet.
func BenchmarkSnapshotHistory(b *testing.B) {
	s := historyServer(b, 500, 100)
	for _, n := range []int{0, 100000} {
		if n > 0 {
			addHistory(b, s, 500, 100, n)
		}
		for _, tc := range []struct {
			name string
			read func(*call) (int, any, error)
		}{
			{"alerts", s.listAlerts}, {"certificates", s.listCertificates}, {"consumers", s.listConsumers}, {"consumer", s.getConsumer}, {"certificate", s.getCertificate},
		} {
			b.Run(fmt.Sprintf("%s/history=%d", tc.name, n), func(b *testing.B) {
				c := historyCall(b.Context())
				b.ReportAllocs()
				for b.Loop() {
					if code, _, err := tc.read(c); err != nil || code != 200 {
						b.Fatalf("%d: %v", code, err)
					}
				}
			})
		}
	}
}

// These read-only handlers use one statement per database/sql checkout.
// With no idle pool each return increments MaxIdleClosed. Count separately
// from wall times so opening each connection does not distort the benchmark.
func snapshotStatements(t testing.TB, s *Server, read func(*call) (int, any, error)) int64 {
	t.Helper()
	db := s.Service.DB.SQL()
	db.SetMaxIdleConns(0)
	defer db.SetMaxIdleConns(2)
	before := db.Stats().MaxIdleClosed
	if code, _, err := read(historyCall(t.Context())); err != nil || code != 200 {
		t.Fatalf("%d: %v", code, err)
	}
	return db.Stats().MaxIdleClosed - before
}

func checkHistoryCounts(t testing.TB, certificates, consumers, total int) {
	t.Helper()
	s := historyServer(t, certificates, consumers)
	reads := []struct {
		name string
		read func(*call) (int, any, error)
	}{
		{"alerts", s.listAlerts}, {"certificates", s.listCertificates}, {"consumers", s.listConsumers}, {"consumer", s.getConsumer},
		{"delivery", func(c *call) (int, any, error) { c.r.SetPathValue("id", "d0"); return s.getDeployment(c) }},
	}
	addHistory(t, s, certificates, consumers, certificates)
	counts := map[string]int64{}
	for _, tc := range reads {
		counts[tc.name] = snapshotStatements(t, s, tc.read)
	}
	addHistory(t, s, certificates, consumers, total-certificates)
	for _, tc := range reads {
		got, want := snapshotStatements(t, s, tc.read), counts[tc.name]
		t.Logf("%s statements at %d and %d jobs/deliveries: %d and %d", tc.name, certificates, total, want, got)
		if want < 1 || got != want {
			t.Errorf("%s statement count changed with history", tc.name)
		}
	}
}

func TestSnapshotHistoryCounts(t *testing.T) { checkHistoryCounts(t, 8, 8, 800) }
func BenchmarkSnapshotStatements(b *testing.B) {
	for b.Loop() {
		checkHistoryCounts(b, 500, 100, 100000)
	}
}
