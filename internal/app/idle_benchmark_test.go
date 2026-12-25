package app

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

// idleServer is a whole server with n certificates and nothing to do. Each
// certificate is delivered to a system of its own and renews in a month.
func idleServer(tb testing.TB, n int) (*App, *clock.Fake) {
	tb.Helper()
	dir := tb.TempDir()
	cfg := siteConfig(dir)
	cfg.Database, cfg.KEKFile = filepath.Join(dir, "vernimp.db"), filepath.Join(dir, "kek")
	cfg.LabNetworks = []string{"192.0.2.0/24"}
	dbfixture.Seed(tb, cfg.Database)
	if err := os.WriteFile(cfg.KEKFile, []byte("a benchmark key of 32 characters"), 0o600); err != nil {
		tb.Fatal(err)
	}
	clk := clock.NewFake(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	a, err := New(tb.Context(), cfg, Options{Clock: clk, Adapters: adapters.NewRegistry(fortios.New()), DNS: dnsprovider.NewRegistry(),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Version: "test", HostResolvers: func() []string { return nil }})
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = a.Close() })
	if err := a.DB.Tx(tb.Context(), func(tx *sql.Tx) error { return seedDelivered(tb.Context(), tx, n, clk.Now()) }); err != nil {
		tb.Fatal(err)
	}
	for range 3 { // what the first passes note once
		if err := a.Service.Schedule(tb.Context()); err != nil {
			tb.Fatal(err)
		}
	}
	return a, clk
}

// A pass with nothing to do does not even ask for the write lock: it runs while
// somebody else holds it. Two checks that run once a minute still take it.
func TestAnIdlePassTakesNoWriteLock(t *testing.T) {
	a, clk := idleServer(t, 3)
	ctx := t.Context()
	other, err := store.OpenExisting(ctx, a.DB.Path())
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := other.Tx(ctx, func(*sql.Tx) error {
		clk.Advance(2 * time.Second)
		return a.Service.Schedule(ctx)
	}); err != nil {
		t.Fatal(err)
	}
}

// BenchmarkIdleServer is what a server costs while nothing is due: one pass of
// the scheduler and one look of the engine, which happen every two seconds.
func BenchmarkIdleServer(b *testing.B) {
	for _, n := range []int{0, 300, 2000} {
		a, clk := idleServer(b, n)
		commits := 0
		a.DB.AfterCommit(func(context.Context) { commits++ })
		b.Run(fmt.Sprintf("schedule/%d", n), func(b *testing.B) {
			commits = 0
			for b.Loop() {
				clk.Advance(2 * time.Second)
				if err := a.Service.Schedule(b.Context()); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(commits)/float64(b.N), "commits/op")
		})
		b.Run(fmt.Sprintf("poll/%d", n), func(b *testing.B) {
			for b.Loop() {
				if started, err := a.Engine.Tick(b.Context()); err != nil || started != 0 {
					b.Fatalf("%d jobs started: %v", started, err)
				}
			}
		})
	}
}

func seedDelivered(ctx context.Context, tx *sql.Tx, n int, now time.Time) error {
	if n == 0 {
		return nil
	}
	at, end := store.Ms(now.Add(-30*24*time.Hour)), store.Ms(now.Add(60*24*time.Hour))
	for _, q := range []string{
		`CREATE TEMP TABLE n AS WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM n WHERE i+1<?1) SELECT i FROM n`,
		`INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms) VALUES('ca','Lab','https://192.0.2.1/dir','lab',?2)`,
		`INSERT INTO connection_profiles(id,name,adapter,host,port,environment,created_ms) SELECT 'conn'||i,'system'||i,'fortios','192.0.2.'||(i%250),1000+i,'lab',?2 FROM n`,
		`INSERT INTO consumers(id,name,adapter,connection_profile_id,environment,created_ms) SELECT 'u'||i,'system'||i,'fortios','conn'||i,'lab',?2 FROM n`,
		`INSERT INTO certificates(id,name,names,ca_profile_id,key_policy,renew_before_days,environment,created_ms)
			SELECT 'c'||i,'cert'||i,json_array('c'||i||'.example.test'),'ca','ecdsa-p256',30*(i%2),'lab',?2 FROM n`,
		`INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,created_ms) SELECT 'b'||i,'u'||i,'conn'||i,'c'||i,'admin_gui',?2 FROM n`,
		`INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms)
			SELECT 'v'||i,'c'||i,'o'||i,'-','-','-','fp'||i,?2,?3,'s'||i,?2 FROM n`,
		`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms)
			SELECT 'j'||i,'deploy','deploy:v'||i||':u'||i,'deployment','d'||i,'succeeded',?2,?2,?2 FROM n`,
		`INSERT INTO deployments(id,version_id,consumer_id,certificate_id,job_id,stage,state,verified_ms,created_ms,updated_ms)
			SELECT 'd'||i,'v'||i,'u'||i,'c'||i,'j'||i,'verified','verified',?2,?2,?2 FROM n`,
		// The CA was asked about the times it chooses, and is not asked again yet.
		`INSERT INTO renewal_info(version_id,next_read_ms,read_ms) SELECT 'v'||i,?2+31*86400000,?2 FROM n WHERE i%2=0`,
		`DROP TABLE n`,
	} {
		if _, err := tx.ExecContext(ctx, q, n, at, end); err != nil {
			return fmt.Errorf("%.60s: %w", q, err)
		}
	}
	return nil
}
