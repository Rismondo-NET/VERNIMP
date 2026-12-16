package lifecycle

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// All versions have an existing delivery job and an open expiry warning.
// Explicit renewal dates lie in the future, so no remote reads are needed.
func BenchmarkSchedulerFleet(b *testing.B) {
	ctx := b.Context()
	db, err := store.Open(ctx, filepath.Join(b.TempDir(), "fleet.db"))
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()
	db.SQL().SetMaxOpenConns(1) // total_changes is per connection
	clk := clock.NewFake(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	aud := audit.New(db, clk)
	s := &Service{Adapters: adapters.NewRegistry(initTestAdapter{}), DB: db, Clock: clk, Audit: aud, Engine: engine.New(db, clk, aud, nil),
		Issuer:    &acme.Issuer{DB: db, Clock: clk, Audit: aud},
		Approvals: &approval.Service{DB: db, Clock: clk, Audit: aud}}
	err = db.Tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
        INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms) VALUES('ca','Lab','','lab',0);
        INSERT INTO connection_profiles(id,name,adapter,host,port,environment,created_ms)
        VALUES('conn','Lab','inittest','host.test',443,'lab',0);
        WITH RECURSIVE n(i) AS (VALUES(0) UNION ALL SELECT i+1 FROM n WHERE i<99)
        INSERT INTO consumers(id,name,adapter,connection_profile_id,environment,created_ms)
        SELECT 'u'||i,'consumer'||i,'inittest','conn','lab',0 FROM n;
        WITH RECURSIVE n(i) AS (VALUES(0) UNION ALL SELECT i+1 FROM n WHERE i<499)
        INSERT INTO certificates(id,name,names,ca_profile_id,key_policy,renew_before_days,environment,created_ms)
        SELECT 'c'||i,'cert'||i,json_array('c'||i||'.test'),'ca','ecdsa-p256',5,'lab',0 FROM n;
        INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,created_ms)
        SELECT 'b'||id,'u'||(CAST(substr(id,2) AS INTEGER)%100),'conn',id,'kind'||id,0 FROM certificates;
        WITH RECURSIVE n(i) AS (VALUES(0) UNION ALL SELECT i+1 FROM n WHERE i<99999)
        INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms)
        SELECT 'j'||i, CASE WHEN i<20000 THEN 'issue' ELSE 'deploy' END,
            CASE WHEN i>=99500 THEN 'deploy:vc'||(i%500)||':u'||(i%100) ELSE 'history:'||i END,
            CASE WHEN i<20000 THEN 'certificate' ELSE 'deployment' END,
            CASE WHEN i<20000 THEN 'c'||(i%500) ELSE 'd'||i END,'succeeded',i,i,i FROM n;`)
		if err != nil {
			return err
		}
		issued := store.Ms(clk.Now().Add(-10 * 24 * time.Hour))
		_, err = tx.ExecContext(ctx, `INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,
            fingerprint,not_before_ms,not_after_ms,serial,created_ms)
            SELECT 'v'||id,id,'order'||id,'-','-','-',id,?,?,id,? FROM certificates`,
			issued, store.Ms(clk.Now().Add(10*24*time.Hour)), issued)
		return err
	})
	if err != nil {
		b.Fatal(err)
	}
	if err := s.Schedule(ctx); err != nil {
		b.Fatal(err)
	}
	var open int
	if err := db.SQL().QueryRowContext(ctx, `SELECT count(*) FROM alerts WHERE condition='expiring' AND state='open'`).Scan(&open); err != nil || open != 500 {
		b.Fatalf("expiry alerts: %d, %v", open, err)
	}
	changes := func() int {
		var n int
		if err := db.SQL().QueryRowContext(ctx, `SELECT total_changes()`).Scan(&n); err != nil {
			b.Fatal(err)
		}
		return n
	}
	before, commits := changes(), 0
	db.AfterCommit(func(context.Context) { commits++ })
	b.ReportAllocs()
	for b.Loop() {
		clk.Advance(time.Second)
		if err := s.Schedule(ctx); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(changes()-before)/float64(b.N), "changes/pass")
	b.ReportMetric(float64(commits)/float64(b.N), "commits/pass")
}
