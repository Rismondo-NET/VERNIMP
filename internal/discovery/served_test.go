package discovery

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

// A place serves what its last answer was, whoever asked, and only that.
func TestServing(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "discovery.db")
	dbfixture.Seed(t, path)
	db, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	clk := clock.NewFake(time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC))
	s := &Service{DB: db, Clock: clk}
	const host, own = "192.0.2.1", "b.example.test"
	e := scanEndpoint{host, ScanPort{443, "tls"}}
	named, _ := probePlace(host, 443, "tls", own)
	seen := func(place, fp string) *Sighting {
		return &Sighting{ID: store.NewID("sight"), SourceID: NetworkSource, Place: place, Host: host, Port: 443, Protocol: "tls", Fingerprint: fp, SPKIFingerprint: fp, FirstSeen: clk.Now(), LastSeen: clk.Now()}
	}
	scan := func(fp string) {
		t.Helper()
		must(s.saveAttempt(ctx, 0, e.place(), result{outcome: outcomeObserved, sighting: seen(e.place(), fp)}))
	}
	fails := func(outcome string) {
		t.Helper()
		must(s.saveAttempt(ctx, 0, e.place(), result{outcome: outcome}))
	}
	watch := func(sni, fp string) {
		t.Helper()
		if fp == "" {
			must(s.RecordNoAnswer(ctx, db.SQL(), host, 443, "tls", sni))
			return
		}
		must(s.RecordProbe(ctx, db.SQL(), *seen("", fp), sni))
	}
	_, err = db.SQL().ExecContext(ctx, `INSERT INTO discovery_sources(id,name,kind,settings) VALUES('logs','Logs','ct_log','{}')`)
	must(err)
	for _, step := range []struct {
		name        string
		do          func()
		want, named string
	}{
		{"a scan sees x", func() { scan("x") }, "x", ""},
		{"a scan sees y", func() { scan("y") }, "y", ""},
		{"x is back", func() { scan("x") }, "x", ""},
		{"VERNIMP refuses", func() { fails(outcomeRefused) }, "x", ""},
		{"the outcome is not known", func() { fails(outcomeUnknown) }, "x", ""},
		{"no answer", func() { fails(outcomeNoAnswer) }, "", ""},
		{"x is back again", func() { scan("x") }, "x", ""},
		{"no TLS", func() { fails(outcomeUnavailable) }, "", ""},
		{"a watched service sees y", func() { watch("", "y") }, "y", ""},
		{"one with its own TLS name sees x", func() { watch(own, "x") }, "y", "x"},
		{"a scan sees x", func() { scan("x") }, "x", "x"},
		{"the clock is set back, and a scan sees y", func() { clk.Advance(-time.Hour); scan("y") }, "y", "x"},
		{"the one with its own TLS name has no answer", func() { watch(own, "") }, "y", ""},
		{"and sees z", func() { watch(own, "z") }, "y", "z"},
		{"the watched service has no answer", func() { watch("", "") }, "", "z"},
		{"a public log has x", func() {
			x := seen(e.place(), "x")
			x.SourceID = "logs"
			must(recordSighting(ctx, db.SQL(), x))
		}, "", "z"},
	} {
		step.do()
		var got, other, elsewhere string
		must(db.SQL().QueryRowContext(ctx, `SELECT COALESCE(group_concat(fingerprint) FILTER(WHERE place=?1),''),COALESCE(group_concat(fingerprint) FILTER(WHERE place=?2),''),
			COALESCE(group_concat(fingerprint) FILTER(WHERE place NOT IN (?1,?2) OR source_id<>?3),'') FROM discovery_sightings WHERE serving=1`, e.place(), named, NetworkSource).Scan(&got, &other, &elsewhere))
		if got != step.want || other != step.named || elsewhere != "" {
			t.Fatalf("%s: got %q and %q, want %q and %q; elsewhere %q", step.name, got, other, step.want, step.named, elsewhere)
		}
	}
}

// BenchmarkSilentScan records a scan of 2,000 places that answer nothing. They
// all served a certificate before, or none ever did.
func BenchmarkSilentScan(b *testing.B) {
	ctx := b.Context()
	path := filepath.Join(b.TempDir(), "discovery.db")
	dbfixture.Seed(b, path)
	db, err := store.Open(ctx, path)
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()
	s := &Service{DB: db, Clock: clock.NewFake(time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC))}
	exec := func(query string, args ...any) {
		if _, err := db.SQL().ExecContext(b.Context(), query, args...); err != nil {
			b.Fatal(err)
		}
	}
	exec(`INSERT INTO jobs(id,kind,subject_type,subject_id,state,idempotency_key,next_run_ms,created_ms,updated_ms) VALUES('run',?,?,'scan','running','run',0,0,0)`, ScanKind, scanObject)
	exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<100000)
		INSERT INTO discovery_sightings(id,source_id,place,host,port,protocol,fingerprint,spki_fingerprint,facts,chain_pem,first_seen_ms,last_seen_ms)
		SELECT 'sight'||i,?1,'tls://h'||i||':443','h'||i,443,'tls',printf('%064x',i),'','{}',?2,0,0 FROM n`, NetworkSource, strings.Repeat("x", 4000))
	exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<2000)
		INSERT INTO discovery_scan_attempts(id,job_id,host,port,protocol,intent_ms,outcome) SELECT i,'run','h'||i,443,'tls',0,'intended' FROM n`)
	for _, c := range []struct {
		name    string
		serving int
		save    func(id int64, place string) error
	}{
		{"without the last answer", 0, func(id int64, _ string) error { return s.saveAttempt(ctx, id, "", result{outcome: outcomeRefused}) }},
		{"no place served one", 0, func(id int64, place string) error {
			return s.saveAttempt(ctx, id, place, result{outcome: outcomeNoAnswer})
		}},
		{"each place served one", 1, func(id int64, place string) error {
			return s.saveAttempt(ctx, id, place, result{outcome: outcomeNoAnswer})
		}},
	} {
		b.Run(c.name, func(b *testing.B) {
			for b.Loop() {
				b.StopTimer()
				exec(`UPDATE discovery_sightings SET serving=? WHERE CAST(substr(id,6) AS INTEGER)<=2000`, c.serving)
				b.StartTimer()
				for i := range int64(2000) {
					if err := c.save(i+1, fmt.Sprintf("tls://h%d:443", i+1)); err != nil {
						b.Fatal(err)
					}
				}
			}
		})
	}
}

// BenchmarkEnding looks for what ends soon in the attempts of many scans, and of
// one scan that ran every day for a month.
func BenchmarkEnding(b *testing.B) {
	for _, c := range []struct{ scans, runs int }{{50, 2}, {1, 31}} {
		b.Run(fmt.Sprintf("%d scans of 2000 places, %d runs", c.scans, c.runs), func(b *testing.B) { benchmarkEnding(b, c.scans, c.runs) })
	}
}

func benchmarkEnding(b *testing.B, scans, runs int) {
	ctx := b.Context()
	path := filepath.Join(b.TempDir(), "discovery.db")
	dbfixture.Seed(b, path)
	db, err := store.Open(ctx, path)
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()
	now := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	s := &Service{DB: db, Clock: clock.NewFake(now)}
	err = db.Tx(ctx, func(tx *sql.Tx) error {
		for scan := range scans {
			id := fmt.Sprintf("scan%d", scan)
			in := ScanInput{Name: id, Ports: []ScanPort{{443, "tls"}, {636, "ldaps"}}, Concurrency: 1, RatePerSecond: 1, IntervalSeconds: 3600}
			for net := range 4 {
				in.Targets = append(in.Targets, fmt.Sprintf("10.%d.%d.0/24", scan, net))
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO discovery_scan_jobs(id,name,settings,paused,revision) VALUES(?,?,?,0,1)`, id, id, store.JSONString(in)); err != nil {
				return err
			}
			endpoints, err := in.endpoints()
			if err != nil {
				return err
			}
			for run := range runs {
				job, at := fmt.Sprintf("%s-%d", id, run), store.Ms(now.Add(time.Duration(run-runs)*23*time.Hour))
				if _, err := tx.ExecContext(ctx, `INSERT INTO jobs(id,kind,subject_type,subject_id,state,idempotency_key,next_run_ms,created_ms,updated_ms) VALUES(?,?,?,?,'succeeded',?,0,0,0)`, job, ScanKind, scanObject, id, job); err != nil {
					return err
				}
				for i, e := range endpoints[:2000] {
					sighting, fp := fmt.Sprintf("sight-%d-%d", scan, i), fmt.Sprintf("%064x", scan*10000+i)
					if run == 0 {
						x := Sighting{ID: sighting, SourceID: NetworkSource, Place: e.place(), Host: e.Host, Port: e.Port, Protocol: e.Protocol, Fingerprint: fp, SPKIFingerprint: fp, FirstSeen: now, LastSeen: now, ChainPEM: strings.Repeat("x", 4000),
							Facts: Facts{Names: []string{"a.example.test"}, Issuer: "CN=Example CA", Serial: "01", NotBefore: now.AddDate(-1, 0, 0), NotAfter: now.AddDate(0, 0, i)}}
						if err := recordSighting(ctx, tx, &x); err != nil {
							return err
						}
					}
					if _, err := tx.ExecContext(ctx, `INSERT INTO discovery_scan_attempts(job_id,host,port,protocol,intent_ms,outcome_ms,outcome,sighting_id) VALUES(?,?,?,?,?,?,'observed',?)`, job, e.Host, e.Port, e.Protocol, at, at, sighting); err != nil {
						return err
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		b.Fatal(err)
	}
	for _, perScan := range []int{0, 14, 2000} {
		b.Run(fmt.Sprintf("%d due", scans*perScan), func(b *testing.B) {
			for b.Loop() {
				got, err := s.Ending(ctx, func(time.Duration) time.Duration { return time.Duration(perScan)*24*time.Hour - time.Second })
				if err != nil || len(got) != scans*perScan {
					b.Fatal(len(got), err)
				}
			}
		})
	}
}
