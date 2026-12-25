package discovery

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

// An old certificate that was replaced, or that only a public log remembers, has expired as well. Nobody has to know.
func TestSummaryCountsExpiredCertificatesStillInUse(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "discovery.db")
	dbfixture.Seed(t, path)
	db, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	s := Service{DB: db, Clock: clock.NewFake(now)}
	const day = 24 * time.Hour
	err = db.Tx(ctx, func(tx *sql.Tx) error {
		for _, x := range []struct {
			id, source, host string
			seen, end        time.Duration
		}{
			{"used", NetworkSource, "old.example.test", -day, -3 * day},
			{"replaced", NetworkSource, "new.example.test", -2 * day, -3 * day},
			{"current", NetworkSource, "new.example.test", -day, 90 * day},
			{"gone", NetworkSource, "gone.example.test", -5 * day, -3 * day},
			{"logged", "ct_crtsh", "", -day, -3 * day},
		} {
			row := Sighting{ID: x.id, SourceID: x.source, Place: "tls://" + x.host + ":443", Host: x.host, Port: 443, Protocol: "tls", Fingerprint: x.id, SPKIFingerprint: x.id,
				FirstSeen: now.Add(-30 * day), LastSeen: now.Add(x.seen), Facts: Facts{Names: []string{x.id + ".example.test"}, Serial: "01", NotBefore: now.Add(-60 * day), NotAfter: now.Add(x.end)}}
			if err := recordSighting(ctx, tx, &row); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO discovery_scan_jobs(id,name,settings,paused,revision) VALUES('scan','Office','{}',0,1)`)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	expired := func(want int) {
		t.Helper()
		got, err := s.Summary(ctx)
		if err != nil || got.Total != 5 || got.ExpiredInUse != want {
			t.Fatalf("summary: %+v, %v, want %d expired and in use", got, err, want)
		}
	}
	expired(1)
	listed, _, err := s.Sightings(ctx, SightingFilter{Match: MatchExpired})
	if err != nil || len(listed) != 1 || listed[0].ID != "used" {
		t.Fatalf("the list behind the number: %v, %v", listed, err)
	}
	// Nobody looks any more: what was seen once is no news.
	if _, err := db.SQL().ExecContext(ctx, `UPDATE discovery_scan_jobs SET paused=1`); err != nil {
		t.Fatal(err)
	}
	expired(0)
}
