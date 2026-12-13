package retention

import (
	"database/sql"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestRetentionEvidence(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	at := func(when time.Time) sql.NullInt64 { return sql.NullInt64{Int64: store.Ms(when), Valid: true} }
	row := func(fp string) record {
		return record{
			Item:       Item{ConsumerID: "gateway", CertificateID: "site", Fingerprint: fp, Ownership: "created"},
			connection: "host", state: "succeeded", mode: "deploy", binding: "https", selection: "verified", configured: fp,
			read: at(now), bound: at(now), expected: 1, endpoints: 2, matched: 2, paired: true,
		}
	}
	for _, tt := range []struct {
		name   string
		change func(*record)
		want   string
	}{
		{"verified", func(*record) {}, "current"},
		{"read back only", func(r *record) { r.selection = "bound"; r.endpoints = 0; r.matched = 0 }, "current"},
		{"pending job", func(r *record) { r.pending = true }, "pending"},
		{"missing binding", func(r *record) { r.expected = 2 }, "unknown"},
		{"endpoint changed after verification", func(r *record) { r.endpointsChanged = true }, "unknown"},
		{"broken endpoint", func(r *record) { r.matched = 1 }, "unknown"},
		{"unpaired", func(r *record) { r.paired = false }, "unknown"},
		{"unsettled write", func(r *record) { r.selection = "binding" }, "unknown"},
		{"stale", func(r *record) { r.read = at(now.Add(-25 * time.Hour)) }, "unknown"},
		{"future", func(r *record) { r.read = at(now.Add(time.Hour)) }, "unknown"},
		{"mismatch", func(r *record) { r.configured = "other" }, "unknown"},
		{"failed", func(r *record) { r.state = "failed" }, "unknown"},
		{"only imported", func(r *record) { r.mode = "import"; r.imported = at(now) }, "unknown"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := summary{objects: map[object]*evidence{}, histories: map[pair]*history{}}
			r := row("leaf")
			tt.change(&r)
			s.observe(r, now)
			r.classify(s.evidence(r.connection, r.Fingerprint), s.histories[pair{r.ConsumerID, r.CertificateID}], now, 14)
			if r.State != tt.want || r.Eligible || r.Reason == "" {
				t.Fatalf("got %+v, want %s and protected", r.Item, tt.want)
			}
		})
	}
	t.Run("rollback and shared object", func(t *testing.T) {
		s := summary{objects: map[object]*evidence{}, histories: map[pair]*history{}}
		current, backup, prior := row("C"), row("B"), row("A")
		backup.bound = at(now.AddDate(0, 0, -15))
		prior.bound = at(now.AddDate(0, 0, -30))
		for _, r := range []record{current, backup, prior} {
			s.observe(r, now)
		}
		classify := func(r record, days int) Item {
			t.Helper()
			r.classify(s.evidence(r.connection, r.Fingerprint), s.histories[pair{r.ConsumerID, r.CertificateID}], now, days)
			if r.Eligible {
				t.Fatal("unverified external references allowed deletion")
			}
			return r.Item
		}
		if got := classify(backup, 14); got.State != "rollback" {
			t.Fatalf("rollback: %+v", got)
		}
		if got := classify(prior, 14); got.State != "review" || got.ReviewAfter == nil || !got.ReviewAfter.Equal(now.AddDate(0, 0, -1)) {
			t.Fatalf("review: %+v", got)
		}
		if got := classify(prior, 20); got.State != "grace" {
			t.Fatalf("grace: %+v", got)
		}
		other := row("A")
		other.ConsumerID = "second"
		other.binding = "another"
		s.observe(other, now)
		if got := classify(prior, 14); got.State != "current" || got.ReviewAfter != nil {
			t.Fatalf("shared: %+v", got)
		}
	})
}
