package discovery

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestCTAlertRevisionIncludesFindingsBeyondPreview(t *testing.T) {
	ctx := t.Context()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "ct.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	clk := clock.NewFake(time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC))
	s := Service{DB: db, Clock: clk, Audit: audit.New(db, clk)}
	var watch CTWatch
	watch.ID, watch.Domain = "watch", "example.test"
	findings := make([]CTFinding, 21)
	for i := range findings {
		findings[i].Class = ctUnknown
		findings[i].Sighting = fmt.Sprint(i)
	}
	read := func() int {
		t.Helper()
		if err := db.Tx(ctx, func(tx *sql.Tx) error { return s.updateCTAlert(ctx, tx, watch, findings, false) }); err != nil {
			t.Fatal(err)
		}
		var revision, count int
		if err := db.SQL().QueryRowContext(ctx, `SELECT clear_revision,json_array_length(renewal_evidence,'$.issuances') FROM alerts WHERE object_id=?`, watch.ID).Scan(&revision, &count); err != nil {
			t.Fatal(err)
		}
		if count != 20 {
			t.Fatalf("unbounded alert preview: %d", count)
		}
		return revision
	}
	first := read()
	if read() != first {
		t.Fatal("same poll invalidated the reader's dismissal")
	}
	findings[20].Sighting = "replacement"
	if read() == first {
		t.Fatal("a different unreviewed issuance was hidden by a previous dismissal")
	}
}
