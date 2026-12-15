package deploy

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

// Two jobs that add a management key at the same moment must both keep theirs:
// the read of the pins and the write of the new list are one transaction.
func TestConcurrentHandoversKeepEveryPin(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "p.db")
	dbfixture.Seed(t, dbPath)
	db, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	clk := clock.NewFake(clock.Real().Now())
	d := &Deployer{DB: db, Clock: clk, Audit: audit.New(db, clk)}
	conn := store.ConnectionProfile{ID: "con_1", Name: "c", Adapter: "a", Host: "h", Port: 1, Environment: store.EnvLab, Pins: []string{"seed"}, Created: clk.Now()}
	if err := store.CreateConnectionProfile(ctx, db.SQL(), conn); err != nil {
		t.Fatal(err)
	}
	const writers = 12
	var wg sync.WaitGroup
	for i := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := d.handover(ctx, conn.ID, fmt.Sprintf("pin-%02d", i)); err != nil {
				t.Errorf("handover %d: %v", i, err)
			}
		}()
	}
	wg.Wait()
	got, err := store.GetConnectionProfile(ctx, db.SQL(), conn.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Pins) != writers+1 || !slices.Contains(got.Pins, "seed") {
		t.Errorf("pins after %d concurrent handovers: %v", writers, got.Pins)
	}
}
