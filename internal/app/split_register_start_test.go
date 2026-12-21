package app

import (
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestSplitRegisterStart(t *testing.T) {
	const healthy, sibling = "cell-000", "cell-001"
	for _, target := range []string{"platform", "sibling"} {
		t.Run(target, func(t *testing.T) {
			ctx := t.Context()
			s, opt := splitSite(t, 2)
			base := filepath.Dir(s.cfg.Database)
			path := filepath.Join(base, "platform.db")
			if target == "sibling" {
				path = filepath.Join(base, "tenants", sibling, "1", "cell.db")
			}
			insert := func(query string, args ...any) {
				t.Helper()
				db, err := store.OpenExisting(ctx, path)
				splitCheck(t, err)
				defer func() { splitCheck(t, db.Close()) }()
				_, err = db.SQL().ExecContext(ctx, query, args...)
				splitCheck(t, err)
			}

			// Prove the same installation starts with the referenced approval alone.
			approval, at := store.NewID("apv"), store.Ms(s.clk.Now())
			insert(`INSERT INTO approvals
				(id,kind,state,created_by,created_ms,expires_ms,used_ms,used_by)
				VALUES (?,'single_use','used','fixture',?,?,?,'fixture')`, approval, at, at+1, at)
			control, err := New(ctx, s.cfg, opt)
			splitCheck(t, err)
			instance := control.InstanceID(ctx)
			for _, id := range []string{healthy, sibling} {
				if cell := control.API.SessionCell(ctx, id); cell == nil || cell.CellID != id {
					t.Errorf("approval alone prevented routing to %s", id)
				}
			}
			splitCheck(t, control.Close())

			// Only register occupancy matters, even for a terminal phase.
			insert(`INSERT INTO split_attempts
				(attempt_id,installation_id,approval_id,order_body,order_tag,phase,phase_tag,admitted_ms,changed_ms,revision)
				VALUES (?,?,?,zeroblob(1),zeroblob(32),'completed',zeroblob(32),?,?,1)`,
				store.NewID("split"), instance, approval, at, at)
			a, err := New(ctx, s.cfg, opt)
			if a != nil {
				defer func() { splitCheck(t, a.Close()) }()
			}
			if target == "platform" {
				if a != nil || err == nil || err.Error() != "split platform unavailable" {
					t.Fatal("expected split platform startup refusal")
				}
				return
			}
			splitCheck(t, err)
			if len(a.splitCells) != 1 || a.API.SessionCell(ctx, sibling) != nil {
				t.Fatal("sibling with a split attempt was not isolated")
			}
			if cell := a.API.SessionCell(ctx, healthy); cell == nil || cell.CellID != healthy {
				t.Fatal("healthy cell unreachable")
			}
			alerts, err := store.ListAlerts(ctx, a.Platform.DB.SQL())
			splitCheck(t, err)
			var count int
			for _, alert := range alerts {
				if alert.Condition == cellUnavailable && alert.State == "open" {
					count++
					if alert.ObjectType != "tenant" || alert.ObjectID != sibling || alert.Occurrences != 1 {
						t.Fatal("unexpected platform quarantine alert")
					}
				}
			}
			if count != 1 {
				t.Fatalf("got %d open platform quarantine alerts, want 1", count)
			}
		})
	}
}
