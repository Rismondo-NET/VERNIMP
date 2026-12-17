package updater

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

// Keep the service and release switch simulated, but run the actual offline
// actions (including archive creation, publication and proof) at their phases.
type metricsRollbackHost struct {
	*journalHost
	lab        *lab
	candidate  bool
	restoreErr error
}

func setTestMetrics(ctx context.Context, db *store.DB, configured bool) error {
	var hash []byte
	if configured {
		hash = make([]byte, 32)
		if _, err := rand.Read(hash); err != nil {
			return err
		}
	}
	_, err := db.SQL().ExecContext(ctx, `UPDATE metrics_access SET token_hash=? WHERE id=1`, hash)
	return err
}

func (h *metricsRollbackHost) Step(ctx context.Context, s State) (string, error) {
	l := h.lab
	switch s.Phase {
	case PhaseBackup, PhaseUndoData:
		tx := l.tx
		if s.Phase == PhaseBackup {
			tx.Action = actionBackup
		}
		var result helperResult
		err := runAction(ctx, l.clk, l.cfg, tx, l.dir, l.key, &result)
		if s.Phase == PhaseUndoData {
			h.restoreErr = err
		} else if err == nil && result.Archive != "before.vbackup" {
			return "", errors.New("missing combined archive")
		}
		if err != nil {
			return "", err
		}
	case PhaseReady:
		db, err := store.Open(ctx, l.dbPath)
		if err != nil {
			return "", err
		}
		defer db.Close()
		if err := setTestMetrics(ctx, db, h.candidate); err != nil {
			return "", err
		}
		if err := audit.New(db, l.clk).Append(ctx, audit.Event{Actor: "system", Action: "candidate.wrote", ObjectType: "instance", ObjectID: l.instance}); err != nil {
			return "", err
		}
		return "", errors.New("simulated candidate readiness failure")
	}
	return h.journalHost.Step(ctx, s)
}

func TestCombinedRollbackProofWithMetrics(t *testing.T) {
	limitRollback(t)
	for _, tc := range []struct {
		name              string
		backup, candidate bool
	}{
		{"present in both", true, true},
		{"backup only", true, false},
		{"candidate only", false, true},
		{"neither", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			l := newLab(t)
			must(t, os.Remove(l.archive))
			must(t, setTestMetrics(ctx, l.db, tc.backup))
			must(t, l.db.Close())
			j, s, r := fixture(t)
			r.ID = l.tx.ID
			h := &metricsRollbackHost{journalHost: j, lab: l, candidate: tc.candidate}
			must(t, (Machine{Host: h, Clock: l.clk}).Apply(ctx, s, &r))
			got := j.load(t)
			db, err := store.OpenSnapshot(ctx, l.dbPath)
			must(t, err)
			var cleared bool
			must(t, db.SQL().QueryRowContext(ctx, `SELECT token_hash IS NULL FROM metrics_access WHERE id=1`).Scan(&cleared))
			must(t, db.Close())
			revoked := auditCount(t, ctx, l.dbPath, "metrics.token_revoked")
			markers := auditCount(t, ctx, l.dbPath, "update.rollback_restored")
			writes := auditCount(t, ctx, l.dbPath, "candidate.wrote")
			wantRevoked := 0
			if tc.backup {
				wantRevoked = 1
			}
			if !cleared || revoked != wantRevoked || markers != 1 || writes != 0 {
				t.Fatalf("cleared=%t revoked=%d markers=%d candidate=%d", cleared, revoked, markers, writes)
			}
			if h.restoreErr != nil || got.State != updates.Failed || got.Phase != "" || got.Cause != "update_readiness_failed" || j.held || j.stopped || j.link != s.Installed || !j.restored {
				t.Fatalf("proof=%v state=%s cause=%s failed=%s held=%t stopped=%t cleared=%t revoked=%d markers=%d candidate=%d", h.restoreErr, got.State, got.Cause, got.Failed, j.held, j.stopped, cleared, revoked, markers, writes)
			}
			must(t, runAction(ctx, l.clk, l.cfg, l.tx, l.dir, l.key, &helperResult{}))
			if _, gen := workDirectory(l.dir); gen != 0 {
				t.Fatalf("retry created generation %d", gen)
			}
			// Even an otherwise identical revocation after the marker must
			// invalidate proof. No unrelated audit row can mask this check.
			db, err = store.Open(ctx, l.dbPath)
			must(t, err)
			must(t, setTestMetrics(ctx, db, true))
			must(t, setTestMetrics(ctx, db, false))
			must(t, audit.New(db, l.clk).Append(ctx, audit.Event{Actor: "system:update", Action: "metrics.token_revoked", ObjectType: "system", ObjectID: "metrics"}))
			must(t, db.Close())
			rec, have, err := readReceipt(l.dir)
			must(t, err)
			member := combinedMember(l.cfg, l.tx, l.dir, l.archive, l.key)
			facts, err := inspectFile(ctx, l.clk, l.tx.Version, member)
			must(t, err)
			if !have || !facts.ArchiveOK || facts.Class != "new" || proveFile(ctx, member, rec) == nil {
				t.Fatalf("later metrics write did not invalidate proof: %+v", facts)
			}
		})
	}
}
