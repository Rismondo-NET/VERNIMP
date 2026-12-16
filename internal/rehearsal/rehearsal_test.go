package rehearsal

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestColdRestoreRehearsal(t *testing.T) {
	for _, scenario := range []string{"success", "bad archive", "cancel during restore", "cancel after publication", "missing anchor"} {
		t.Run(scenario, func(t *testing.T) {
			root := t.TempDir()
			for _, name := range []string{"TMP", "TEMP", "TMPDIR"} {
				t.Setenv(name, root)
			}
			// A neighbouring installation must never be treated as input or removed.
			neighbour := filepath.Join(root, "vernimp.db")
			if err := os.WriteFile(neighbour, []byte("untouched"), 0o600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			clk := clock.NewFake(time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC))
			var key []byte
			var calls int
			result := run(ctx, clk, "test", func(ctx context.Context, opt backup.RestoreOptions) (backup.Manifest, error) {
				calls++
				scratch := filepath.Dir(opt.KEKFile)
				if opt.AllowUnauthenticated || opt.Own != nil || filepath.Dir(scratch) != root ||
					opt.Database != filepath.Join(scratch, "replacement", "data.db") || filepath.Dir(opt.From) != filepath.Join(scratch, "archives") {
					t.Fatal("restore escaped the isolated offline workflow")
				}
				var err error
				key, err = os.ReadFile(opt.KEKFile)
				if err != nil {
					t.Fatal(err)
				}
				if scenario == "bad archive" {
					if err := os.Truncate(opt.From, 64); err != nil {
						t.Fatal(err)
					}
				}
				if scenario == "cancel during restore" {
					opt.Progress = func(string) { cancel() }
				}
				clk.Advance(3 * time.Second)
				m, err := backup.Restore(ctx, opt)
				switch scenario {
				case "bad archive", "cancel during restore":
					if err == nil || (scenario == "bad archive" && cause.Of(err).Code != "backup_archive_invalid") {
						t.Fatal("unusable or interrupted restore was not refused")
					}
					for _, path := range []string{opt.Database, opt.Database + ".audit-anchor"} {
						if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
							t.Fatal("aborted restore published replacement state")
						}
					}
				default:
					if err != nil {
						t.Fatal(err)
					}
					db, err := store.OpenSnapshot(ctx, opt.Database)
					if err != nil {
						t.Fatal(err)
					}
					held, err := backup.Quarantined(ctx, db.SQL())
					if errors.Join(err, db.Close()) != nil || !held {
						t.Fatal("published outside quarantine")
					}
					if scenario == "cancel after publication" {
						cancel()
					}
					if scenario == "missing anchor" {
						if err := os.Rename(opt.Database+".audit-anchor", opt.Database+".withheld"); err != nil {
							t.Fatal(err)
						}
					}
				}
				return m, err
			})
			if calls != 1 || !result.SyntheticOnly || result.Command != "vernimpd rehearse-restore" ||
				!slices.Equal(result.MissingEvidence, []string{
					"named_approvals", "work_drained", "source_fenced", "final_off_host_archive", "original_key_and_version",
					"replacement_identity_and_audit", "external_outcomes_and_revocations", "recovery_point_and_downtime",
				}) ||
				result.SnapshotAt == nil || !result.SnapshotAt.Add(3*time.Second).Equal(clk.Now()) || result.ElapsedMillis != 3000 {
				t.Fatalf("unexpected rehearsal report: %+v", result)
			}
			checks := []string{"authenticated_backup", "damaged_archive_refused"}
			outcome, stage := "failed", "restore"
			switch scenario {
			case "success":
				outcome, stage = "passed", "complete"
				checks = append(checks, "identity_and_audit_fork", "credential_readable", "quarantine_active",
					"consumer_paused", "approval_revoked", "queued_work_detached", "quarantine_after_reopen")
			case "cancel during restore", "cancel after publication":
				outcome = "cancelled"
			case "missing anchor":
				stage = "inspect"
			}
			if result.Outcome != outcome || result.Stage != stage || !slices.Equal(checks, result.Checks) ||
				(result.RestoreMillis != nil) != (stage != "restore") || result.RestoreMillis != nil && *result.RestoreMillis != 3000 {
				t.Fatalf("incorrect evidence: %+v", result)
			}
			raw, err := json.Marshal(result)
			if err != nil || bytes.Contains(raw, []byte(hex.EncodeToString(key))) || bytes.Contains(raw, []byte(filepath.Base(root))) ||
				bytes.Contains(raw, []byte("inst_")) || bytes.Contains(raw, []byte(".vbackup")) {
				t.Fatal("unsafe report")
			}
			clear(key)
			entries, err := os.ReadDir(root)
			if err != nil || len(entries) != 1 || entries[0].Name() != "vernimp.db" {
				t.Fatal("unexpected temporary files")
			}
			if got, err := os.ReadFile(neighbour); err != nil || string(got) != "untouched" {
				t.Fatal("neighbour changed")
			}
		})
	}
}
