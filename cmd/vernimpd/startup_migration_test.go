package main

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/logging"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

func TestServeMigrationBeforeListen(t *testing.T) {
	stop := errors.New("test listener refused bind")
	combined := store.DatabaseRole{Role: "combined"}
	tenant := store.DatabaseRole{Role: "tenant", TenantID: store.NewID("tenant"), PlatformInstanceID: store.NewID("inst")}
	for _, tc := range []struct {
		name       string
		role       store.DatabaseRole
		phase      string
		wal        bool
		wantErr    error
		wantListen int
	}{
		{"combined", combined, "", false, stop, 1},
		{"combined with open attempt", combined, "admitted", false, tenancy.ErrUnavailable, 0},
		{"combined with aborted attempt", combined, "aborted", false, tenancy.ErrUnavailable, 0},
		{"combined with completed attempt", combined, "completed", false, tenancy.ErrUnavailable, 0},
		{"combined with missing register", combined, "missing", false, tenancy.ErrUnavailable, 0},
		{"combined with WAL-only attempt", combined, "admitted", true, tenancy.ErrUnavailable, 0},
		// Keep the register empty so it cannot mask a missing role check.
		{"original now tenant", tenant, "", false, tenancy.ErrUnavailable, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			path := filepath.Join(t.TempDir(), "config.json")
			write(t, path, []byte(`{"listen":"127.0.0.1:0","allowed_hosts":["127.0.0.1"],"database":"state/vernimp.db","kek_file":"etc/kek"}`))
			if err := runInit(ctx, []string{"-config", path}, io.Discard, io.Discard); err != nil {
				t.Fatal(err)
			}
			cfg, err := app.LoadConfig(path)
			if err != nil {
				t.Fatal(err)
			}
			opt := options(logging.New(io.Discard, slog.LevelInfo))
			var clean []byte
			if tc.wal {
				// Keep an idle connection so closing the fixture writer cannot
				// checkpoint the new order into the original file.
				hold, err := store.OpenExisting(ctx, cfg.Database)
				if err != nil {
					t.Fatal(err)
				}
				defer func() {
					if err := hold.Close(); err != nil {
						t.Error(err)
					}
				}()
				clean = migrationStartFiles(t, cfg.Database, false)["database"]
			}
			prepareMigrationStart(t, cfg.Database, tc.role, tc.phase)
			before := migrationStartFiles(t, cfg.Database, tc.wal)
			if tc.wal && !bytes.Equal(clean, before["database"]) {
				t.Fatal("fixture order reached the main file")
			}

			var listens, ready int
			bind := func(network, address string) (net.Listener, error) {
				listens++
				if network != "tcp" || address != cfg.Listen {
					t.Error("unexpected listener endpoint")
				}
				return nil, stop
			}
			reload, err := serve(ctx, cfg, opt, func(net.Addr) { ready++ }, bind)
			if !errors.Is(err, tc.wantErr) || reload || listens != tc.wantListen || ready != 0 {
				t.Errorf("serve: err=%v reload=%t listen=%d ready=%d; want %v, false, %d, 0", err, reload, listens, ready, tc.wantErr, tc.wantListen)
			}
			after := migrationStartFiles(t, cfg.Database, tc.wal)
			for name, data := range before {
				if !bytes.Equal(data, after[name]) {
					t.Errorf("serve changed %s bytes", name)
				}
			}
		})
	}
}

func prepareMigrationStart(t *testing.T, path string, want store.DatabaseRole, phase string) {
	t.Helper()
	ctx := t.Context()
	db, err := store.OpenExisting(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	}()
	wantAttempts := 0
	if phase == "missing" {
		if _, err := db.SQL().ExecContext(ctx, `DROP TABLE split_attempts`); err != nil {
			t.Fatal(err)
		}
		if v, err := store.SchemaVersion(ctx, db.SQL()); err != nil || v < 103 {
			t.Fatal("fixture lost current migration history")
		}
		return
	}
	if phase != "" {
		wantAttempts = 1
		revision := 0
		if phase != "admitted" {
			revision = 1
		}
		id, created, err := store.GetInstance(ctx, db.SQL())
		if err != nil {
			t.Fatal(err)
		}
		// Ordinary startup must refuse any register entry. The opaque bytes
		// are placeholders, not an authenticated order or a recovery proof.
		approval, at := store.NewID("apv"), store.Ms(created)
		if _, err := db.SQL().ExecContext(ctx, `INSERT INTO approvals
			(id,kind,state,created_by,created_ms,expires_ms,used_ms,used_by)
			VALUES (?,'single_use','used','fixture',?,?,?,'fixture')`, approval, at, at+1, at); err != nil {
			t.Fatal(err)
		}
		if _, err := db.SQL().ExecContext(ctx, `INSERT INTO split_attempts
			(attempt_id,installation_id,approval_id,order_body,order_tag,phase,phase_tag,admitted_ms,changed_ms,revision)
			VALUES (?,?,?,zeroblob(1),zeroblob(32),?,zeroblob(32),?,?,?)`, store.NewID("split"), id, approval, phase, at, at, revision); err != nil {
			t.Fatal(err)
		}
	}
	if want.Role == "tenant" {
		if err := store.SetDatabaseRole(ctx, db.SQL(), store.DatabaseRole{Role: "combined"}, want); err != nil {
			t.Fatal(err)
		}
	}
	role, err := store.GetDatabaseRole(ctx, db.SQL())
	if err != nil || role != want {
		t.Fatalf("unexpected fixture database role: %v", err)
	}
	var attempts int
	if err := db.SQL().QueryRowContext(ctx, `SELECT count(*) FROM split_attempts`).Scan(&attempts); err != nil || attempts != wantAttempts {
		t.Fatalf("fixture attempts=%d, want %d: %v", attempts, wantAttempts, err)
	}
}

func migrationStartFiles(t *testing.T, path string, wal bool) map[string][]byte {
	t.Helper()
	// A read-only open may create an empty WAL. Never compare just the
	// main files if there could still be committed frames outside them.
	paths := map[string]string{"database": path, "audit anchor": path + ".audit-anchor"}
	if wal {
		paths["WAL"] = path + "-wal"
	} else if st, err := os.Stat(path + "-wal"); !os.IsNotExist(err) && (err != nil || st.Size() != 0) {
		t.Fatalf("expected no outstanding WAL data: %v", err)
	}
	files := make(map[string][]byte)
	for name, file := range paths {
		data, err := os.ReadFile(file)
		if err != nil || len(data) == 0 {
			t.Fatalf("missing or empty %s: %v", name, err)
		}
		files[name] = data
	}
	return files
}
