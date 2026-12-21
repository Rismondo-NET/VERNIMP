package app

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestPrepareTenantSource(t *testing.T) {
	t.Parallel()
	password := store.NewID("test")
	seed := prepareRegisterSite(t, password)
	for _, mode := range []string{"first", "existing", "manual", "cancel", "wrong", "notempty", "wronguser", "active", "wrongprofile", "untrusted"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var s *site
			pass := password
			used := mode == "existing" || mode == "manual" || mode == "untrusted"
			switch mode {
			case "existing":
				s, pass = usedLocalSite(t)
			case "manual", "untrusted":
				var in manualInput
				s, in, _ = manualSite(t)
				pass = in.Password
			default:
				s = seed.copySite(t)
			}
			cfg := s.cfg
			username := "admin"
			cold := coldTestDir(t)
			switch mode {
			case "cancel":
				cancel()
			case "wrong":
				pass = store.NewID("wrong")
			case "notempty":
				splitCheck(t, os.WriteFile(filepath.Join(cold, "existing"), nil, 0600))
			case "active":
				a := s.open()
				defer func() { splitCheck(t, a.Close()) }()
			case "wronguser":
				username = "other"
			case "wrongprofile":
				used = true
			case "untrusted":
				cfg.IssuingCAAnchors.Staging = nil
			}
			before, err := os.ReadFile(cfg.Database)
			splitCheck(t, err)
			anchor, err := os.ReadFile(cfg.Database + ".audit-anchor")
			splitCheck(t, err)
			pw := vault.SecretString(pass)
			inst, admin, token, err := PrepareTenantSource(ctx, cfg, s.clk, cold, username, used, pw)
			defer token.Zero()
			if !pw.IsZero() {
				t.Fatal("retained password")
			}
			if mode != "first" && mode != "existing" && mode != "manual" {
				if err != tenancy.ErrUnavailable || inst != "" || admin != "" || !token.IsZero() {
					t.Fatal("unexpected session")
				}
				if _, err := os.Lstat(filepath.Join(cold, "database")); !os.IsNotExist(err) {
					t.Fatal("unexpected copy")
				}
				if mode == "wrong" {
					db, e := store.OpenReadOnly(ctx, cfg.Database)
					splitCheck(t, e)
					defer db.Close()
					var denied bool
					splitCheck(t, db.SQL().QueryRowContext(ctx, "SELECT count(*)=1 FROM audit_log WHERE action='session.sign_in' AND outcome='denied'").Scan(&denied))
					if !denied {
						t.Fatal("missing denial")
					}
				} else {
					now, e := os.ReadFile(cfg.Database)
					splitCheck(t, e)
					head, e := os.ReadFile(cfg.Database + ".audit-anchor")
					splitCheck(t, e)
					if !bytes.Equal(before, now) || !bytes.Equal(anchor, head) {
						t.Fatal("refusal changed the database or external audit anchor")
					}
				}
				return
			}
			splitCheck(t, err)
			r := splitLocalReview{database: cfg.Database, keyFile: cfg.KEKFile, installation: inst, version: "0.1.37", admin: admin, name: "Default", usedLocal: used, clock: s.clk, anchors: cfg.IssuingCAAnchors}
			called := false
			splitCheck(t, r.review(ctx, string(token.Reveal()), s.clk.Now().Add(time.Minute), func(plan splitrecovery.Plan) error {
				if plan.AdminID != admin || plan.InstallationID != inst || called {
					t.Fatal("wrong preview")
				}
				called = true
				return nil
			}))
			if !called {
				t.Fatal("no preview")
			}
			second := vault.SecretString(pass)
			_, _, extra, e := PrepareTenantSource(ctx, cfg, s.clk, coldTestDir(t), username, used, second)
			defer extra.Zero()
			if e != tenancy.ErrUnavailable || !extra.IsZero() {
				t.Fatal("second sign in")
			}
		})
	}
}
