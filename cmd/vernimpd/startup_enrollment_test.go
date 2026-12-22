package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/logging"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type enrollmentCase struct {
	name     string
	split    bool
	second   bool
	unrouted bool
}

func TestServeEnrollment(t *testing.T) {
	for _, tc := range []enrollmentCase{
		{name: "combined"},
		{name: "split", split: true},
		{name: "second", split: true, second: true},
		{name: "unrouted", split: true, second: true, unrouted: true},
		// A fallback to the default cell would find the profile and issue a nonce.
		{name: "unrouted-default", split: true, unrouted: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			write(t, path, []byte(`{"listen":"127.0.0.1:0","allowed_hosts":["127.0.0.1"],"public_url":"https://127.0.0.1","database":"state/platform.db","kek_file":"etc/kek"}`))
			if err := runInit(t.Context(), []string{"-config", path}, io.Discard, io.Discard); err != nil {
				t.Fatal(err)
			}
			cfg, err := app.LoadConfig(path)
			if err != nil {
				t.Fatal(err)
			}
			roots := readConsoleLeaf(t, cfg.Database)
			opt := options(logging.New(io.Discard, slog.LevelInfo))
			opt.Split = tc.split
			prepareEnrollmentProfile(t, &cfg, opt, tc)

			ctx, cancel := context.WithCancel(t.Context())
			ready := make(chan net.Addr, 1)
			done := make(chan error, 1)
			go func() {
				_, err := serve(ctx, cfg, opt, func(a net.Addr) { ready <- a }, net.Listen)
				done <- err
			}()
			var address string
			select {
			case addr := <-ready:
				address = addr.String()
			case err := <-done:
				cancel()
				t.Fatalf("serve stopped before listening: %v", err)
			}
			defer func() {
				cancel()
				if err := <-done; err != nil {
					t.Errorf("serve: %v", err)
				}
			}()
			client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
				TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, DisableKeepAlives: true,
			}}
			nonce := func() *http.Response {
				t.Helper()
				resp, err := client.Head("https://" + address + "/acme/fixture/new-nonce")
				if err != nil {
					t.Fatal(err)
				}
				_ = resp.Body.Close()
				return resp
			}
			resp := nonce()
			if tc.unrouted {
				// The start published the missing route. Without it the
				// address must lead nowhere, although the profile exists.
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("the start did not publish the route of an existing profile (HTTP %d)", resp.StatusCode)
				}
				withdrawEnrollmentRoute(t, cfg)
				resp = nonce()
				if resp.StatusCode != http.StatusNotFound {
					t.Errorf("unregistered profile route returned HTTP %d, want 404", resp.StatusCode)
				}
				for _, header := range []string{"Replay-Nonce", "Link"} {
					if len(resp.Header.Values(header)) != 0 {
						t.Errorf("unregistered profile route returned a %s header", header)
					}
				}
				return
			}
			if resp.StatusCode != http.StatusOK || resp.Header.Get("Replay-Nonce") == "" {
				t.Fatalf("enrollment did not issue a nonce (HTTP %d)", resp.StatusCode)
			}
		})
	}
}

func withdrawEnrollmentRoute(t *testing.T, cfg app.Config) {
	t.Helper()
	db, err := store.OpenExisting(t.Context(), filepath.Join(filepath.Dir(cfg.Database), "platform.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	digest := sha256.Sum256([]byte("fixture"))
	res, err := db.SQL().ExecContext(t.Context(), `DELETE FROM tenant_routes WHERE kind='acme_profile' AND digest=?`, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		t.Fatalf("withdrew %d routes: %v", n, err)
	}
}

// In split mode only the tenant owns the profile. Unrouted cases omit its platform route.
func prepareEnrollmentProfile(t *testing.T, cfg *app.Config, opt app.Options, tc enrollmentCase) {
	t.Helper()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx := t.Context()
	root, err := store.OpenExisting(ctx, cfg.Database)
	check(err)
	defer func() { check(root.Close()) }()
	cell := root
	if opt.Split {
		installation, _, err := store.GetInstance(ctx, root.SQL())
		check(err)
		schema, err := store.LatestSchemaVersion()
		check(err)
		id := store.NewID("tenant")
		combined := store.DatabaseRole{Role: "combined"}
		preparing := store.DatabaseRole{Role: "platform", Preparing: true}
		check(store.SetDatabaseRole(ctx, root.SQL(), combined, preparing))
		v, err := vault.Load(cfg.KEKFile, 1)
		check(err)
		defer v.Zero()
		keys := &keystore.Keystore{Vault: v, Clock: opt.Clock}
		cfg.Database = filepath.Join(filepath.Dir(cfg.Database), "cell.db")
		create := func(id, name, path string, primary bool) *store.DB {
			t.Helper()
			check(store.CreateTenant(ctx, root.SQL(), store.Tenant{ID: id, Name: name, Default: primary, SchemaVersion: schema, Created: opt.Clock.Now()}))
			check(keys.CreateTenantKey(ctx, root, id))
			ring, err := keys.LoadTenantVault(ctx, root, id)
			check(err)
			defer ring.Zero()
			db, err := store.Open(ctx, path)
			check(err)
			ok := false
			defer func() {
				if !ok {
					check(db.Close())
				}
			}()
			check(store.SetDatabaseRole(ctx, db.SQL(), combined, store.DatabaseRole{Role: "tenant", TenantID: id, PlatformInstanceID: installation}))
			check(store.CreateInstance(ctx, db.SQL(), store.NewID("inst"), opt.Clock.Now()))
			check((&keystore.Keystore{Vault: ring, Clock: opt.Clock}).CheckKEK(ctx, db))
			ok = true
			return db
		}
		cell = create(id, "Default", cfg.Database, true)
		if tc.second {
			check(cell.Close())
			id = store.NewID("tenant")
			dir := filepath.Join(filepath.Dir(cfg.Database), "tenants", id, "1")
			check(os.MkdirAll(dir, 0700))
			cell = create(id, "Second", filepath.Join(dir, "cell.db"), false)
		}
		defer func() { check(cell.Close()) }()
		if !tc.unrouted {
			check(store.CreateTenantRoute(ctx, root.SQL(), store.TenantRoute{Kind: "acme_profile", TenantID: id, Digest: sha256.Sum256([]byte("fixture")), Created: opt.Clock.Now()}))
		}
		check(store.SetDatabaseRole(ctx, root.SQL(), preparing, store.DatabaseRole{Role: "platform"}))
	}
	_, err = cell.SQL().ExecContext(ctx, `INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms,source)
		VALUES('root','Root','','staging',1,'vernimp');
		INSERT INTO issuing_ca_profiles VALUES('root','root','{}');
		INSERT INTO acmes_profiles(id,name,ca_id,environment,policy,created_by) VALUES('fixture','Fixture','root','staging','{}','fixture');`)
	check(err)
}
