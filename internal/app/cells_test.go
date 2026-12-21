package app

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func splitCheck(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func splitSite(t *testing.T, n int) (*site, Options) {
	t.Helper()
	return splitSiteWithDefault(t, n, "cell-000")
}

func splitSiteWithDefault(t *testing.T, n int, defaultID string) (*site, Options) {
	t.Helper()
	ctx := t.Context()
	s := newInitializedSite(t)
	base := filepath.Dir(s.cfg.Database)
	path := filepath.Join(base, "platform.db")
	splitCheck(t, os.Rename(s.cfg.Database, path))
	splitCheck(t, os.Rename(s.cfg.Database+".audit-anchor", path+".audit-anchor"))
	p, err := store.OpenExisting(ctx, path)
	splitCheck(t, err)
	defer func() { splitCheck(t, p.Close()) }()
	v, err := vault.Load(s.cfg.KEKFile, 1)
	splitCheck(t, err)
	defer v.Zero()
	k := &keystore.Keystore{Vault: v, Clock: s.clk}
	instance, _, err := store.GetInstance(ctx, p.SQL())
	splitCheck(t, err)
	schema, err := store.LatestSchemaVersion()
	splitCheck(t, err)
	combined := store.DatabaseRole{Role: "combined"}
	prepare := store.DatabaseRole{Role: "platform", Preparing: true}
	splitCheck(t, store.SetDatabaseRole(ctx, p.SQL(), combined, prepare))
	for i := range n {
		id := fmt.Sprintf("cell-%03d", i)
		if i == 0 {
			id = defaultID
		}
		splitCheck(t, store.CreateTenant(ctx, p.SQL(), store.Tenant{ID: id, Name: id, Default: i == 0, SchemaVersion: schema, Created: s.clk.Now()}))
		splitCheck(t, k.CreateTenantKey(ctx, p, id))
		ring, err := k.LoadTenantVault(ctx, p, id)
		splitCheck(t, err)
		name := s.cfg.Database
		if i > 0 {
			name = filepath.Join(base, "tenants", id, "1", "cell.db")
			splitCheck(t, os.MkdirAll(filepath.Dir(name), 0700))
		}
		dbfixture.Seed(t, name)
		cell, err := store.OpenExisting(ctx, name)
		splitCheck(t, err)
		splitCheck(t, store.SetDatabaseRole(ctx, cell.SQL(), combined, store.DatabaseRole{Role: "tenant", TenantID: id, PlatformInstanceID: instance}))
		if i == 0 && defaultID != "cell-000" {
			splitCheck(t, store.CreateInstance(ctx, cell.SQL(), store.NewID("inst"), s.clk.Now()))
		}
		splitCheck(t, (&keystore.Keystore{Vault: ring, Clock: s.clk}).CheckKEK(ctx, cell))
		splitCheck(t, cell.Close())
		ring.Zero()
	}
	splitCheck(t, store.SetDatabaseRole(ctx, p.SQL(), prepare, store.DatabaseRole{Role: "platform"}))
	opt := constructionOptions(s)
	opt.Split = true
	return s, opt
}

func TestAnchorLogDetail(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"combined", "platform", "cell"} {
		t.Run(mode, func(t *testing.T) {
			s := newSeededSite(t)
			db, err := store.OpenExisting(t.Context(), s.cfg.Database)
			splitCheck(t, err)
			a := &App{Cell: &tenancy.Cell{Audit: audit.New(db, s.clk)}, Log: logging2(s)}
			splitCheck(t, db.Close()) // Head fails before touching an anchor file.
			switch mode {
			case "platform":
				a.splitCells = []*App{}
			case "cell":
				a.sharedBudget = &a.budget
			}

			a.anchorFirstRow(t.Context())
			a.anchorPass(t.Context())
			got := s.logs.String()
			for _, msg := range []string{"storing the first audit head failed", "storing the audit head failed"} {
				if !strings.Contains(got, msg) {
					t.Errorf("missing log message %q", msg)
				}
			}
			if mode == "combined" {
				if strings.Count(got, `"error":"sql: database is closed"`) != 2 {
					t.Error("expected both anchor failures to include the database error")
				}
			} else if strings.Contains(got, `"error":`) || strings.Contains(got, "database is closed") {
				t.Error("split log exposed anchor failure detail")
			}
		})
	}
}

func TestSplitLifecycle(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, opt := splitSite(t, 2)
	if a, err := New(ctx, s.cfg, constructionOptions(s)); err == nil {
		_ = a.Close()
		t.Fatal("opened tenant as combined")
	}
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	if len(a.splitCells) != 2 {
		t.Fatalf("opened %d cells", len(a.splitCells))
	}
	x, y := a.splitCells[0], a.splitCells[1]
	if x.sharedBudget != &a.budget || y.sharedBudget != &a.budget || x.Engine == y.Engine || x.DB == y.DB || x.Keys.Vault == y.Keys.Vault || x.Audit == y.Audit || x.Service == y.Service || x.Issuer == y.Issuer || x.Log == y.Log {
		t.Fatal("incorrect resource sharing")
	}
	if !x.Default || y.Default || !y.Issuer.Resolver.PublicOnly || y.Service.Discovery.TenantNetworks != y.Service.Environments.TenantNetworks || y.Service.Heartbeat.TenantNetworks != y.Service.Environments.TenantNetworks {
		t.Fatal("network wiring")
	}
	for _, id := range []string{"", "unknown", "combined"} {
		if a.API.SessionCell(ctx, id) != nil {
			t.Fatal("unexpected fallback")
		}
	}
	if _, err := tenancy.NewSplitRegistry(a.Platform, x.Cell, x.Cell); !errors.Is(err, tenancy.ErrUnavailable) {
		t.Fatal("duplicate accepted")
	}
	scope := y.Service.Environments.TenantNetworks
	y.Service.Environments.TenantNetworks = nil
	if _, err := tenancy.NewSplitRegistry(a.Platform, y.Cell); !errors.Is(err, tenancy.ErrUnavailable) {
		t.Fatal("missing scope accepted")
	}
	y.Service.Environments.TenantNetworks = scope
	splitCheck(t, x.Deployer.ClaimDevice(ctx, "test-device", "synthetic-device"))
	for range 2 {
		if err := y.Deployer.ClaimDevice(ctx, "test-device", "synthetic-device"); !errors.Is(err, tenancy.ErrUnavailable) {
			t.Fatal("duplicate claim was not refused generically")
		}
	}
	for _, db := range []*store.DB{a.Platform.DB, x.DB, y.DB} {
		alerts, err := store.ListAlerts(ctx, db.SQL())
		splitCheck(t, err)
		count := 0
		for _, alert := range alerts {
			if alert.Condition != store.ConditionDeviceClaimed {
				continue
			}
			count++
			if db != a.Platform.DB || alert.ObjectID != string(y.ID) || alert.Occurrences != 2 || alert.State != "open" ||
				!strings.Contains(alert.Message, string(x.ID)) || !strings.Contains(alert.Message, string(y.ID)) || strings.Contains(alert.Message, "synthetic-device") {
				t.Fatal("incorrect claim alert content or destination")
			}
		}
		if db == a.Platform.DB && count != 1 {
			t.Fatal("expected one platform claim alert")
		}
	}
	splitCheck(t, store.ChangeTenantState(ctx, a.Platform.DB.SQL(), string(y.ID), "active", "suspended", s.clk.Now()))
	if a.API.SessionCell(ctx, string(y.ID)) != nil || a.API.SessionCell(ctx, string(x.ID)) != x.API {
		t.Fatal("suspension did not isolate one cell")
	}
	if ok, err := y.Engine.CanRun(ctx); err != nil || ok {
		t.Fatal("suspended engine admitted work")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	splitCheck(t, err)
	defer l.Close()
	run, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	ready := &splitListener{Listener: l, started: make(chan struct{})}
	go func() { done <- a.Run(run, ready) }()
	select {
	case err := <-done:
		t.Fatalf("listener exited before accepting: %v", err)
	case <-ready.started:
	}
	cancel()
	splitCheck(t, <-done)
}

type splitListener struct {
	net.Listener
	started chan struct{}
}

func (l *splitListener) Accept() (net.Conn, error) {
	select {
	case <-l.started:
	default:
		close(l.started)
	}
	return l.Listener.Accept()
}

func TestSplitDefaultGeneration(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, opt := splitSite(t, 1)
	base := filepath.Dir(s.cfg.Database)
	const id = "cell-000"
	path := filepath.Join(base, "tenants", id, "2", "cell.db")
	splitCheck(t, os.MkdirAll(filepath.Dir(path), 0o700))
	splitCheck(t, os.Rename(s.cfg.Database, path))
	p, err := store.OpenExisting(ctx, filepath.Join(base, "platform.db"))
	splitCheck(t, err)
	row, err := store.GetTenant(ctx, p.SQL(), id)
	splitCheck(t, err)
	splitCheck(t, p.Tx(ctx, func(tx *sql.Tx) error {
		return store.PublishTenantGeneration(ctx, tx, id, 1, 2, row.SchemaVersion)
	}))
	splitCheck(t, p.Close())
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	if len(a.splitCells) != 1 || !a.splitCells[0].Default || a.splitCells[0].Generation != 2 || a.splitCells[0].Config.Database != path || a.API.SessionCell(ctx, id) == nil {
		t.Fatal("server did not admit the published default generation")
	}
}

func TestSplitRetiredCell(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, opt := splitSite(t, 2)
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	const id = "cell-001"
	if a.API.SessionCell(ctx, id) == nil {
		t.Fatal("active fixture not routed")
	}
	q, now := a.Platform.DB.SQL(), s.clk.Now()
	splitCheck(t, store.ChangeTenantState(ctx, q, id, "active", "suspended", now))
	splitCheck(t, store.ChangeTenantState(ctx, q, id, "suspended", "deleting", now))
	if a.API.SessionCell(ctx, id) != nil {
		t.Fatal("deleting cell still routed")
	}
	splitCheck(t, a.Platform.DB.Tx(ctx, func(tx *sql.Tx) error {
		return store.TombstoneTenant(ctx, tx, id, now.Add(31*24*time.Hour))
	}))
	if a.API.SessionCell(ctx, id) != nil || a.API.SessionCell(ctx, "cell-000") == nil {
		t.Fatal("retired cell or sibling routed incorrectly")
	}
}

func TestSplitQuarantine(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, opt := splitSite(t, 5)
	path := func(id string) string {
		return filepath.Join(filepath.Dir(s.cfg.Database), "tenants", id, "1", "cell.db")
	}
	splitCheck(t, os.Rename(path("cell-001"), path("cell-001")+".held"))
	splitCheck(t, os.WriteFile(path("cell-002")+".audit-anchor", []byte("1 invalid 0\n"), 0600))
	db, err := store.OpenExisting(ctx, path("cell-003"))
	splitCheck(t, err)
	_, err = db.SQL().ExecContext(ctx, `UPDATE database_role SET platform_instance_id='other'`)
	splitCheck(t, err)
	splitCheck(t, db.Close())
	db, err = store.OpenExisting(ctx, path("cell-004"))
	splitCheck(t, err)
	_, err = db.SQL().ExecContext(ctx, `UPDATE secrets SET ciphertext=zeroblob(length(ciphertext)) WHERE purpose=?`, keystore.PurposeKEKCheck)
	splitCheck(t, err)
	splitCheck(t, db.Close())
	for pass := range 3 {
		if pass == 2 {
			splitCheck(t, os.Rename(path("cell-001")+".held", path("cell-001")))
		}
		a, err := New(ctx, s.cfg, opt)
		splitCheck(t, err)
		func() {
			defer func() { splitCheck(t, a.Close()) }()
			if a.API.SessionCell(ctx, "cell-000") == nil || (a.API.SessionCell(ctx, "cell-001") != nil) != (pass == 2) || a.API.SessionCell(ctx, "cell-002") != nil || a.API.SessionCell(ctx, "cell-003") != nil {
				t.Fatal("wrong published set")
			}
			alerts, err := store.ListAlerts(ctx, a.Platform.DB.SQL())
			splitCheck(t, err)
			count := 0
			for _, alert := range alerts {
				if alert.Condition == cellUnavailable && alert.State == "open" {
					count++
				}
			}
			if count != 4-pass/2 || a.API.SessionCell(ctx, "cell-004") != nil {
				t.Fatalf("pass %d: %d quarantine alerts", pass, count)
			}
			if strings.Contains(s.logs.String(), s.dir) {
				t.Fatal("logged file location")
			}
		}()
	}
}

func TestSplitHundredCells(t *testing.T) {
	s, opt := splitSite(t, 100)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	g := runtime.NumGoroutine()
	clk := clock.Real()
	start := clk.Now()
	a, err := New(t.Context(), s.cfg, opt)
	elapsed := clk.Now().Sub(start)
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	if len(a.splitCells) != 100 {
		t.Fatalf("opened %d of 100", len(a.splitCells))
	}
	runtime.ReadMemStats(&after)
	t.Logf("%s/%s GOMAXPROCS=%d open=100 elapsed=%s goroutines=%d->%d heapAllocBytes=%d->%d sysBytes=%d->%d", runtime.GOOS, runtime.GOARCH, runtime.GOMAXPROCS(0), elapsed, g, runtime.NumGoroutine(), before.HeapAlloc, after.HeapAlloc, before.Sys, after.Sys)
}
