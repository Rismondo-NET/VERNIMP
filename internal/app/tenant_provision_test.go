package app

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

func provisionRow(t *testing.T, s *site) store.Tenant {
	t.Helper()
	version, err := store.LatestSchemaVersion()
	splitCheck(t, err)
	return store.Tenant{ID: store.NewID("tenant"), Name: "Synthetic tenant", Created: s.clk.Now(), SchemaVersion: version}
}

func TestPrepareTenantRestart(t *testing.T) {
	t.Parallel()
	s, opt := splitSite(t, 1)
	ctx := audit.WithActingTeam(t.Context(), "sibling-team")
	row := provisionRow(t, s)
	var platform string
	func() {
		a, err := New(ctx, s.cfg, opt)
		splitCheck(t, err)
		defer func() { splitCheck(t, a.Close()) }()
		platform = a.InstanceID(ctx)
		sibling := a.splitCells[0]
		splitCheck(t, store.CreateTeam(ctx, sibling.DB.SQL(), store.Team{ID: "sibling-team", Name: "Sibling"}))
		_, err = sibling.DB.SQL().ExecContext(ctx, `UPDATE access_policy SET requests_disabled=1`)
		splitCheck(t, err)
		splitCheck(t, a.Platform.DB.Tx(ctx, func(tx *sql.Tx) error {
			if err := store.CreateTenant(ctx, tx, row); err != nil {
				return err
			}
			if err := a.prepareTenant(ctx, tx, row); err != nil {
				return err
			}
			if a.API.SessionCell(ctx, row.ID) != nil || len(a.splitCells) != 1 {
				return errors.New("cell published inside transaction")
			}
			return a.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "tenant.created", ObjectType: "tenant", ObjectID: row.ID,
				Detail: map[string]any{"correlationId": row.ID}})
		}))
		if len(a.splitCells) != 1 || a.API.SessionCell(ctx, row.ID) != nil {
			t.Fatal("published without restart")
		}
	}()

	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	if len(a.splitCells) != 2 || a.API.SessionCell(ctx, row.ID) == nil || a.API.SessionCell(ctx, "cell-000") == nil {
		t.Fatal("restart did not admit both cells")
	}
	cell, sibling := a.splitCells[1], a.splitCells[0]
	q := cell.DB.SQL()
	wantPath := filepath.Join(filepath.Dir(s.cfg.Database), "tenants", row.ID, "1", "cell.db")
	if string(cell.ID) != row.ID || cell.Config.Database != wantPath || cell.Default || cell.Generation != 1 || !cell.Issuer.Resolver.PublicOnly {
		t.Fatal("wrong generation, location or scope")
	}
	role, err := store.GetDatabaseRole(ctx, q)
	splitCheck(t, err)
	if role != (store.DatabaseRole{Role: "tenant", TenantID: row.ID, PlatformInstanceID: platform}) {
		t.Fatal("wrong platform link")
	}
	id, created, err := store.GetInstance(ctx, q)
	splitCheck(t, err)
	if id == "" || id == platform || store.Ms(created) != store.Ms(row.Created) {
		t.Fatal("missing independent cell identity")
	}
	keys, err := store.ListTenantKeys(ctx, a.Platform.DB.SQL(), row.ID)
	splitCheck(t, err)
	if len(keys) != 1 || keys[0].Version != 1 || keys[0].State != "active" {
		t.Fatal("wrong tenant key history")
	}
	for _, other := range []*keystore.Keystore{a.Platform.Keys, sibling.Keys} {
		if ok, err := other.ProveKEK(ctx, q); ok || !errors.Is(err, keystore.ErrWrongKEK) {
			t.Fatal("another key opened this cell")
		}
	}
	var empty bool
	splitCheck(t, q.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM secrets)=1 AND
		(SELECT count(*) FROM secrets WHERE purpose=?)=1 AND NOT EXISTS(SELECT 1 FROM teams) AND
		NOT EXISTS(SELECT 1 FROM users) AND NOT EXISTS(SELECT 1 FROM sessions) AND NOT EXISTS(SELECT 1 FROM bootstrap) AND
		NOT EXISTS(SELECT 1 FROM internal_ca) AND NOT EXISTS(SELECT 1 FROM console_certificate) AND
		NOT EXISTS(SELECT 1 FROM tenants) AND NOT EXISTS(SELECT 1 FROM tenant_keys) AND NOT EXISTS(SELECT 1 FROM tenant_members) AND
		NOT EXISTS(SELECT 1 FROM ca_profiles) AND NOT EXISTS(SELECT 1 FROM dns_profiles) AND NOT EXISTS(SELECT 1 FROM connection_profiles)`, keystore.PurposeKEKCheck).Scan(&empty))
	policy, err := store.GetAccessPolicy(ctx, q)
	splitCheck(t, err)
	if !empty || policy.RequestsDisabled {
		t.Fatal("inherited settings or data")
	}
	events, err := cell.Audit.Rows(ctx, 0, 1)
	splitCheck(t, err)
	if len(events) != 1 || events[0].Action != "tenant.created" || events[0].ObjectID != row.ID || events[0].Detail["instanceId"] != id ||
		events[0].Detail["correlationId"] != row.ID || events[0].Detail["actingTeamId"] != nil {
		t.Fatal("incorrect tenant creation event or cross-cell attribution")
	}
	lines, err := cell.anchorLines()
	splitCheck(t, err)
	seq, hash, ok := lastAnchor(lines)
	if !ok || seq < 1 {
		t.Fatal("missing initial audit anchor")
	}
	splitCheck(t, cell.Audit.CheckAnchor(ctx, seq, hash))
	if strings.Contains(s.logs.String(), row.Name) || strings.Contains(s.logs.String(), s.dir) {
		t.Fatal("leaked tenant name or path in logs")
	}
}

func TestPrepareTenantRollback(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, opt := splitSite(t, 1)
	row := provisionRow(t, s)
	path := filepath.Join(filepath.Dir(s.cfg.Database), "tenants", row.ID, "1", "cell.db")
	func() {
		a, err := New(ctx, s.cfg, opt)
		splitCheck(t, err)
		defer func() { splitCheck(t, a.Close()) }()
		abort := errors.New("later platform write failed")
		attempt := func() error {
			return a.Platform.DB.Tx(ctx, func(tx *sql.Tx) error {
				if err := store.CreateTenant(ctx, tx, row); err != nil {
					return err
				}
				if err := a.prepareTenant(ctx, tx, row); err != nil {
					return err
				}
				return abort
			})
		}
		if !errors.Is(attempt(), abort) {
			t.Fatal("did not reach post-preparation rollback")
		}
		before, err := os.Lstat(path)
		splitCheck(t, err)
		if !errors.Is(attempt(), tenancy.ErrUnavailable) {
			t.Fatal("reused orphan directory")
		}
		after, err := os.Lstat(path)
		splitCheck(t, err)
		if !os.SameFile(before, after) || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
			t.Fatal("changed orphan file")
		}
	}()
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	if _, err := store.GetTenant(ctx, a.Platform.DB.SQL(), row.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("registry insert escaped rollback")
	}
	keys, err := store.ListTenantKeys(ctx, a.Platform.DB.SQL(), row.ID)
	splitCheck(t, err)
	if len(keys) != 0 || len(a.splitCells) != 1 || a.API.SessionCell(ctx, row.ID) != nil || a.API.SessionCell(ctx, "cell-000") == nil {
		t.Fatal("rollback left registered keys or changed routing")
	}
}

func TestPrepareTenantRefusals(t *testing.T) {
	ctx := t.Context()
	s, opt := splitSite(t, 1)
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	row := provisionRow(t, s)
	root := filepath.Join(filepath.Dir(s.cfg.Database), "tenants")
	check := func(owner *App, request store.Tenant, insert bool) {
		t.Helper()
		err := a.Platform.DB.Tx(ctx, func(tx *sql.Tx) error {
			if insert {
				if err := store.CreateTenant(ctx, tx, row); err != nil {
					return err
				}
			}
			return owner.prepareTenant(ctx, tx, request)
		})
		if err != tenancy.ErrUnavailable {
			t.Fatal("expected generic failure")
		}
	}
	check(a, row, false)
	check(a.splitCells[0], row, true)
	// splitSite uses the same synthetic installation seed, so installation
	// identity and KEK alone cannot distinguish the two platforms.
	other, options := splitSite(t, 1)
	foreign, err := New(ctx, other.cfg, options)
	splitCheck(t, err)
	defer func() { splitCheck(t, foreign.Close()) }()
	check(foreign, row, true)
	if _, err := os.Lstat(filepath.Join(filepath.Dir(other.cfg.Database), "tenants")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("foreign transaction created a cell directory")
	}
	bad := row
	bad.Default = true
	check(a, bad, true)
	bad = row
	bad.Generation = 2
	check(a, bad, true)
	bad = row
	bad.SchemaVersion--
	check(a, bad, true)
	bad = row
	bad.Name = "Different"
	check(a, bad, true)
	valid := row
	row.ID = "../other"
	check(a, row, true)
	row = valid
	if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("refusal touched the cell tree")
	}
	splitCheck(t, os.WriteFile(root, []byte("keep"), 0o600))
	check(a, row, true)
	data, err := os.ReadFile(root)
	splitCheck(t, err)
	if string(data) != "keep" {
		t.Fatal("changed an existing path")
	}
}

func TestPrepareTenantKeyFailure(t *testing.T) {
	ctx := t.Context()
	s, opt := splitSite(t, 1)
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	row := provisionRow(t, s)
	q := a.Platform.DB.SQL()
	_, err = q.ExecContext(ctx, `CREATE TRIGGER refuse_key BEFORE INSERT ON tenant_keys BEGIN SELECT RAISE(ABORT,'fixture'); END`)
	splitCheck(t, err)
	err = a.Platform.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := store.CreateTenant(ctx, tx, row); err != nil {
			return err
		}
		return a.prepareTenant(ctx, tx, row)
	})
	if err != tenancy.ErrUnavailable {
		t.Fatal("expected generic key failure")
	}
	if _, err := store.GetTenant(ctx, q, row.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("key failure left a registered tenant")
	}
	if _, err := os.Lstat(filepath.Join(filepath.Dir(s.cfg.Database), "tenants")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("key failure touched the cell tree")
	}
}
