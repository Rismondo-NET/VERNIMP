package store

import (
	"database/sql"
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
)

func assigned(env, prefix string, connections bool) AssignedNetwork {
	return AssignedNetwork{Environment: env, Prefix: netip.MustParsePrefix(prefix), Connections: connections}
}

func assign(t *testing.T, db *DB, id string, a TenantAssignment) error {
	t.Helper()
	return db.Tx(t.Context(), func(tx *sql.Tx) error { return SetTenantAssignment(t.Context(), tx, id, a, T(5)) })
}

// Tenant "a" is the default tenant, "b" and "c" are added ones.
func assignmentFixture(t *testing.T) *DB {
	t.Helper()
	db := platformFixture(t)
	platformOK(t, db.Tx(t.Context(), func(tx *sql.Tx) error {
		return CreateTenant(t.Context(), tx, Tenant{ID: "c", Name: "C", Created: T(1), StateSince: T(1), SchemaVersion: 1})
	}))
	return db
}

func TestTenantAssignmentRangesForAgentsMayRepeat(t *testing.T) {
	db := assignmentFixture(t)
	ctx, q := t.Context(), db.SQL()
	platformOK(t, assign(t, db, "b", TenantAssignment{Networks: []AssignedNetwork{assigned(EnvProduction, "192.168.1.0/24", false)}}))
	platformOK(t, assign(t, db, "c", TenantAssignment{Networks: []AssignedNetwork{assigned(EnvLab, "192.168.1.0/24", false)}}))
	host := netip.MustParseAddr("192.168.1.20")
	for id, env := range map[string]string{"b": EnvProduction, "c": EnvLab} {
		n, err := LoadTenantNetworks(ctx, q, id)
		platformOK(t, err)
		if n.Allows(netguard.PurposeAgent, env, host) != nil {
			t.Fatalf("%s: agent refused", id)
		}
		for _, purpose := range []netguard.Purpose{netguard.PurposeDiscovery, netguard.PurposeNotification, netguard.PurposeHeartbeat, netguard.PurposeResolver} {
			if n.Allows(purpose, "", host) == nil {
				t.Fatalf("%s: %s reached an agent range", id, purpose)
			}
		}
		if n.Allows(netguard.PurposeDevice, env, host) == nil {
			t.Fatalf("%s: a connection reached an agent range", id)
		}
	}
	// One tenant can have it for connections while others keep it for agents.
	platformOK(t, assign(t, db, "c", TenantAssignment{Networks: []AssignedNetwork{assigned(EnvLab, "192.168.1.0/24", true)}}))
	err := assign(t, db, "b", TenantAssignment{Networks: []AssignedNetwork{assigned(EnvProduction, "192.168.0.0/16", true)}})
	var taken *TenantNetworkTakenError
	if !errors.As(err, &taken) || !errors.Is(err, ErrConflict) || taken.Prefix.String() != "192.168.0.0/16" || strings.Contains(err.Error(), "192.168.1.0") {
		t.Fatalf("two tenants connect in one network: %v", err)
	}
	// The refused change left the previous assignment.
	if got, err := GetTenantAssignment(ctx, q, "b"); err != nil || len(got.Networks) != 1 || got.Networks[0] != assigned(EnvProduction, "192.168.1.0/24", false) {
		t.Fatalf("after the refusal: %+v %v", got, err)
	}
	// The default tenant keeps its agents there, but not its connections.
	def, err := LoadTenantNetworks(ctx, q, "a")
	platformOK(t, err)
	if !def.Unrestricted() || def.Allows(netguard.PurposeAgent, EnvProduction, host) != nil || !errors.Is(def.Allows(netguard.PurposeDevice, EnvProduction, host), netguard.ErrTenantNetwork) ||
		def.Allows(netguard.PurposeDevice, EnvProduction, netip.MustParseAddr("192.168.2.1")) != nil {
		t.Fatal("the default tenant is not kept out of the range")
	}
	if def.Covers(netguard.PurposeDevice, EnvLab, netip.MustParsePrefix("192.168.0.0/16")) || !def.Covers(netguard.PurposeDevice, EnvLab, netip.MustParsePrefix("192.168.2.0/24")) {
		t.Fatal("coverage of the default tenant")
	}
	// A suspended tenant keeps its range, a deleted one gives it up.
	platformOK(t, ChangeTenantState(ctx, q, "c", "active", "suspended", T(6)))
	if err := assign(t, db, "b", TenantAssignment{Networks: []AssignedNetwork{assigned(EnvProduction, "192.168.1.0/24", true)}}); !errors.As(err, &taken) {
		t.Fatalf("the range of a suspended tenant: %v", err)
	}
	platformOK(t, assign(t, db, "c", TenantAssignment{}))
	platformOK(t, assign(t, db, "b", TenantAssignment{Networks: []AssignedNetwork{assigned(EnvProduction, "192.168.1.0/24", true)}}))
}

func TestTenantAssignmentValidation(t *testing.T) {
	db := assignmentFixture(t)
	resolver := netip.MustParseAddr("10.20.0.53")
	ok := TenantAssignment{Networks: []AssignedNetwork{assigned(EnvProduction, "10.20.0.0/24", true), assigned(EnvLab, "10.21.0.7/32", false)}, Resolvers: []netip.Addr{resolver}}
	platformOK(t, assign(t, db, "b", ok))
	if got, err := GetTenantAssignment(t.Context(), db.SQL(), "b"); err != nil || !slices.Equal(got.Resolvers, ok.Resolvers) || len(got.Networks) != 2 {
		t.Fatalf("read back: %+v %v", got, err)
	}
	for name, a := range map[string]TenantAssignment{
		"overlap":              {Networks: []AssignedNetwork{assigned(EnvProduction, "10.20.0.0/16", true), assigned(EnvLab, "10.20.1.0/24", false)}},
		"environment":          {Networks: []AssignedNetwork{assigned("", "10.20.0.0/16", true)}},
		"public":               {Networks: []AssignedNetwork{assigned(EnvProduction, "203.0.113.0/24", true)}},
		"host bits":            {Networks: []AssignedNetwork{assigned(EnvProduction, "10.20.0.9/24", true)}},
		"too wide":             {Networks: []AssignedNetwork{assigned(EnvProduction, "0.0.0.0/0", true)}},
		"loopback":             {Networks: []AssignedNetwork{assigned(EnvLab, "127.0.0.1/32", true)}},
		"resolver outside":     {Networks: ok.Networks, Resolvers: []netip.Addr{netip.MustParseAddr("10.20.1.53")}},
		"resolver agents only": {Networks: ok.Networks, Resolvers: []netip.Addr{netip.MustParseAddr("10.21.0.7")}},
		"resolver twice":       {Networks: ok.Networks, Resolvers: []netip.Addr{resolver, resolver}},
	} {
		if err := assign(t, db, "b", a); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
	if err := assign(t, db, "a", ok); !errors.Is(err, ErrConflict) {
		t.Errorf("assigned networks to the default tenant: %v", err)
	}
	if err := assign(t, db, "nobody", ok); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown tenant: %v", err)
	}
}

// Rows of an earlier release survive the wider table.
func TestTenantNetworkUpgrade(t *testing.T) {
	ctx := t.Context()
	old := openReferenceAt(t, ctx, 107)
	migrationFixtures(t, old, `INSERT INTO tenants(id,name,is_default,state,generation,schema_version,created_ms,state_ms) VALUES('b','B',0,'active',1,107,1,1);
		INSERT INTO tenant_networks VALUES('b','lab','device','10.20.0.0/24',7);
		INSERT INTO tenant_networks VALUES('b','','heartbeat','10.20.0.0/24',8)`)
	path := filepath.Join(t.TempDir(), "upgrade.db")
	_, err := old.SQL().ExecContext(ctx, `VACUUM INTO ?`, path)
	platformOK(t, errors.Join(err, old.Close()))
	db, err := Open(ctx, path)
	platformOK(t, err)
	defer db.Close()
	rows, err := ListTenantNetworks(ctx, db.SQL(), "b")
	if err != nil || len(rows) != 2 || rows[0].Purpose != "heartbeat" || rows[1].Purpose != "device" || Ms(rows[1].Created) != 7 {
		t.Fatalf("rows after the upgrade: %+v %v", rows, err)
	}
}
