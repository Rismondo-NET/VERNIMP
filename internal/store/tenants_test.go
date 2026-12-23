package store

import (
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func platformOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func platformRefused(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected refusal")
	}
}

func platformFixture(t *testing.T) *DB {
	t.Helper()
	db := open(t)
	for _, id := range []string{"a", "b"} {
		platformOK(t, CreateTenant(t.Context(), db.SQL(), Tenant{ID: id, Name: "sample-" + id, Default: id == "a", Created: T(1), SchemaVersion: 94}))
	}
	return db
}

func TestTenantRegistry(t *testing.T) {
	db := platformFixture(t)
	ctx, q := t.Context(), db.SQL()
	if err := CreateTenant(ctx, q, Tenant{ID: "c", Name: "SAMPLE-A", SchemaVersion: 94, Created: T(1)}); !errors.Is(err, ErrConflict) {
		t.Fatalf("case-only name collision: %v", err)
	}
	for _, v := range []Tenant{
		{ID: "c", Name: "sample-a"}, {ID: "platform", Name: "other"}, {ID: "PlAtFoRm", Name: "other"},
		{ID: "c", Name: "other", Default: true}, {ID: "c", Name: "other", State: "deleted"},
	} {
		v.SchemaVersion = 94
		platformRefused(t, CreateTenant(ctx, q, v))
	}
	all, err := ListTenants(ctx, q)
	if err != nil || len(all) != 2 || !all[0].Default || all[1].Generation != 1 || all[1].State != "active" || all[1].BackupRetentionDays != 0 {
		t.Fatalf("registry: %+v %v", all, err)
	}
	publish := func(prev, next int) error {
		return db.Tx(ctx, func(tx *sql.Tx) error { return PublishTenantGeneration(ctx, tx, "b", prev, next, 95) })
	}
	platformOK(t, publish(1, 2))
	platformRefused(t, publish(1, 3))
	platformRefused(t, publish(2, 1))
	platformRefused(t, RecordTenantSchema(ctx, q, "b", 1, 96))
	platformOK(t, RecordTenantSchema(ctx, q, "b", 2, 96))
	platformRefused(t, SetTenantRetention(ctx, q, "b", -1))
	platformOK(t, SetTenantRetention(ctx, q, "b", 45))
	platformRefused(t, ChangeTenantState(ctx, q, "b", "active", "deleting", T(2)))
	for _, id := range []string{"a", "b"} {
		platformOK(t, ChangeTenantState(ctx, q, id, "active", "suspended", T(2)))
	}
	platformRefused(t, ChangeTenantState(ctx, q, "a", "suspended", "deleting", T(3)))
	platformOK(t, ChangeTenantState(ctx, q, "a", "suspended", "active", T(3)))
	platformOK(t, ChangeTenantState(ctx, q, "b", "suspended", "deleting", T(3)))
	platformOK(t, ChangeTenantState(ctx, q, "b", "deleting", "suspended", T(4)))
	// A clock that went back refuses nothing, and the recorded time only grows.
	platformOK(t, ChangeTenantState(ctx, q, "b", "suspended", "deleting", T(1)))
	if got, err := GetTenant(ctx, q, "b"); err != nil || !got.StateSince.Equal(T(4)) {
		t.Fatalf("state time: %+v %v", got, err)
	}
	tombstone := func(at time.Time) error {
		return db.Tx(ctx, func(tx *sql.Tx) error { return TombstoneTenant(ctx, tx, "b", at) })
	}
	end := T(5).Add(30 * 24 * time.Hour)
	platformOK(t, tombstone(end))
	got, err := GetTenant(ctx, q, "b")
	if err != nil || got.Name != "" || got.State != "deleted" || got.BackupRetentionDays != 45 || got.Generation != 2 || got.SchemaVersion != 96 || !got.StateSince.Equal(end) {
		t.Fatalf("tombstone: %+v %v", got, err)
	}
	platformRefused(t, ChangeTenantState(ctx, q, "b", "deleted", "active", end))
	platformRefused(t, CreateTenantRoute(ctx, q, TenantRoute{TenantID: "b", Kind: "agent_host", Digest: [32]byte{1}, Created: end}))
	platformOK(t, CreateTenant(ctx, q, Tenant{ID: "c", Name: "sample-b", SchemaVersion: 94, Created: end}))
}

func testEnvelope(t *testing.T, version uint32) vault.Sealed {
	t.Helper()
	var installation, cell [vault.KeySize]byte
	_, err := rand.Read(installation[:])
	platformOK(t, err)
	_, err = rand.Read(cell[:])
	platformOK(t, err)
	v, err := vault.New(1, installation[:])
	platformOK(t, err)
	secret := vault.NewSecret(cell[:])
	defer secret.Zero()
	sealed, err := v.Seal(fmt.Sprintf("b:%d", version), "test-tenant-key", secret)
	platformOK(t, err)
	return sealed
}

func TestTenantKeyHistory(t *testing.T) {
	db := platformFixture(t)
	ctx, q := t.Context(), db.SQL()
	first, second := testEnvelope(t, 1), testEnvelope(t, 2)
	platformRefused(t, CreateTenantKey(ctx, q, "b", 0, first, T(2)))
	platformRefused(t, CreateTenantKey(ctx, q, "b", 1, vault.Sealed{KeyVersion: 1, WrappedDEK: make([]byte, 32), Ciphertext: first.Ciphertext}, T(2)))
	platformOK(t, CreateTenantKey(ctx, q, "b", 1, first, T(2)))
	platformRefused(t, CreateTenantKey(ctx, q, "b", 2, second, T(3)))
	platformOK(t, RecordTenantRecovery(ctx, q, "b", 1, T(3)))
	platformRefused(t, RecordTenantRecovery(ctx, q, "b", 1, T(2)))
	rotate := func(next uint32) error {
		return db.Tx(ctx, func(tx *sql.Tx) error { return RotateTenantKey(ctx, tx, "b", 1, next, second, T(4)) })
	}
	platformRefused(t, rotate(1))
	platformOK(t, rotate(2))
	keys, err := ListTenantKeys(ctx, q, "b")
	if err != nil || len(keys) != 2 || keys[0].State != "retained" || !keys[0].LastRecovery.Equal(T(3)) || keys[1].State != "active" || !keys[1].LastRecovery.IsZero() {
		t.Fatalf("key metadata: %v", err)
	}
	if got, err := GetSealedTenantKey(ctx, q, "b", 1); err != nil || !reflect.DeepEqual(got, first) {
		t.Fatal("retained envelope changed")
	}
	if _, err := GetSealedTenantKey(ctx, q, "a", 1); !errors.Is(err, ErrNotFound) {
		t.Fatal("wrong tenant key lookup")
	}
	_, err = q.ExecContext(ctx, `DELETE FROM tenants WHERE id='b'`)
	platformRefused(t, err)
	platformOK(t, ChangeTenantState(ctx, q, "b", "active", "suspended", T(6)))
	platformOK(t, ChangeTenantState(ctx, q, "b", "suspended", "deleting", T(7)))
	platformOK(t, db.Tx(ctx, func(tx *sql.Tx) error { return TombstoneTenant(ctx, tx, "b", T(7).Add(30*24*time.Hour)) }))
	if keys, err := ListTenantKeys(ctx, q, "b"); err != nil || len(keys) != 0 {
		t.Fatal("deleted tenant retained key material")
	}
}

func TestTenantAccessTargets(t *testing.T) {
	db := platformFixture(t)
	ctx, q := t.Context(), db.SQL()
	platformOK(t, CreateUser(ctx, q, User{ID: "u", Username: "example", Role: "viewer", Created: T(1)}))
	member := TenantMember{"u", "a", "admin", T(2)}
	platformOK(t, CreateTenantMember(ctx, q, member))
	platformRefused(t, CreateTenantMember(ctx, q, member))
	for _, m := range []TenantMember{{"u", "", "admin", T(2)}, {"u", "b", "root", T(2)}, {"u", "platform", "viewer", T(2)}, {"missing", "b", "admin", T(2)}} {
		platformRefused(t, CreateTenantMember(ctx, q, m))
	}
	if members, err := ListTenantMembers(ctx, q, "platform"); err != nil || len(members) != 0 {
		t.Fatal("tenant admin became root")
	}
	platformOK(t, CreateTenantMember(ctx, q, TenantMember{"u", "platform", "admin", T(2)}))
	platformRefused(t, RemoveTenantMember(ctx, q, "u", "platform"))
	platformOK(t, CreateUser(ctx, q, User{ID: "recovery", Username: "recovery", Role: "admin", Created: T(1)}))
	platformOK(t, CreateTenantMember(ctx, q, TenantMember{"recovery", "platform", "admin", T(2)}))
	platformOK(t, RemoveTenantMember(ctx, q, "u", "platform"))
	if members, err := ListTenantMembers(ctx, q, "a"); err != nil || len(members) != 1 || members[0] != member {
		t.Fatal("cross-target removal")
	}
	group := DirectoryClaim{"ldap", "group", "group-1"}
	app := DirectoryClaim{"entra", "app_role", "app-1"}
	m := TenantRoleMapping{group, "a", "Team One", "scoped", T(2)}
	for _, label := range []string{"", " ", " Team One", "Team One "} {
		invalid := m
		invalid.DisplayName = label
		platformRefused(t, CreateTenantRoleMapping(ctx, q, invalid))
	}
	platformOK(t, CreateTenantRoleMapping(ctx, q, m))
	duplicate := m
	duplicate.DisplayName = "Renamed"
	if err := CreateTenantRoleMapping(ctx, q, duplicate); !errors.Is(err, ErrConflict) {
		t.Fatalf("label changed mapping identity: %v", err)
	}
	platformRefused(t, CreateTenantRoleMapping(ctx, q, TenantRoleMapping{app, "platform", "Operators", "operator", T(2)}))
	platformOK(t, CreateTenantRoleMapping(ctx, q, TenantRoleMapping{app, "platform", "Administrators", "admin", T(2)}))
	platformOK(t, CreateTenantRoleMapping(ctx, q, TenantRoleMapping{group, "b", "Requesters", "requester", T(2)}))
	platformOK(t, RemoveTenantRoleMapping(ctx, q, "b", group))
	if mappings, err := ListTenantRoleMappings(ctx, q, "a"); err != nil || len(mappings) != 1 || mappings[0] != m {
		t.Fatal("mapping target changed")
	}
	replace := func(claims ...DirectoryClaim) error {
		return db.Tx(ctx, func(tx *sql.Tx) error { return ReplacePlatformVerifiedGroups(ctx, tx, "u", claims, T(7)) })
	}
	platformOK(t, replace(group))
	platformRefused(t, replace(app, DirectoryClaim{"ldap", "app_role", "bad"}))
	if groups, err := ListPlatformVerifiedGroups(ctx, q, "u"); err != nil || len(groups) != 1 || groups[0].DirectoryClaim != group || groups[0].Verified != T(7) {
		t.Fatal("partial replacement")
	}
	platformOK(t, replace(app))
	if groups, err := ListPlatformVerifiedGroups(ctx, q, "u"); err != nil || len(groups) != 1 || groups[0].DirectoryClaim != app {
		t.Fatal("stale verification")
	}
	_, err := q.ExecContext(ctx, `INSERT INTO tenant_members VALUES('u','platform','b','admin',1)`)
	platformRefused(t, err)
	_, err = q.ExecContext(ctx, `INSERT INTO sessions(id_hash,user_id,csrf_hash,created_ms,expires_ms,last_seen_ms,active_tenant_id) VALUES('h','u','c',1,2,1,'missing')`)
	platformRefused(t, err)
	_, err = q.ExecContext(ctx, `DELETE FROM users WHERE id='recovery'`)
	platformRefused(t, err)
	platformRefused(t, RemoveTenantMember(ctx, q, "recovery", "platform"))
	platformOK(t, RemoveTenantMember(ctx, q, "u", "a"))
	_, err = q.ExecContext(ctx, `DELETE FROM users WHERE id='u'`)
	platformOK(t, err)
	for _, table := range []string{"tenant_members", "platform_verified_groups"} {
		if len(readMigrationRows(t, db, "SELECT * FROM "+table+" WHERE user_id='u'").rows) != 0 {
			t.Errorf("orphaned %s", table)
		}
	}
}

func TestTenantLastEnabledLocalAdmin(t *testing.T) {
	for _, other := range []User{
		{ID: "directory", Username: "external", Role: "admin", IDPTenant: "example", IDPSubject: "subject", Created: T(1)},
		{ID: "disabled", Username: "inactive", Role: "admin", Disabled: true, Created: T(1)},
		{ID: "stale", Username: "misprojected", Role: "viewer", Created: T(1)},
	} {
		t.Run(other.ID, func(t *testing.T) {
			ctx, q := t.Context(), open(t).SQL()
			local := User{ID: "local", Username: "recovery", Role: "admin", Created: T(1)}
			for _, u := range []User{local, other} {
				platformOK(t, CreateUser(ctx, q, u))
				platformOK(t, CreateTenantMember(ctx, q, TenantMember{u.ID, PlatformTarget, "admin", T(2)}))
			}
			if err := RemoveTenantMember(ctx, q, local.ID, PlatformTarget); !errors.Is(err, ErrConflict) {
				t.Fatalf("last enabled local admin removal: %v", err)
			}
			platformOK(t, RemoveTenantMember(ctx, q, other.ID, PlatformTarget))
		})
	}
}

func TestTenantMappingLimits(t *testing.T) {
	db := platformFixture(t)
	ctx := t.Context()
	platformOK(t, db.Tx(ctx, func(tx *sql.Tx) error {
		add := func(target string, i int) error {
			return CreateTenantRoleMapping(ctx, tx, TenantRoleMapping{DirectoryClaim{"entra", "group", fmt.Sprint(i)}, target, fmt.Sprintf("Group %d", i), "admin", T(1)})
		}
		targets := []string{"a", PlatformTarget}
		for i := range 30 {
			id := fmt.Sprintf("limit-%d", i)
			if err := CreateTenant(ctx, tx, Tenant{ID: id, Name: id, SchemaVersion: 98, Created: T(1)}); err != nil {
				return err
			}
			targets = append(targets, id)
		}
		for _, target := range targets {
			for i := range 32 {
				if err := add(target, i); err != nil {
					return err
				}
			}
			if !errors.Is(add(target, 32), ErrConflict) {
				return fmt.Errorf("accepted mapping 33 for %s", target)
			}
		}
		if !errors.Is(add("b", 1), ErrConflict) {
			return errors.New("accepted mapping 1025")
		}
		// The directory of a tenant has its own list for that tenant. It neither
		// needs nor takes room in the lists of others.
		own := func(directory string, i int) error {
			claim := LDAPGroupClaim(LDAPIdentityTenant+":"+directory, fmt.Sprint(i))
			return CreateTenantRoleMapping(ctx, tx, TenantRoleMapping{claim, "a", fmt.Sprintf("Group %d", i), "admin", T(1)})
		}
		for i := range 32 {
			if err := own("first", i); err != nil {
				return fmt.Errorf("mapping %d of a tenant's own directory: %w", i+1, err)
			}
		}
		if !errors.Is(own("first", 32), ErrConflict) {
			return errors.New("accepted mapping 33 of a tenant's own directory")
		}
		if err := own("second", 0); err != nil {
			return fmt.Errorf("another directory: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM tenant_role_mappings WHERE target=? AND source='entra' AND value='0'`, targets[2]); err != nil {
			return err
		}
		if err := add("b", 1); err != nil {
			return fmt.Errorf("the lists of tenants took the room of the installation: %w", err)
		}
		return nil
	}))
}

func TestTenantNetworkIsolation(t *testing.T) {
	db := platformFixture(t)
	ctx := t.Context()
	add := func(n TenantNetwork) error {
		return db.Tx(ctx, func(tx *sql.Tx) error { return CreateTenantNetwork(ctx, tx, n) })
	}
	n := TenantNetwork{"a", EnvLab, "device", netip.MustParsePrefix("192.0.2.7/25"), T(3)}
	platformOK(t, add(n))
	platformRefused(t, add(n))
	if got, err := ListTenantNetworks(ctx, db.SQL(), "a"); err != nil || len(got) != 1 || got[0].Prefix.String() != "192.0.2.0/25" {
		t.Fatal("noncanonical network")
	}
	n.Purpose, n.Environment = "discovery", ""
	platformOK(t, add(n))
	platformOK(t, DeleteTenantNetwork(ctx, db.SQL(), n))
	n.TenantID = "b"
	if err := add(n); !errors.Is(err, ErrConflict) {
		t.Fatalf("cross-purpose overlap: %v", err)
	}
	platformOK(t, ChangeTenantState(ctx, db.SQL(), "a", "active", "suspended", T(4)))
	if err := add(n); !errors.Is(err, ErrConflict) {
		t.Fatalf("suspended owner lost its range: %v", err)
	}
	platformOK(t, ChangeTenantState(ctx, db.SQL(), "a", "suspended", "active", T(5)))
	n.Purpose, n.Environment = "device", EnvStaging
	for _, s := range []string{"192.0.2.0/24", "192.0.2.0/25", "192.0.2.127/32"} {
		n.Prefix = netip.MustParsePrefix(s)
		if err := add(n); !errors.Is(err, ErrConflict) {
			t.Fatalf("overlap %s: %v", s, err)
		}
	}
	for _, prefix := range []string{
		"::ffff:192.0.2.7/128", "::/96", "64:ff9b::/96", "64:ff9b:1::/48",
		"::ffff:0:0:0/96", "2002::/16", "2001::/32", "::/0", "2000::/3",
	} {
		n.Prefix = netip.MustParsePrefix(prefix)
		if err := add(n); err == nil || errors.Is(err, ErrConflict) {
			t.Fatalf("expected non-native prefix refusal for %s: %v", prefix, err)
		}
	}
	n.Prefix = netip.MustParsePrefix("192.0.2.128/25")
	platformOK(t, add(n))
	n.Prefix = netip.MustParsePrefix("2001:db8::/48")
	platformOK(t, add(n))
	n.TenantID = "a"
	n.Prefix = netip.MustParsePrefix("2001:db8::1/128")
	platformRefused(t, add(n))
	n.Prefix = netip.Prefix{}
	platformRefused(t, add(n))
	n.TenantID = "b"
	n.Prefix = netip.MustParsePrefix("198.51.100.0/24")
	for _, prefix := range []string{"192.0.2.7/25", "invalid"} {
		_, err := db.SQL().ExecContext(ctx, `UPDATE tenant_networks SET prefix=? WHERE tenant_id='a'`, prefix)
		platformOK(t, err)
		_, err = ListTenantNetworks(ctx, db.SQL(), "a")
		platformRefused(t, err)
		platformRefused(t, add(n))
	}
}

func TestTenantNetworkEnvironments(t *testing.T) {
	ctx, q := t.Context(), platformFixture(t).SQL()
	for _, purpose := range []string{"device", "agent", "discovery", "notification", "heartbeat", "resolver"} {
		for _, env := range []any{nil, "", EnvLab, EnvStaging, EnvProduction, "other"} {
			_, err := q.ExecContext(ctx, `INSERT INTO tenant_networks VALUES('a',?,?,'192.0.2.0/24',1)`, env, purpose)
			valid := env == ""
			if purpose == "device" || purpose == "agent" {
				valid = env == EnvLab || env == EnvStaging || env == EnvProduction
			}
			if (err == nil) != valid {
				t.Errorf("purpose %s, environment %v: valid=%t, got %v", purpose, env, valid, err)
			}
		}
	}
}

func TestTenantNetworkConcurrentReservation(t *testing.T) {
	db := platformFixture(t)
	ctx := t.Context()
	start, done := make(chan struct{}), make(chan error, 2)
	for id, prefix := range map[string]string{"a": "203.0.113.0/24", "b": "203.0.113.16/28"} {
		go func() {
			<-start
			done <- db.Tx(ctx, func(tx *sql.Tx) error {
				return CreateTenantNetwork(ctx, tx, TenantNetwork{id, "", "heartbeat", netip.MustParsePrefix(prefix), T(1)})
			})
		}()
	}
	close(start)
	a, b := <-done, <-done
	if !(a == nil && errors.Is(b, ErrConflict) || b == nil && errors.Is(a, ErrConflict)) {
		t.Fatalf("concurrent writes: %v, %v", a, b)
	}
}

// A deleted tenant leaves no directory behind: no bind credential, no role
// mapping and no group of its people. Another tenant keeps its own.
func TestTombstoneRemovesTenantLDAP(t *testing.T) {
	db := platformFixture(t)
	ctx, q := t.Context(), db.SQL()
	platformOK(t, CreateTenant(ctx, q, Tenant{ID: "c", Name: "sample-c", SchemaVersion: 94, Created: T(1)}))
	for _, id := range []string{"b", "c"} {
		_, err := q.ExecContext(ctx, `INSERT INTO secrets(id,key_version,wrapped_dek,ciphertext,purpose,object_id,created_ms) VALUES(?,1,x'00',x'00','ldap-bind',?,1)`, "sec_"+id, "ldap:"+id+"-directory")
		platformOK(t, err)
		s := LDAPSignIn{TenantID: id, DirectoryID: id + "-directory", Version: 1, Config: "{}", BindSecretID: "sec_" + id, SessionMinutes: 60, Active: true}
		platformOK(t, PutLDAPSignIn(ctx, q, s))
		platformOK(t, CreateUser(ctx, q, User{ID: "usr_" + id, Username: s.Realm() + ":person", Role: "viewer", IDPTenant: s.Realm(), IDPSubject: "person", Created: T(1)}))
		claim := LDAPGroupClaim(s.Realm(), "group")
		platformOK(t, CreateTenantRoleMapping(ctx, q, TenantRoleMapping{DirectoryClaim: claim, Target: id, DisplayName: "Group", Role: "viewer", Created: T(1)}))
		platformOK(t, db.Tx(ctx, func(tx *sql.Tx) error {
			return ReplacePlatformVerifiedGroups(ctx, tx, "usr_"+id, []DirectoryClaim{claim}, T(1))
		}))
	}
	platformOK(t, ChangeTenantState(ctx, q, "b", "active", "suspended", T(2)))
	platformOK(t, ChangeTenantState(ctx, q, "b", "suspended", "deleting", T(3)))
	platformOK(t, db.Tx(ctx, func(tx *sql.Tx) error { return TombstoneTenant(ctx, tx, "b", T(3).Add(30*24*time.Hour)) }))
	var left string
	platformOK(t, q.QueryRowContext(ctx, `SELECT (SELECT group_concat(tenant_id) FROM tenant_ldap_sign_in)||(SELECT group_concat(id) FROM secrets WHERE purpose='ldap-bind')||
		(SELECT group_concat(tenant_id) FROM tenant_role_mappings)||(SELECT group_concat(user_id) FROM platform_verified_groups)`).Scan(&left))
	if left != "csec_ccusr_c" {
		t.Fatalf("left after the deletion: %s", left)
	}
}
