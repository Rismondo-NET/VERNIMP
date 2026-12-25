package authn

import (
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Failures in one directory slow down that directory only, for the same name
// from the same address as well. An ordinary installation keeps its keys.
func TestTenantLDAPAttemptsPerDirectory(t *testing.T) {
	t.Parallel()
	s, _ := newService(t)
	platform := NewPlatform(s.DB, s.Clock, s.Audit)
	f := &Federation{Service: platform}
	const source = "192.0.2.1"
	waits := func(realm, login, from string) bool {
		ctx, cancel := clock.WithTimeout(t.Context(), 30*time.Millisecond)
		defer cancel()
		return platform.slow(ctx, f.ldapAttempt(realm, login, from)) != nil
	}
	for range wideAttempts {
		platform.count(false, f.ldapAttempt("ldap:first", "alice", source))
	}
	if !waits("ldap:first", "Alice ", "192.0.2.2") || !waits("ldap:first", "bob", source) {
		t.Fatal("a directory forgets the failures of a name or of a source")
	}
	for _, realm := range []string{"ldap:second", store.LDAPIdentityTenant} {
		if waits(realm, "alice", source) {
			t.Fatalf("failures in one directory slow down %s", realm)
		}
	}
	if platform.slow(t.Context(), signInAttempt("alice", source)) != nil {
		t.Fatal("failures in a directory slow down local sign-in")
	}
	if got := (&Federation{Service: s}).ldapAttempt(store.LDAPIdentityTenant, "alice", source).wide[1]; got != "source:"+source {
		t.Fatalf("an ordinary installation counts %s", got)
	}
}

// The sign-in itself knows only directories that are on and whose tenant is
// active. That the server opens no connection for a suspended tenant is a
// second guard.
func TestTenantLDAPNeedsActiveTenant(t *testing.T) {
	t.Parallel()
	s, _ := newService(t)
	f := &Federation{Service: NewPlatform(s.DB, s.Clock, s.Audit)}
	row := store.LDAPSignIn{TenantID: "beta", DirectoryID: store.NewDirectoryID(), Version: 1, Config: "{}", Active: true, SessionMinutes: 60}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := s.DB.SQL().ExecContext(t.Context(), query, args...); err != nil {
			t.Fatal(err)
		}
	}
	put := func() {
		t.Helper()
		if err := s.DB.Tx(t.Context(), func(tx *sql.Tx) error { return store.PutLDAPSignIn(t.Context(), tx, row) }); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO tenants(id,name,state,is_default,generation,schema_version,created_ms,state_ms) VALUES('beta','Beta','active',0,1,1,0,0)`)
	put()
	found, err := f.ldapAt(t.Context(), s.DB.SQL(), row.Realm())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.ldapStill(t.Context(), s.DB.SQL(), found); err != nil {
		t.Fatal(err)
	}
	refused := func(why string) {
		t.Helper()
		if _, err := f.ldapAt(t.Context(), s.DB.SQL(), row.Realm()); err != ErrCredentials {
			t.Fatalf("%s: %v", why, err)
		}
		// The directory answered, but its tenant or its settings changed meanwhile.
		if err := f.ldapStill(t.Context(), s.DB.SQL(), found); err == nil {
			t.Fatalf("%s: an earlier answer still counts", why)
		}
	}
	exec(`UPDATE tenants SET state='suspended' WHERE id='beta'`)
	refused("suspended tenant")
	exec(`UPDATE tenants SET state='active' WHERE id='beta'`)
	row.Active = false
	put()
	refused("directory switched off")
}

// A tenant chooses the server behind its directory, so only a few connections
// to it are open at once. Others wait, and no other directory waits with them.
func TestTenantDirectoryChecksAtOnce(t *testing.T) {
	t.Parallel()
	s, _ := newService(t)
	enters := func(tenant string, within time.Duration) bool {
		ctx, cancel := clock.WithTimeout(t.Context(), within)
		defer cancel()
		leave, err := s.enterDirectory(ctx, tenant)
		if err == nil {
			leave()
		}
		return err == nil
	}
	var leave []func()
	for range directoryChecks {
		done, err := s.enterDirectory(t.Context(), "alpha")
		if err != nil {
			t.Fatal(err)
		}
		leave = append(leave, done)
	}
	if enters("alpha", 30*time.Millisecond) || !enters("beta", time.Minute) {
		t.Fatal("one tenant has more checks open than it may, or holds up another one")
	}
	leave[0]()
	if !enters("alpha", time.Minute) {
		t.Fatal("a finished check keeps its place")
	}
}

// A platform that is restored from a backup starts from an old version again.
// What it gives out then differs from what it gave out after that backup.
func TestLDAPVersionAfterRestore(t *testing.T) {
	t.Parallel()
	s, clk := newService(t)
	f := &Federation{Service: s}
	const inBackup = 3
	given := map[int64]bool{inBackup: true}
	for range 2 {
		last := int64(inBackup)
		for range 4 {
			next := f.nextLDAPVersion(last)
			if next <= last || given[next] {
				t.Fatalf("version %d follows %d", next, last)
			}
			given[next], last = true, next
		}
		clk.Advance(time.Minute)
	}
	if ahead := clk.Now().Add(time.Hour).UnixMilli(); f.nextLDAPVersion(ahead) != ahead+1 {
		t.Fatal("a clock that was set back repeats a version")
	}
}

// The message names the limit that was reached.
func TestLDAPMappingLimitMessage(t *testing.T) {
	t.Parallel()
	s, _ := newService(t)
	f := &Federation{Service: NewPlatform(s.DB, s.Clock, s.Audit)}
	exec := func(query string) {
		t.Helper()
		if _, err := s.DB.SQL().ExecContext(t.Context(), query); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO tenants(id,name,state,is_default,generation,schema_version,created_ms,state_ms) VALUES('beta','Beta','active',0,1,1,0,0)`)
	grant := func(groups int) error {
		settings := LDAPSettings{groupIDs: map[string]string{}}
		for i := range groups {
			dn := fmt.Sprintf("cn=group%d,dc=example,dc=test", i)
			settings.groupIDs[dn] = fmt.Sprintf("id%d", i)
			settings.Directory.Groups = append(settings.Directory.Groups, store.GroupRole{Group: dn, DisplayName: "x", Role: "viewer", Target: "beta"})
		}
		return s.DB.Tx(t.Context(), func(tx *sql.Tx) error { return f.grantLDAP(t.Context(), tx, settings) })
	}
	if err := grant(33); err == nil || !strings.Contains(err.Error(), "one directory can map 32 groups") {
		t.Fatalf("33 groups of one directory: %v", err)
	}
	exec(`WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM n WHERE i<1023)
		INSERT INTO tenant_role_mappings(target,tenant_id,source,kind,value,display_name,role,created_ms) SELECT 'beta','beta','entra','group',i,'x','viewer',1 FROM n`)
	if err := grant(1); err == nil || !strings.Contains(err.Error(), "1024 groups") {
		t.Fatalf("a full installation: %v", err)
	}
}
