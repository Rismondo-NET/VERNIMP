package app

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/idfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestInspectCombined(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := newSeededSite(t)
	token := tokenLine.FindStringSubmatch(s.mustInit())[1]
	a := s.open()
	_, err := a.Auth.Bootstrap(ctx, vault.SecretString(token), "admin", vault.SecretString("synthetic-local-admin-1937"))
	splitCheck(t, err)
	refuse := func(cfg Config) {
		t.Helper()
		if _, err := inspectCombined(ctx, cfg); !errors.Is(err, tenancy.ErrUnavailable) {
			t.Fatalf("expected refusal: %v", err)
		}
	}
	refuse(s.cfg)
	splitCheck(t, a.Close())
	db, anchor := s.cfg.Database, s.cfg.Database+".audit-anchor"
	original, head := s.read(db), s.read(anchor)
	for range 2 {
		got, err := inspectCombined(ctx, s.cfg)
		splitCheck(t, err)
		if len(got) != 0 {
			t.Fatalf("unexpected blockers: %v", got)
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := inspectCombined(cancelled, s.cfg); !errors.Is(err, tenancy.ErrUnavailable) {
		t.Fatal("accepted cancelled inspection")
	}
	other := newSeededSite(t)
	bad := s.cfg
	bad.KEKFile = other.cfg.KEKFile
	refuse(bad)
	bad = s.cfg
	bad.Database = filepath.Join(s.dir, "missing.db")
	refuse(bad)
	if _, err := os.Lstat(bad.Database); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("created missing database")
	}
	candidate := filepath.Join(filepath.Dir(db), "platform.db")
	splitCheck(t, os.WriteFile(candidate, []byte("pending"), 0600))
	refuse(s.cfg)
	if string(s.read(candidate)) != "pending" || !bytes.Equal(original, s.read(db)) || !bytes.Equal(head, s.read(anchor)) {
		t.Fatal("inspection changed an installation file")
	}
}

func TestInspectCombinedErasureEvidence(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"ledger", "audit", "platform"} {
		t.Run(kind, func(t *testing.T) {
			ctx := t.Context()
			s := newSeededSite(t)
			s.mustInit()
			path := s.cfg.Database + erasure.Suffix
			if kind == "audit" {
				a := s.open()
				splitCheck(t, a.Audit.Append(ctx, audit.Event{Actor: "system", Action: erasure.ActionPreserved, ObjectType: "secret", ObjectID: "fixture"}))
				splitCheck(t, a.Close())
			} else {
				if kind == "platform" {
					path = filepath.Join(filepath.Dir(s.cfg.Database), "platform.db"+erasure.Suffix)
				}
				splitCheck(t, os.WriteFile(path, []byte("fixture"), 0600))
			}
			got, err := inspectCombined(ctx, s.cfg)
			if kind != "audit" && string(s.read(path)) != "fixture" {
				t.Fatal("ledger changed")
			}
			if kind == "platform" {
				if !errors.Is(err, tenancy.ErrUnavailable) {
					t.Fatal("accepted platform remnant")
				}
				return
			}
			splitCheck(t, err)
			if len(got) != 2 || got[1] != "erasure_unverified" {
				t.Fatalf("missing erasure blocker: %v", got)
			}
		})
	}
}

func TestInspectCombinedDirectoryTransfer(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"disabledLDAP", "disabledEntra", "removedLDAPAccount", "malformedAccount", "groupWithoutProfile", "ldapGroupWithoutProfile", "malformedGroup"} {
		t.Run(kind, func(t *testing.T) {
			ctx := t.Context()
			s := newSeededSite(t)
			token := tokenLine.FindStringSubmatch(s.mustInit())[1]
			a := s.open()
			_, err := a.Auth.Bootstrap(ctx, vault.SecretString(token), "admin", vault.SecretString(store.NewID("test")))
			splitCheck(t, err)
			q := a.DB.SQL()
			switch kind {
			case "disabledLDAP":
				splitCheck(t, store.PutLDAPSignIn(ctx, q, store.LDAPSignIn{Version: 1, Config: "{}", SessionMinutes: 60}))
			case "disabledEntra":
				splitCheck(t, store.PutSignInSettings(ctx, q, store.SignInSettings{Version: 1, TenantID: idfixture.UUID(11), Protocol: store.SignInProtocolOIDC, SessionMinutes: 60, Updated: s.clk.Now(), LocalSignIn: store.LocalSignInAll}))
			case "groupWithoutProfile", "ldapGroupWithoutProfile", "malformedGroup":
				source, principal := "entra", idfixture.UUID(12)
				if kind == "ldapGroupWithoutProfile" {
					source, principal = "ldap", "cn=fixture"
				} else if kind == "malformedGroup" {
					principal = "invalid-group-id"
				}
				_, err := q.ExecContext(ctx, `INSERT INTO teams(id,name) VALUES('t','Fixture')`)
				splitCheck(t, err)
				_, err = q.ExecContext(ctx, `INSERT INTO team_member_sources VALUES('t',?,?,'read')`, source, principal)
				splitCheck(t, err)
			case "removedLDAPAccount", "malformedAccount":
				name := "ldap:fixture"
				if kind == "malformedAccount" {
					name = "fixture"
				}
				splitCheck(t, store.CreateUser(ctx, q, store.User{ID: store.NewID("usr"), Username: name, Role: "viewer", IDPTenant: store.LDAPIdentityTenant, IDPSubject: "fixture", Created: s.clk.Now()}))
			}
			splitCheck(t, a.Close())
			got, err := inspectCombined(ctx, s.cfg)
			splitCheck(t, err)
			// A group of a team needs no configured directory: it matches nobody
			// until somebody signs in through one, before and after.
			want := map[string][]string{
				"disabledLDAP": {"directory_login_ldap"}, "malformedAccount": {"directory_accounts"},
				"malformedGroup": {"directory_inventory_unverified"},
			}[kind]
			if !slices.Equal(got, want) {
				t.Fatalf("unexpected blockers: %v", got)
			}
		})
	}
}

func TestInspectCombinedRejectsDifferentAnchor(t *testing.T) {
	t.Parallel()
	s := newSeededSite(t)
	s.mustInit()
	other := newSeededSite(t)
	other.mustInit()
	cfg := s.cfg
	cfg.Database = filepath.Join(s.dir, "copy.db")
	splitCheck(t, os.WriteFile(cfg.Database, s.read(s.cfg.Database), 0600))
	splitCheck(t, os.WriteFile(cfg.Database+".audit-anchor", other.read(other.cfg.Database+".audit-anchor"), 0600))
	_, err := inspectCombined(t.Context(), cfg)
	if !errors.Is(err, tenancy.ErrUnavailable) {
		t.Fatalf("anchor mismatch: %v", err)
	}
}

func TestInspectCombinedEvidence(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := newSeededSite(t)
	s.mustInit()
	got, err := inspectCombined(ctx, s.cfg)
	splitCheck(t, err)
	if len(got) != 1 || got[0] != "local_admin_missing" {
		t.Fatalf("expected missing administrator: %v", got)
	}
	for _, kind := range []string{"schema", "role"} {
		t.Run(kind, func(t *testing.T) {
			site := newSeededSite(t)
			site.mustInit()
			a := site.open()
			if kind == "schema" {
				_, err := a.DB.SQL().ExecContext(ctx, `CREATE TABLE fixture_extra (id INTEGER)`)
				splitCheck(t, err)
			} else {
				splitCheck(t, store.SetDatabaseRole(ctx, a.DB.SQL(), store.DatabaseRole{Role: "combined"}, store.DatabaseRole{Role: "platform", Preparing: true}))
			}
			splitCheck(t, a.Close())
			if _, err := inspectCombined(ctx, site.cfg); !errors.Is(err, tenancy.ErrUnavailable) {
				t.Fatal("accepted mismatched source")
			}
		})
	}
}
