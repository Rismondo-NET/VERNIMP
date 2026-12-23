package app

import (
	"bytes"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestStagePlatform(t *testing.T) {
	t.Parallel()
	seed := prepareStageSite(t)
	for _, tc := range []struct{ name, blocker string }{
		{"fresh", ""},
		{"restrictedPolicy", ""},
		{"asksEveryTime", ""},
		{"mismatchedCA", ""},
		{"mismatchedConsole", ""},
		{"occupied", "split_metadata_present"},
		{"wrongCA", "platform_authority_unverified"},
		{"noConsolePair", "external_tls_unverified"},
		{"missingAddresses", "console_address_unverified"},
		{"invalidAddresses", "console_address_unverified"},
		{"unsupportedUser", "directory_inventory_unverified"},
		{"orphanSecret", "credential_unknown"},
		{"inconsistentUpdate", "update_transfer_unsupported"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			seed.test(t, tc.name, tc.blocker)
		})
	}
}

const (
	stageAgentURL   = "https://agents.example.test"
	stageConsoleURL = "https://console.example.test"
	stageDefaultURL = "https://default.example.test"
)

type stageSite struct {
	initializedSiteSeed
	admin, other, blocked store.User
	installation          string
	version               int64
}

func prepareStageSite(t *testing.T) stageSite {
	ctx := t.Context()
	s := newSeededSite(t)
	token := tokenLine.FindStringSubmatch(s.mustInit())[1]
	a := s.open()
	_, err := a.Auth.Bootstrap(ctx, vault.SecretString(token), "admin", vault.SecretString(store.NewID("test")))
	splitCheck(t, err)
	_, err = store.SetAgentConsoleAddress(ctx, a.DB.SQL(), stageAgentURL)
	splitCheck(t, err)
	version, err := store.SetServerConsoleAddress(ctx, a.DB.SQL(), stageConsoleURL, stageDefaultURL)
	splitCheck(t, err)
	admin, err := store.GetUserByName(ctx, a.DB.SQL(), "admin")
	splitCheck(t, err)
	other, err := a.Auth.CreateUser(ctx, admin.ID, "other-admin", vault.SecretString(store.NewID("test")), authz.Admin)
	splitCheck(t, err)
	blocked, err := a.Auth.CreateUser(ctx, admin.ID, "blocked-admin", vault.SecretString(store.NewID("test")), authz.Admin)
	splitCheck(t, err)
	splitCheck(t, store.SetUserDisabled(ctx, a.DB.SQL(), blocked.ID, true))
	id, _, err := store.GetInstance(ctx, a.DB.SQL())
	splitCheck(t, err)
	splitCheck(t, a.Close())
	return stageSite{s.closedSeed(), admin, other, blocked, id, version}
}

func (seed stageSite) test(t *testing.T, scenario, blocker string) {
	ctx := t.Context()
	s := seed.copySite(t)
	a := s.open()
	admin, other, blocked := seed.admin, seed.other, seed.blocked
	id, version := seed.installation, seed.version
	var err error
	intent := splitStageIntent{installation: id, tenant: store.NewID("tenant"), name: "Default", administrator: admin.ID}
	badPair := scenario == "mismatchedCA" || scenario == "mismatchedConsole"
	switch scenario {
	case "restrictedPolicy":
		_, err = a.DB.SQL().ExecContext(ctx, `UPDATE access_policy SET requests_disabled=1,grants_disabled=0,adoption_disabled=1,unassigned_disabled=1,windows_destinations_disabled=1,revision=17`)
	case "asksEveryTime":
		err = store.SetConfirmAgain(ctx, a.DB.SQL(), "always")
	case "mismatchedCA":
		_, err = a.DB.SQL().ExecContext(ctx, `UPDATE internal_ca SET cert_pem=(SELECT cert_pem FROM console_certificate)`)
	case "mismatchedConsole":
		_, err = a.DB.SQL().ExecContext(ctx, `UPDATE console_certificate SET cert_pem=(SELECT cert_pem FROM internal_ca)`)
	case "wrongCA":
		_, err = a.DB.SQL().ExecContext(ctx, `UPDATE internal_ca SET key_secret_id=?`, store.NewID("sec"))
	case "noConsolePair":
		_, err = a.DB.SQL().ExecContext(ctx, `DELETE FROM console_certificate; DELETE FROM secrets WHERE object_id='console-certificate'`)
	case "missingAddresses":
		_, err = a.DB.SQL().ExecContext(ctx, `DELETE FROM agent_console_address`)
	case "invalidAddresses":
		_, err = a.DB.SQL().ExecContext(ctx, `UPDATE agent_console_address SET saved_default=CAST(saved_default AS BLOB)`)
	case "orphanSecret":
		_, err = a.DB.SQL().ExecContext(ctx, `INSERT INTO secrets VALUES(?, 'fixture', 'unassigned', 1, zeroblob(0), zeroblob(0), 1)`, store.NewID("sec"))
	case "unsupportedUser":
		_, err = a.DB.SQL().ExecContext(ctx, `UPDATE users SET password_hash='' WHERE id=?`, blocked.ID)
	case "inconsistentUpdate":
		_, err = a.DB.SQL().ExecContext(ctx, `UPDATE platform_updates SET policy_revision='invalid' WHERE one=1`)
	case "occupied":
		schema, err := store.LatestSchemaVersion()
		splitCheck(t, err)
		splitCheck(t, store.CreateTenant(ctx, a.DB.SQL(), store.Tenant{ID: store.NewID("tenant"), Name: "Existing", Default: true, SchemaVersion: schema, Created: s.clk.Now()}))
	}
	splitCheck(t, err)
	splitCheck(t, a.Close())
	path := s.cfg.Database
	base := filepath.Dir(path)
	target := filepath.Join(base, splitStageDir, "platform.db")
	original, anchor := s.read(path), s.read(path+".audit-anchor")
	if blocker != "" {
		got, err := inspectCombined(ctx, s.cfg)
		splitCheck(t, err)
		if !slices.Contains(got, blocker) || !splitDestinationVacant(base) {
			t.Fatalf("offline inspection: want %s, got %v", blocker, got)
		}
	}
	ring, err := vault.Load(s.cfg.KEKFile, 1)
	splitCheck(t, err)
	defer ring.Zero()
	keys := &keystore.Keystore{Vault: ring, Clock: s.clk}
	lock, err := instancelock.AcquireOffline(path+".lock", nil)
	splitCheck(t, err)
	defer func() { splitCheck(t, lock.Release()) }()
	src, err := store.OpenReadOnly(ctx, path)
	splitCheck(t, err)
	defer func() { splitCheck(t, src.Close()) }()
	splitCheck(t, src.Tx(ctx, func(tx *sql.Tx) error {
		if blocker != "" {
			blockers, err := combinedBlockers(ctx, tx, path, keys)
			splitCheck(t, err)
			if !slices.Contains(blockers, blocker) {
				t.Fatalf("missing %s in %v", blocker, blockers)
			}
			if !errors.Is(stagePlatform(ctx, tx, path, keys, intent, nil), tenancy.ErrUnavailable) || !splitDestinationVacant(base) {
				t.Fatal("unsupported source allowed staging")
			}
			return nil
		}
		if badPair {
			if !errors.Is(stagePlatform(ctx, tx, path, keys, intent, nil), tenancy.ErrUnavailable) {
				t.Fatal("accepted mismatched certificate")
			}
			return nil
		}
		wrong := intent
		wrong.installation = store.NewID("inst")
		if !errors.Is(stagePlatform(ctx, tx, path, keys, wrong, nil), tenancy.ErrUnavailable) || !splitDestinationVacant(base) {
			t.Fatal("wrong installation reserved files")
		}
		wrong = intent
		wrong.administrator = store.NewID("usr")
		if !errors.Is(stagePlatform(ctx, tx, path, keys, wrong, nil), tenancy.ErrUnavailable) || !splitDestinationVacant(base) {
			t.Fatal("unknown root reserved files")
		}
		wrong.administrator = blocked.ID
		if !errors.Is(stagePlatform(ctx, tx, path, keys, wrong, nil), tenancy.ErrUnavailable) || !splitDestinationVacant(base) {
			t.Fatal("disabled administrator reserved files")
		}
		splitCheck(t, stagePlatform(ctx, tx, path, keys, intent, nil))
		if !errors.Is(stagePlatform(ctx, tx, path, keys, intent, nil), tenancy.ErrUnavailable) {
			t.Fatal("adopted prior attempt")
		}
		return nil
	}))
	if !bytes.Equal(original, s.read(path)) || !bytes.Equal(anchor, s.read(path+".audit-anchor")) {
		t.Fatal("changed source")
	}
	if _, err := os.Lstat(filepath.Join(base, "platform.db")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("published staging database")
	}
	if blocker != "" {
		if _, err := os.Lstat(filepath.Dir(target)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("reserved staging directory for rejected source")
		}
		return
	}
	if badPair {
		if st, err := os.Lstat(target); err != nil || !st.Mode().IsRegular() {
			t.Fatal("did not reach private staging")
		}
		return
	}
	stageLock, err := instancelock.AcquireOffline(target+".lock", nil)
	splitCheck(t, err)
	defer func() { splitCheck(t, stageLock.Release()) }()
	for _, wrong := range []splitStageIntent{
		{id, intent.tenant, intent.name, other.ID},
		{id, intent.tenant, "Other", admin.ID},
		{store.NewID("inst"), intent.tenant, intent.name, admin.ID},
		{id, store.NewID("tenant"), intent.name, admin.ID},
	} {
		splitCheck(t, src.Tx(ctx, func(tx *sql.Tx) error {
			if !errors.Is(verifyStagedPlatform(ctx, tx, target, keys, wrong, splitStageChecks{}, nil), tenancy.ErrUnavailable) {
				t.Fatal("accepted mismatched staging intent")
			}
			return nil
		}))
	}
	checkStaged := func() {
		staged, err := store.OpenReadOnly(ctx, target)
		splitCheck(t, err)
		defer func() { splitCheck(t, staged.Close()) }()
		cellRing, err := keys.LoadTenantVault(ctx, staged, intent.tenant)
		splitCheck(t, err)
		cellRing.Zero()
		splitCheck(t, staged.Tx(ctx, func(tx *sql.Tx) error {
			got := inspectSplitDatabase(ctx, tx, target, keys)
			if !got.Verified || got.InstanceID != id || got.Role != (store.DatabaseRole{Role: "platform", Preparing: true}) {
				t.Fatal("unverified staging database")
			}
			if scenario == "restrictedPolicy" {
				var preserved bool
				splitCheck(t, tx.QueryRowContext(ctx, `SELECT count(*)=1 FROM access_policy WHERE requests_disabled=1 AND grants_disabled=0 AND adoption_disabled=1 AND unassigned_disabled=1 AND windows_destinations_disabled=1 AND revision=17`).Scan(&preserved))
				if !preserved {
					t.Fatal("staging lost stored policy values")
				}
			}
			again, err := store.ConfirmAgain(ctx, tx)
			splitCheck(t, err)
			if want := map[bool]string{true: "always", false: "1h"}[scenario == "asksEveryTime"]; authn.ConfirmAgain(again, "") != want {
				t.Fatalf("the platform asks after %q", again)
			}
			link, rev, err := store.GetAgentConsoleAddress(ctx, tx)
			splitCheck(t, err)
			origin, saved, err := store.GetServerConsoleAddress(ctx, tx)
			splitCheck(t, err)
			if link != stageAgentURL || rev != version || origin != stageConsoleURL || saved != stageDefaultURL {
				t.Fatal("address preferences or concurrency version changed")
			}
			for _, want := range []store.User{admin, other, blocked} {
				var same bool
				splitCheck(t, tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND username=? AND role=? AND disabled=?)`, want.ID, want.Username, want.Role, want.ID == blocked.ID).Scan(&same))
				if !same {
					t.Fatal("local identity or disabled state changed")
				}
			}
			row, err := store.GetTenant(ctx, tx, intent.tenant)
			splitCheck(t, err)
			if !row.Default || row.Generation != 1 || row.Name != intent.name {
				t.Fatal("wrong default tenant")
			}
			for _, target := range []string{store.PlatformTarget, intent.tenant} {
				members, err := store.ListTenantMembers(ctx, tx, target)
				splitCheck(t, err)
				want := map[string]bool{admin.ID: true, other.ID: true}
				if target == intent.tenant {
					want[blocked.ID] = true
				}
				for _, member := range members {
					if !want[member.UserID] || member.Role != "admin" {
						t.Fatal("unexpected initial grant")
					}
					delete(want, member.UserID)
				}
				if len(want) != 0 {
					t.Fatal("missing initial grant")
				}
			}
			var n int
			splitCheck(t, tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM tenant_role_mappings)+(SELECT count(*) FROM sign_in_flows)+(SELECT count(*) FROM sessions)+(SELECT count(*) FROM audit_log WHERE action NOT IN ('platform.preparing','access.prepared'))`).Scan(&n))
			if n != 0 {
				t.Fatal("copied source history or published access")
			}
			return nil
		}))
	}
	checkStaged()
	change := func(label string, valid bool, mutate func(*store.DB) error) {
		t.Helper()
		writable, err := store.OpenExisting(ctx, target)
		splitCheck(t, err)
		splitCheck(t, errors.Join(mutate(writable), writable.Close()))
		splitCheck(t, src.Tx(ctx, func(tx *sql.Tx) error {
			err := verifyStagedPlatform(ctx, tx, target, keys, intent, splitStageChecks{}, nil)
			if valid {
				return err
			}
			if !errors.Is(err, tenancy.ErrUnavailable) {
				t.Fatalf("accepted %s", label)
			}
			return nil
		}))
	}
	update := func(query string, args ...any) func(*store.DB) error {
		return func(db *store.DB) error {
			_, err := db.SQL().ExecContext(ctx, query, args...)
			return err
		}
	}
	const grant = `UPDATE tenant_members SET role=? WHERE user_id=? AND target=?`
	change("changed default grant", false, update(grant, "viewer", other.ID, intent.tenant))
	change("original grant", true, update(grant, "admin", other.ID, intent.tenant))
	flipDaily := update(`UPDATE platform_updates SET daily=1-daily WHERE one=1`)
	change("changed update policy", false, flipDaily)
	change("original update policy", true, flipDaily)
	// Even an identical URL saved again changes the concurrency token.
	change("changed address revision", false, func(db *store.DB) error {
		_, err := store.SetAgentConsoleAddress(ctx, db.SQL(), stageAgentURL)
		return err
	})
	change("original revision", true, update(`UPDATE agent_console_address SET version=?`, version))
	// A second validly chained access event is not a fresh preparation.
	change("additional preparation event", false, func(db *store.DB) error {
		return audit.New(db, s.clk).Append(ctx, audit.Event{Actor: other.ID, Action: "access.prepared", ObjectType: "tenant", ObjectID: intent.tenant})
	})
}
