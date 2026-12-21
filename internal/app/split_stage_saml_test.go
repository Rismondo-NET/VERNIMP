package app

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/idfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Exercise settings, mixed user transfer and the first registry, not activation.
func TestSplitSAMLProxyStage(t *testing.T) {
	t.Parallel()
	prepareProxyStage(t, proxyMixed)
}

func TestSplitSAMLProxyEmpty(t *testing.T) {
	t.Parallel()
	prepareProxyStage(t, proxyEmpty)
}

type proxyScenario int

const (
	proxyMixed proxyScenario = iota
	proxyEmpty
	proxyForExchange
)

type proxyStageFixture struct {
	site   *site
	path   string
	intent splitStageIntent
	want   splitSAMLExpectation
	idp    *samldouble.IdP
	head   audit.Head
}

func prepareProxyStage(t *testing.T, scenario proxyScenario) proxyStageFixture {
	t.Helper()
	ctx := t.Context()
	s := newSeededSite(t)
	token := tokenLine.FindStringSubmatch(s.mustInit())[1]
	a := s.open()
	_, err := a.Auth.Bootstrap(ctx, vault.SecretString(token), "admin", vault.SecretString(store.NewID("test")))
	splitCheck(t, err)
	id, _, err := store.GetInstance(ctx, a.DB.SQL())
	splitCheck(t, err)
	tenant := idfixture.UUID(101)
	const host = "console.proxy.example.test"
	const origin = "https://" + host
	const acs = origin + authn.SignInCallbackPath
	cfg := Config{Listen: ":443", PublicURL: "https://default.example.test", AllowedHosts: []string{host}}
	_, err = store.SetAgentConsoleAddress(ctx, a.DB.SQL(), "https://agents.example.test")
	splitCheck(t, err)
	_, err = store.SetServerConsoleAddress(ctx, a.DB.SQL(), origin, cfg.PublicURL)
	splitCheck(t, err)
	idp := samldouble.New(t, tenant, s.clk.Now())
	expected := store.SignInSettings{Active: true, Protocol: store.SignInProtocolSAML, Version: 4, Updated: store.T(store.Ms(s.clk.Now())), TenantID: tenant, SAMLEntityID: "https://audience.example.test/application", SAMLSigningCertificate: idp.CertificatePEM(), LocalSignIn: store.LocalSignInBreakGlass, SessionMinutes: store.DefaultSessionMinutes, LoginLabel: "Directory"}
	group := store.GroupRole{Group: idfixture.UUID(31), DisplayName: "First administrators", Role: "admin"}
	expected.Roles = &store.EntraRoles{GroupMapping: true, Groups: []store.GroupRole{group}}
	var actor string
	splitCheck(t, a.DB.SQL().QueryRowContext(ctx, `SELECT id FROM users WHERE username='admin'`).Scan(&actor))
	splitCheck(t, store.PutSignInSettings(ctx, a.DB.SQL(), expected))
	accounts := []store.SplitSAMLAccount{
		{UserID: "usr_000000000000000000000001", IDPTenant: tenant, IDPSubject: idfixture.UUID(21), State: store.SplitSAMLAccountEnabled},
		{UserID: "usr_000000000000000000000002", IDPTenant: tenant, IDPSubject: idfixture.UUID(22), State: store.SplitSAMLAccountDisabled},
	}
	wrongAdmin := accounts[0].UserID
	if scenario == proxyEmpty {
		accounts = []store.SplitSAMLAccount{}
	}
	for _, account := range accounts {
		splitCheck(t, store.CreateUser(ctx, a.DB.SQL(), store.User{
			ID: account.UserID, Username: authn.SourceDirectory + ":" + tenant + ":" + account.IDPSubject,
			IDPTenant: tenant, IDPSubject: account.IDPSubject, Role: "admin", Created: s.clk.Now(),
			Disabled: account.State == store.SplitSAMLAccountDisabled,
		}))
	}
	if len(accounts) > 0 {
		splitCheck(t, store.RecordDirectoryVerification(ctx, a.DB.SQL(), accounts[0].UserID, s.clk.Now()))
	}
	splitCheck(t, a.Close())
	blockers, err := inspectCombined(ctx, s.cfg)
	splitCheck(t, err)
	if !slices.Contains(blockers, "directory_login_unsupported") {
		t.Fatalf("directory transfer not blocked: %v", blockers)
	}
	path := filepath.Join(t.TempDir(), "platform.db")
	locks, err := instancelock.AcquireOfflineSet(path+".lock", []string{s.cfg.Database + ".lock"}, nil)
	splitCheck(t, err)
	defer func() { splitCheck(t, locks.Release()) }()
	ring, err := vault.Load(s.cfg.KEKFile, 1)
	splitCheck(t, err)
	defer ring.Zero()
	keys := &keystore.Keystore{Vault: ring, Clock: s.clk}
	dbfixture.Seed(t, path)
	db, err := store.Open(ctx, path)
	splitCheck(t, err)
	closed := false
	defer func() {
		if !closed {
			splitCheck(t, db.Close())
		}
	}()
	splitCheck(t, keys.CheckKEK(ctx, db))
	source := func(fn func(*sql.Tx) error) error {
		r, err := store.OpenReadOnly(ctx, s.cfg.Database)
		if err != nil {
			return err
		}
		return errors.Join(r.Tx(ctx, fn), r.Close())
	}
	checkURL := func(tx *sql.Tx, c Config, settings store.SignInSettings) error {
		row, err := readSplitAddresses(ctx, tx)
		if err != nil {
			return err
		}
		base, err := notify.PublicURL(c.PublicURL)
		if err != nil {
			return err
		}
		actual := signInRedirect(effectiveConsoleURL(c, base, row.server, row.base), c)
		if actual != acs {
			return store.ErrConflict
		}
		return authn.ValidateSplitSAMLSettings(settings, actual, s.clk)
	}
	splitCheck(t, source(func(src *sql.Tx) error {
		return db.Tx(ctx, func(dst *sql.Tx) error {
			splitCheck(t, store.SetDatabaseRole(ctx, dst, store.DatabaseRole{Role: "combined"}, store.DatabaseRole{Role: "platform", Preparing: true}))
			splitCheck(t, store.CreateInstance(ctx, dst, id, s.clk.Now()))
			splitCheck(t, store.StageSplitAuthority(ctx, src, dst))
			splitCheck(t, store.StageSplitUpdates(ctx, src, dst))
			splitCheck(t, store.StageSplitAccessPolicy(ctx, src, dst, id))
			return stageConsoleAddresses(ctx, src, dst)
		})
	}))
	afterInsert := errors.New("rollback after settings insert")
	stage := func(t *testing.T, name string) error {
		c, want, installation := cfg, expected, id
		switch name {
		case "host":
			c.AllowedHosts = nil
		case "default":
			c.PublicURL = "https://changed.example.test"
		case "port":
			c.Listen = ":8443"
		case "issuer":
			want.TenantID = idfixture.UUID(103)
		case "entity":
			want.SAMLEntityID = "https://other.example.test"
		case "certificate":
			want.SAMLSigningCertificate = samldouble.New(t, tenant, s.clk.Now()).CertificatePEM()
		case "invalid":
			want.SAMLSigningCertificate = ""
		case "version":
			want.Version++
		case "installation":
			installation = store.NewID("inst")
		}
		return source(func(src *sql.Tx) error {
			return db.Tx(ctx, func(dst *sql.Tx) error {
				if name == "policy" {
					_, err := dst.ExecContext(ctx, `UPDATE access_policy SET revision=revision+1`)
					if err != nil {
						return err
					}
				}
				for _, tx := range []*sql.Tx{src, dst} {
					if err := checkURL(tx, c, want); err != nil {
						return err
					}
				}
				if err := store.StageSplitSAMLSettings(ctx, src, dst, installation, authn.SourceDirectory, want); err != nil {
					return err
				}
				if name == "rollback" {
					return afterInsert
				}
				return nil
			})
		})
	}
	if scenario == proxyMixed {
		for _, name := range []string{"host", "default", "port", "issuer", "entity", "certificate", "invalid", "version", "installation", "policy", "rollback"} {
			t.Run(name, func(t *testing.T) {
				wantErr := store.ErrConflict
				if name == "rollback" {
					wantErr = afterInsert
				}
				if !errors.Is(stage(t, name), wantErr) {
					t.Fatal("expected refusal")
				}
				var n int
				splitCheck(t, db.SQL().QueryRowContext(ctx, `SELECT count(*) FROM sign_in_settings`).Scan(&n))
				if n != 0 {
					t.Fatal("settings escaped rollback")
				}
			})
		}
	}
	splitCheck(t, stage(t, "valid"))
	splitCheck(t, source(func(src *sql.Tx) error {
		r, err := store.OpenReadOnly(ctx, path)
		if err != nil {
			return err
		}
		return errors.Join(r.Tx(ctx, func(dst *sql.Tx) error {
			for _, tx := range []*sql.Tx{src, dst} {
				if err := checkURL(tx, cfg, expected); err != nil {
					return err
				}
			}
			return store.CheckStagedSplitSAMLSettings(ctx, src, dst, id, authn.SourceDirectory, expected)
		}), r.Close())
	}))
	transfer := func(want []store.SplitSAMLAccount, rollback bool) error {
		return source(func(src *sql.Tx) error {
			w, err := store.OpenExisting(ctx, path)
			if err != nil {
				return err
			}
			return errors.Join(w.Tx(ctx, func(dst *sql.Tx) error {
				if err := checkURL(dst, cfg, expected); err != nil {
					return err
				}
				if err := store.StageSplitSAMLAccounts(ctx, src, dst, id, authn.SourceDirectory, expected, want); err != nil {
					return err
				}
				if rollback {
					return afterInsert
				}
				return nil
			}), w.Close())
		})
	}
	splitCheck(t, source(func(src *sql.Tx) error {
		actual, err := store.ReadSplitSAMLAccounts(ctx, src, id, authn.SourceDirectory, tenant)
		if err != nil || actual == nil || !slices.Equal(actual, accounts) {
			return store.ErrConflict
		}
		return nil
	}))
	if len(accounts) > 0 {
		if !errors.Is(transfer(accounts[:1], false), store.ErrConflict) {
			t.Fatal("accepted missing disabled identity")
		}
		if !errors.Is(transfer(accounts, true), afterInsert) {
			t.Fatal("did not reach account rollback")
		}
		splitCheck(t, transfer(accounts, false))
	}
	checkUsers := func(src *sql.Tx, withLocals bool) error {
		r, err := store.OpenReadOnly(ctx, path)
		if err != nil {
			return err
		}
		return errors.Join(r.Tx(ctx, func(dst *sql.Tx) error {
			check := store.CheckStagedSplitSAMLAccounts
			if withLocals {
				check = store.CheckStagedSplitSAMLUsers
			}
			if err := check(ctx, src, dst, id, authn.SourceDirectory, expected, accounts); err != nil {
				return err
			}
			for _, account := range accounts {
				u, err := store.GetUserByIdentity(ctx, dst, tenant, account.IDPSubject)
				if err != nil || u.ID != account.UserID || u.Disabled != (account.State == store.SplitSAMLAccountDisabled) || u.Role != store.RequestOnlyRole {
					return store.ErrConflict
				}
			}
			var clean bool
			err := dst.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT 1 FROM users WHERE directory_verified_ms IS NOT NULL)
				AND NOT EXISTS(SELECT 1 FROM sessions) AND NOT EXISTS(SELECT 1 FROM tenant_members)
				AND NOT EXISTS(SELECT 1 FROM tenant_role_mappings)
				AND NOT EXISTS(SELECT 1 FROM platform_verified_groups)`).Scan(&clean)
			if err != nil || !clean {
				return store.ErrConflict
			}
			var present bool
			if err := dst.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND username='admin' AND role='admin' AND disabled=0 AND idp_subject='')`, actor).Scan(&present); err != nil || present != withLocals {
				return store.ErrConflict
			}
			return checkURL(dst, cfg, expected)
		}), r.Close())
	}
	afterLocalInsert := errors.New("rollback after local insert")
	stageLocals := func(rollback bool) error {
		return source(func(src *sql.Tx) error {
			if err := checkUsers(src, false); err != nil {
				return err
			}
			w, err := store.OpenExisting(ctx, path)
			if err != nil {
				return err
			}
			return errors.Join(w.Tx(ctx, func(dst *sql.Tx) error {
				if err := checkURL(dst, cfg, expected); err != nil {
					return err
				}
				if err := store.StageSplitSAMLLocalUsers(ctx, src, dst, id, authn.SourceDirectory, expected, accounts); err != nil {
					return err
				}
				if rollback {
					return afterLocalInsert
				}
				return nil
			}), w.Close())
		})
	}
	if err := stageLocals(true); !errors.Is(err, afterLocalInsert) {
		t.Fatalf("did not reach local rollback: %v", err)
	}
	splitCheck(t, source(func(src *sql.Tx) error { return checkUsers(src, false) }))
	splitCheck(t, stageLocals(false))
	splitCheck(t, source(func(src *sql.Tx) error { return checkUsers(src, true) }))
	if !errors.Is(source(func(src *sql.Tx) error { return checkUsers(src, false) }), store.ErrConflict) {
		t.Fatal("external-only readback accepted the mixed stage")
	}

	first := store.NewID("tenant")
	service := authn.New(db, s.clk, audit.New(db, s.clk))
	if !errors.Is(service.PrepareMigrationAccess(ctx, first, "First", wrongAdmin), authn.ErrSignInConflict) {
		t.Fatal("external account did not trigger atomic refusal")
	}
	splitCheck(t, source(func(src *sql.Tx) error { return checkUsers(src, true) }))
	intent := splitStageIntent{installation: id, tenant: first, name: "First", administrator: actor}
	journal := audit.New(db, s.clk)
	splitCheck(t, db.Tx(ctx, func(tx *sql.Tx) error { return intent.recordPreparing(ctx, tx, journal) }))
	// This fixture verifies the separate guest profile with a single local platform administrator.
	splitCheck(t, authn.New(db, s.clk, journal).PrepareMigrationAccess(ctx, first, intent.name, actor))
	splitCheck(t, keys.CreateTenantKey(ctx, db, first))
	envelope, err := splitCellEnvelope(ctx, db.SQL(), first)
	splitCheck(t, err)
	platform := &App{Config: Config{Database: path}, Cell: &tenancy.Cell{DB: db, Keys: keys, Audit: journal}}
	want := splitSAMLExpectation{settings: expected, accounts: accounts, config: cfg, acs: acs}
	read := func(input *splitSAMLExpectation) (stagedObservation, error) {
		var result stagedObservation
		err := source(func(src *sql.Tx) error {
			return verifyStagedPlatform(ctx, src, path, keys, intent, splitStageChecks{saml: input}, &result)
		})
		return result, err
	}
	refuse := func(input *splitSAMLExpectation) {
		t.Helper()
		if result, err := read(input); !errors.Is(err, tenancy.ErrUnavailable) || result != (stagedObservation{}) {
			t.Fatal("unexpected platform evidence")
		}
	}
	splitCheck(t, platform.writeAnchor(ctx))
	closed = true
	splitCheck(t, db.Close())
	anchor := path + ".audit-anchor"
	splitCheck(t, os.Rename(anchor, anchor+".held"))
	refuse(&want)
	splitCheck(t, os.Rename(anchor+".held", anchor))
	refuse(nil) // Local-only verification must not accept SAML.
	wrong := want
	wrong.acs = "https://agents.example.test" + authn.SignInCallbackPath
	refuse(&wrong)
	wrong = want
	wrong.accounts = nil
	if len(accounts) > 0 {
		wrong.accounts = accounts[:1]
	}
	refuse(&wrong)
	result, err := read(&want)
	splitCheck(t, err)
	if result.envelope != envelope || result.head.Seq != 2 || result.head.Rows != 2 {
		t.Fatal("unexpected prepared key or audit head")
	}
	r, err := store.OpenReadOnly(ctx, path)
	splitCheck(t, err)
	defer func() { splitCheck(t, r.Close()) }()
	splitCheck(t, r.Tx(ctx, func(dst *sql.Tx) error {
		if err := source(func(src *sql.Tx) error {
			if err := checkURL(src, cfg, expected); err != nil {
				return err
			}
			if !errors.Is(store.CheckSplitSAMLAccess(ctx, src, dst, id, authn.SourceDirectory, expected, accounts, first, wrongAdmin), store.ErrConflict) {
				t.Fatal("readback accepted external administrator")
			}
			return store.CheckSplitSAMLAccess(ctx, src, dst, id, authn.SourceDirectory, expected, accounts, first, actor)
		}); err != nil {
			return err
		}
		observed, err := splitCellEnvelope(ctx, dst, first)
		if err != nil || observed != envelope || !intent.matchesPreparation(ctx, dst) {
			return store.ErrConflict
		}
		for _, target := range []string{first, store.PlatformTarget} {
			members, err := store.ListTenantMembers(ctx, dst, target)
			if err != nil || len(members) != 1 || members[0].UserID != actor || members[0].Role != "admin" {
				return store.ErrConflict
			}
		}
		rows, err := store.AllRoleMappings(ctx, dst)
		if err != nil || len(rows) != 1 || rows[0].Target != first || rows[0].Kind != "group" || rows[0].Value != group.Group || rows[0].Source != authn.SourceDirectory || rows[0].Role != group.Role || rows[0].DisplayName != group.DisplayName {
			return store.ErrConflict
		}
		return checkURL(dst, cfg, expected)
	}))
	return proxyStageFixture{s, path, intent, want, idp, result.head}
}
