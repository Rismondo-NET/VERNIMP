package store

import (
	"database/sql"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
)

type samlAccountStage struct {
	source, target *DB
	id             string
	settings       SignInSettings
	want           []SplitSAMLAccount
}

// Cache bytes only before the first staging transaction. No handles, test
// contexts, readers or staged results survive initialization. Each caller
// owns both files and its expectation slice, even under t.Parallel.
var samlAccountSeed struct {
	once           sync.Once
	source, target []byte
	id             string
	settings       SignInSettings
	want           []SplitSAMLAccount
}

func initialSAMLAccounts(t *testing.T) samlAccountStage {
	t.Helper()
	seed := &samlAccountSeed
	seed.once.Do(func() {
		source, target, id, settings := samlStagePair(t)
		if settings.Roles != nil {
			t.Fatal("expected initial SAML settings without a shared role policy")
		}
		want := seedSAMLAccounts(t, source)
		seedSAMLAccountFacts(t, source, want)
		migrationFixtures(t, source, `UPDATE users SET created_ms=37 WHERE disabled=1 AND idp_subject<>''`)
		seed.source = takeSplitImage(t, inactiveFixture{}, source).data
		seed.target = takeSplitImage(t, inactiveFixture{}, target).data
		seed.id, seed.settings, seed.want = id, settings, want
	})
	if seed.id == "" {
		t.Fatal("SAML fixture initialization failed")
	}
	return samlAccountStage{
		source: openStoreImage(t, seed.source), target: openStoreImage(t, seed.target),
		id: seed.id, settings: seed.settings, want: slices.Clone(seed.want),
	}
}

func newSAMLAccountStage(t *testing.T) samlAccountStage {
	t.Helper()
	f := initialSAMLAccounts(t)
	f.stageSettings(t)
	return f
}

func (f samlAccountStage) stageSettings(t *testing.T) {
	t.Helper()
	ctx := t.Context()
	from, writer := splitUsersReader(t, f.source), inventoryTx(t, f.target.SQL())
	samlStagePrior(t, from, writer, f.id)
	platformOK(t, StageSplitSAMLSettings(ctx, from, writer, f.id, cellTestDirectory, f.settings))
	before := transientChanges(t, writer)
	stage := f.stage
	if len(f.want) == 0 {
		stage = f.stageLocal
	}
	if stage(t, from, writer) != ErrConflict || transientChanges(t, writer) != before {
		t.Fatal("accepted uncommitted settings")
	}
	platformOK(t, writer.Commit())
	platformOK(t, from.Rollback())
	fresh, staged := splitUsersReader(t, f.source), splitUsersReader(t, f.target)
	platformOK(t, CheckStagedSplitSAMLSettings(ctx, fresh, staged, f.id, cellTestDirectory, f.settings))
	platformOK(t, staged.Rollback())
	platformOK(t, fresh.Rollback())
}

func (f samlAccountStage) writerDB(t *testing.T) *DB {
	t.Helper()
	db, err := OpenExisting(t.Context(), f.target.Path())
	platformOK(t, err)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func (f samlAccountStage) stage(t *testing.T, from, writer *sql.Tx) error {
	t.Helper()
	return StageSplitSAMLAccounts(t.Context(), from, writer, f.id, cellTestDirectory, f.settings, f.want)
}

func (f samlAccountStage) check(t *testing.T, from, to *sql.Tx) error {
	t.Helper()
	return CheckStagedSplitSAMLAccounts(t.Context(), from, to, f.id, cellTestDirectory, f.settings, f.want)
}

func TestStageSplitSAMLAccounts(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newSAMLAccountStage(t)
	from, pinned := splitUsersReader(t, f.source), splitUsersReader(t, f.target)
	splitUsersCount(t, pinned, 0)
	writer := inventoryTx(t, f.writerDB(t).SQL())
	platformOK(t, f.stage(t, from, writer))
	if transientChanges(t, writer) != int64(len(f.want)) || transientChanges(t, from) != 0 || f.check(t, from, writer) != ErrConflict {
		t.Fatal("unexpected writes or accepted writer as fresh reader")
	}
	splitUsersCount(t, splitUsersReader(t, f.target), 0)
	platformOK(t, writer.Commit())
	from, fresh := splitUsersReader(t, f.source), splitUsersReader(t, f.target)
	if f.check(t, from, pinned) != ErrConflict || CheckStagedSplitSAMLSettings(ctx, from, fresh, f.id, cellTestDirectory, f.settings) != ErrConflict ||
		CheckSplitUsers(ctx, from) != ErrConflict {
		t.Fatal("accepted old snapshot or relaxed an earlier gate")
	}
	platformOK(t, f.check(t, from, fresh))
	splitUsersCount(t, fresh, len(f.want))
	for _, a := range f.want {
		u, err := GetUser(ctx, fresh, a.UserID)
		disabled := a.State == SplitSAMLAccountDisabled
		created := int64(2)
		if disabled {
			created = 37
		}
		if err != nil || u.ID != a.UserID || !u.External() || u.IDPTenant != a.IDPTenant || u.IDPSubject != a.IDPSubject ||
			u.Username != cellTestDirectory+":"+a.IDPTenant+":"+a.IDPSubject || u.Disabled != disabled || Ms(u.Created) != created ||
			u.Role != RequestOnlyRole || u.Retired || u.DisplayName != "" || u.IDPLogin != "" || u.PasswordHash != "" {
			t.Fatal("incorrect identity, placeholder or account state")
		}
	}
	if !inactiveCheck(ctx, fresh, `SELECT NOT EXISTS(SELECT 1 FROM users WHERE directory_verified_ms IS NOT NULL)
		AND NOT EXISTS(SELECT 1 FROM tenants) AND NOT EXISTS(SELECT 1 FROM tenant_members)
		AND NOT EXISTS(SELECT 1 FROM tenant_role_mappings) AND NOT EXISTS(SELECT 1 FROM platform_verified_groups)
		AND NOT EXISTS(SELECT 1 FROM team_member_sources) AND NOT EXISTS(SELECT 1 FROM verified_team_groups)
		AND NOT EXISTS(SELECT 1 FROM sessions) AND NOT EXISTS(SELECT 1 FROM sign_in_flows)
		AND NOT EXISTS(SELECT 1 FROM mcp_tokens) AND NOT EXISTS(SELECT 1 FROM audit_log)
		AND EXISTS(SELECT 1 FROM database_role WHERE role='platform' AND preparing=1)`) ||
		!inactiveCheck(ctx, from, `SELECT (SELECT count(*) FROM verified_team_groups)=5 AND EXISTS(SELECT 1 FROM sessions)
		AND EXISTS(SELECT 1 FROM users WHERE directory_verified_ms=5 AND role='admin' AND display_name<>'')`) ||
		transientChanges(t, fresh) != 0 || transientChanges(t, from) != 0 {
		t.Fatal("unexpected authority, history, or source change")
	}
	replay := inventoryTx(t, f.writerDB(t).SQL())
	if f.stage(t, from, replay) != ErrConflict || transientChanges(t, replay) != 0 {
		t.Fatal("accepted replay")
	}
}

func changeEmptySAMLUsersType(t *testing.T, target *DB, old, replacement string) {
	t.Helper()
	ctx := t.Context()
	splitUsersCount(t, target.SQL(), 0)
	var ddl, dependents string
	platformOK(t, target.SQL().QueryRowContext(ctx, `SELECT sql FROM sqlite_schema WHERE name='users'`).Scan(&ddl))
	platformOK(t, target.SQL().QueryRowContext(ctx, `SELECT group_concat(sql,';') FROM sqlite_schema
		WHERE tbl_name='users' AND type IN ('index','trigger') AND sql IS NOT NULL`).Scan(&dependents))
	if strings.Count(ddl, old) != 1 {
		t.Fatal("unexpected users fixture layout")
	}
	migrationFixtures(t, target, `DROP TABLE users; `+strings.Replace(ddl, old, replacement, 1)+`; `+dependents)
}

func TestStageSplitSAMLAccountsRollback(t *testing.T) {
	t.Parallel()
	for _, fault := range []string{"insert", "readback", "downstream"} {
		t.Run(fault, func(t *testing.T) {
			ctx := t.Context()
			f := newSAMLAccountStage(t)
			stop := errors.New("synthetic downstream failure")
			wantErr, writes := error(ErrConflict), int64(len(f.want))
			switch fault {
			case "insert":
				// The second row conflicts with the first, not with a pre-existing user.
				migrationFixtures(t, f.target, `CREATE UNIQUE INDEX fixture ON users(idp_tenant)`)
				writes = 1
			case "readback":
				// All inserts succeed, but one column in this disposable table
				// coerces the timestamp. Retain all original indexes and triggers.
				changeEmptySAMLUsersType(t, f.target, "created_ms INTEGER", "created_ms TEXT")
			case "downstream":
				wantErr = stop
			}
			from := splitUsersReader(t, f.source)
			err := f.writerDB(t).Tx(ctx, func(writer *sql.Tx) error {
				err := f.stage(t, from, writer)
				if transientChanges(t, writer) != writes {
					t.Fatal("wrong failure boundary")
				}
				if err != nil {
					return err
				}
				return stop
			})
			if err != wantErr {
				t.Fatal("unexpected failure result")
			}
			fresh := splitUsersReader(t, f.target)
			splitUsersCount(t, fresh, 0)
			platformOK(t, CheckStagedSplitSAMLSettings(ctx, from, fresh, f.id, cellTestDirectory, f.settings))
		})
	}
}
