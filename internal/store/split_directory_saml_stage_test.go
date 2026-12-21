package store

import (
	"database/sql"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// Only invented public placeholders and inert envelope-shaped blobs.
func samlStagePair(t *testing.T) (*DB, *DB, string, SignInSettings) {
	t.Helper()
	ctx := t.Context()
	source, target := open(t), open(t)
	id := NewID("inst")
	migrationFixtures(t, source, splitAuthorityCA+splitAuthorityConsole+secretPlanProbe+`
		UPDATE secrets SET wrapped_dek=randomblob(60),ciphertext=randomblob(45);
		UPDATE platform_updates SET daily=0;`+splitUsersFixture+`;`+splitAccessSession)
	_, err := source.SQL().ExecContext(ctx, `UPDATE instance SET instance_id=?`, id)
	platformOK(t, err)
	setPolicyFixture(t, source, AccessPolicy{Revision: 3, GrantsDisabled: true})
	platformOK(t, CreateInstance(ctx, target.SQL(), id, T(2)))
	platformOK(t, SetDatabaseRole(ctx, target.SQL(), DatabaseRole{Role: "combined"}, DatabaseRole{Role: "platform", Preparing: true}))
	migrationFixtures(t, target, `INSERT INTO secrets VALUES('sec_eeeeeeeeeeeeeeeeeeeeeeee','kek-check','kek-check',2,zeroblob(60),zeroblob(45),8)`)
	s := samlInventoryFixture()
	s.Active = true
	platformOK(t, PutSignInSettings(ctx, source.SQL(), s))
	return source, target, id, s
}

func samlStagePrior(t *testing.T, from, writer *sql.Tx, id string) {
	t.Helper()
	ctx := t.Context()
	platformOK(t, StageSplitAuthority(ctx, from, writer))
	platformOK(t, StageSplitUpdates(ctx, from, writer))
	platformOK(t, StageSplitAccessPolicy(ctx, from, writer, id))
}

func TestStageSplitSAMLSettings(t *testing.T) {
	for _, mode := range []string{"legacy", "mapping"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			source, target, id, s := samlStagePair(t)
			if mode == "mapping" {
				s.Version, s.SessionMinutes, s.LocalSignIn, s.LoginLabel = 27, 720, LocalSignInAll, "Anmeldung Ä"
				s.SAMLSigningCertificate += "\r\n"
				s.Roles = &EntraRoles{GroupMapping: true, Groups: []GroupRole{{Group: directoryGroup, DisplayName: "A & B", Role: "viewer"}}}
				platformOK(t, PutSignInSettings(ctx, source.SQL(), s))
				migrationFixtures(t, source, samlFixtureUser+`UPDATE users SET directory_verified_ms=1 WHERE id='external';
					INSERT INTO teams(id,name) VALUES('t','Fixture');
					INSERT INTO team_member_sources VALUES('t','entra','`+directoryGroup+`','read');
					INSERT INTO verified_team_groups VALUES('external','entra','`+directoryGroup+`');`)
			}
			from, writer := splitUsersReader(t, source), inventoryTx(t, target.SQL())
			samlStagePrior(t, from, writer, id)
			if mode == "legacy" {
				platformOK(t, StageSplitUsers(ctx, from, writer))
			}
			pinned := splitUsersReader(t, target)
			checkStagedPolicyRow(t, pinned, AccessPolicy{Revision: 1})
			before := transientChanges(t, writer)
			platformOK(t, StageSplitSAMLSettings(ctx, from, writer, id, cellTestDirectory, s))
			if StageSplitSAMLSettings(ctx, from, writer, id, cellTestDirectory, s) != ErrConflict ||
				CheckStagedSplitSAMLSettings(ctx, from, writer, id, cellTestDirectory, s) != ErrConflict ||
				transientChanges(t, writer) != before+1 || transientChanges(t, from) != 0 {
				t.Fatal("expected one write and no replay or writer readback")
			}
			if _, err := GetSignInSettings(ctx, splitUsersReader(t, target)); err != ErrNotFound {
				t.Fatal("uncommitted settings visible")
			}
			platformOK(t, writer.Commit())
			fresh := splitUsersReader(t, target)
			if CheckStagedSplitSAMLSettings(ctx, from, pinned, id, cellTestDirectory, s) != ErrConflict {
				t.Fatal("pre-staging snapshot accepted")
			}
			platformOK(t, CheckStagedSplitSAMLSettings(ctx, from, fresh, id, cellTestDirectory, s))
			got, err := GetSignInSettings(ctx, fresh)
			if err != nil || !reflect.DeepEqual(got, s) || transientChanges(t, fresh) != 0 ||
				!inactiveCheck(ctx, fresh, `SELECT NOT EXISTS(SELECT 1 FROM sessions) AND NOT EXISTS(SELECT 1 FROM verified_team_groups)
				AND NOT EXISTS(SELECT 1 FROM platform_verified_groups) AND NOT EXISTS(SELECT 1 FROM audit_log)
				AND EXISTS(SELECT 1 FROM database_role WHERE role='platform' AND preparing=1)`) {
				t.Fatal("unexpected projection, activity or readback mutation")
			}
			if mode == "mapping" {
				splitUsersCount(t, fresh, 0)
				if CheckSplitUsers(ctx, from) != ErrConflict {
					t.Fatal("external identities admitted to local staging")
				}
			} else {
				splitUsersCount(t, fresh, 6)
			}
			checkAuthorityCounts(t, fresh, 1, 1)
			platformOK(t, CheckStagedSplitAuthority(ctx, from, fresh))
		})
	}
}

func TestStageSplitSAMLSettingsRollback(t *testing.T) {
	ctx := t.Context()
	source, target, id, s := samlStagePair(t)
	from := splitUsersReader(t, source)
	stop := errors.New("synthetic downstream failure")
	err := target.Tx(ctx, func(writer *sql.Tx) error {
		samlStagePrior(t, from, writer, id)
		if err := StageSplitSAMLSettings(ctx, from, writer, id, cellTestDirectory, s); err != nil {
			return err
		}
		return stop
	})
	if err != stop {
		t.Fatal("did not reach downstream failure")
	}
	fresh := splitUsersReader(t, target)
	checkAuthorityCounts(t, fresh, 0, 0)
	checkStagedPolicyRow(t, fresh, AccessPolicy{Revision: 1})
	if !inactiveCheck(ctx, fresh, `SELECT NOT EXISTS(SELECT 1 FROM sign_in_settings) AND (SELECT daily=1 FROM platform_updates)`) {
		t.Fatal("staging survived rollback")
	}
	checkSAMLClass(t, splitUsersReader(t, source), id, SplitSAMLActiveCandidate)
}

func TestStageSplitSAMLSettingsWriteFailure(t *testing.T) {
	ctx := t.Context()
	source, target, id, s := samlStagePair(t)
	from := splitUsersReader(t, source)
	// In this disposable, empty target the columns and edges remain unchanged.
	// First reject the INSERT itself, then let it succeed but coerce the version.
	var ddl string
	platformOK(t, target.SQL().QueryRowContext(ctx, `SELECT sql FROM sqlite_schema WHERE type='table' AND name='sign_in_settings'`).Scan(&ddl))
	if !strings.HasSuffix(ddl, ")") {
		t.Fatal("unexpected fixture table shape")
	}
	for _, tc := range []struct {
		name, definition string
		writes           int64
	}{
		{"constraint", strings.TrimSuffix(ddl, ")") + `, CHECK(active=0))`, 0},
		{"readback", strings.Replace(ddl, "version INTEGER", "version TEXT", 1), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			migrationFixtures(t, target, `DROP TABLE sign_in_settings; `+tc.definition)
			err := target.Tx(ctx, func(writer *sql.Tx) error {
				samlStagePrior(t, from, writer, id)
				if _, ok := splitSAMLPair(ctx, from, writer, id, cellTestDirectory, s); !ok {
					t.Fatal("fixture did not reach write boundary")
				}
				before := transientChanges(t, writer)
				err := StageSplitSAMLSettings(ctx, from, writer, id, cellTestDirectory, s)
				if transientChanges(t, writer)-before != tc.writes {
					t.Fatal("wrong failure boundary")
				}
				return err
			})
			if err != ErrConflict {
				t.Fatal("expected neutral write failure")
			}
			fresh := splitUsersReader(t, target)
			checkAuthorityCounts(t, fresh, 0, 0)
			checkStagedPolicyRow(t, fresh, AccessPolicy{Revision: 1})
			if !inactiveCheck(ctx, fresh, `SELECT NOT EXISTS(SELECT 1 FROM sign_in_settings) AND (SELECT daily=1 FROM platform_updates)`) {
				t.Fatal("write failure did not roll back prior steps")
			}
		})
	}
}

func TestCheckStagedSplitSAMLSettingsDrift(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	source, target, id, s := samlStagePair(t)
	from, writer := splitUsersReader(t, source), inventoryTx(t, target.SQL())
	samlStagePrior(t, from, writer, id)
	platformOK(t, StageSplitSAMLSettings(ctx, from, writer, id, cellTestDirectory, s))
	platformOK(t, writer.Commit())
	// Each observation is a new read-only connection after commit, not a
	// writer turned query-only. Restore all settings before the next case.
	for name, change := range map[string]string{
		"inactive":     `active=0`,
		"protocol":     `protocol='oidc'`,
		"tenant":       `tenant_id='` + directoryOther + `'`,
		"entity":       `saml_entity_id=upper(saml_entity_id)`,
		"certificate":  `saml_signing_certificate=saml_signing_certificate||char(10)`,
		"label":        `login_label=' '`,
		"storage":      `login_label=x''`,
		"version":      `version=version+1`,
		"time":         `updated_ms=updated_ms+1`,
		"local":        `local_sign_in='all'`,
		"minutes":      `session_minutes=session_minutes+1`,
		"json":         `role_sources='null '`,
		"client":       `client_id='fixture'`,
		"current":      `secret_id='fixture'`,
		"pending":      `pending_secret_id='fixture'`,
		"oidc-cert":    `certificate_pem='inert'`,
		"pending-cert": `pending_certificate_pem='inert'`,
		"test-id":      `tested_secret_id='fixture'`,
		"test-time":    `tested_ms=0`,
		"test-subject": `tested_subject='fixture'`,
		"test-uri":     `tested_redirect_uri='fixture'`,
	} {
		t.Run(name, func(t *testing.T) {
			platformOK(t, CheckStagedSplitSAMLSettings(ctx, from, splitUsersReader(t, target), id, cellTestDirectory, s))
			migrationFixtures(t, target, `UPDATE sign_in_settings SET `+change)
			defer func() { platformOK(t, PutSignInSettings(ctx, target.SQL(), s)) }()
			fresh := splitUsersReader(t, target)
			if CheckStagedSplitSAMLSettings(ctx, from, fresh, id, cellTestDirectory, s) != ErrConflict || transientChanges(t, fresh) != 0 {
				t.Fatal("accepted changed settings or mutated reader")
			}
		})
	}
	migrationFixtures(t, target, `PRAGMA ignore_check_constraints=ON;
		INSERT INTO sign_in_settings(id,version,tenant_id,client_id,local_sign_in,updated_ms) VALUES(2,1,'','','all',1);
		PRAGMA ignore_check_constraints=OFF`)
	if CheckStagedSplitSAMLSettings(ctx, from, splitUsersReader(t, target), id, cellTestDirectory, s) != ErrConflict {
		t.Fatal("accepted second settings row")
	}
	migrationFixtures(t, target, `DELETE FROM sign_in_settings`)
	if CheckStagedSplitSAMLSettings(ctx, from, splitUsersReader(t, target), id, cellTestDirectory, s) != ErrConflict {
		t.Fatal("accepted missing singleton")
	}
}

func TestCheckStagedSplitSAMLSettingsSnapshots(t *testing.T) {
	ctx := t.Context()
	source, target, id, s := samlStagePair(t)
	from, writer := splitUsersReader(t, source), inventoryTx(t, target.SQL())
	samlStagePrior(t, from, writer, id)
	platformOK(t, StageSplitSAMLSettings(ctx, from, writer, id, cellTestDirectory, s))
	platformOK(t, writer.Commit())
	fresh := splitUsersReader(t, target)
	platformOK(t, CheckStagedSplitSAMLSettings(ctx, from, fresh, id, cellTestDirectory, s))
	other := s
	other.Version++
	if CheckStagedSplitSAMLSettings(ctx, from, fresh, id, cellTestDirectory, other) != ErrConflict ||
		CheckStagedSplitSAMLSettings(ctx, from, writer, id, cellTestDirectory, s) != ErrConflict {
		t.Fatal("wrong expectation or ended transaction accepted")
	}
	for _, pragma := range []string{"ignore_check_constraints", "read_uncommitted", "defer_foreign_keys"} {
		reader := splitUsersReader(t, target)
		_, err := reader.ExecContext(ctx, `PRAGMA `+pragma+`=ON`)
		platformOK(t, err)
		if CheckStagedSplitSAMLSettings(ctx, from, reader, id, cellTestDirectory, s) != ErrConflict {
			t.Fatal("unsafe snapshot mode accepted")
		}
	}
	prior := inventoryTx(t, target.SQL())
	_, err := prior.ExecContext(ctx, `UPDATE sign_in_settings SET active=1; PRAGMA query_only=ON`)
	platformOK(t, err)
	if CheckStagedSplitSAMLSettings(ctx, from, prior, id, cellTestDirectory, s) != ErrConflict {
		t.Fatal("writer with previous changes accepted")
	}
	platformOK(t, prior.Rollback())
	migrationFixtures(t, source, `UPDATE sign_in_settings SET version=version+1`)
	if CheckStagedSplitSAMLSettings(ctx, splitUsersReader(t, source), fresh, id, cellTestDirectory, s) != ErrConflict {
		t.Fatal("changed source accepted")
	}
	// A matching snapshot pinned before the change cannot establish freshness.
	platformOK(t, CheckStagedSplitSAMLSettings(ctx, from, fresh, id, cellTestDirectory, s))
}
