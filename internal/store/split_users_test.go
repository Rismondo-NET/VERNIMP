package store

import (
	"context"
	"database/sql"
	"errors"
	"testing"
)

// Random shape-only records, never derived from passwords or used for login.
const splitUsersFixture = `INSERT INTO users(id,username,password_hash,role,disabled,created_ms,display_name,team_only,request_only,retired)
	SELECT id,name,CASE WHEN retired=1 THEN '' ELSE
		'$argon2id$v=19$m=65536,t=2,p=4$'||hex(randomblob(11))||'$'||substr(hex(randomblob(22)),1,43) END,
		role,disabled,created,label,team,request,retired FROM (
	SELECT 'a' id,'admin' name,'admin' role,0 disabled,11 created,'A' label,0 team,0 request,0 retired
	UNION ALL SELECT 'b','locked','operator',1,12,'',0,0,0
	UNION ALL SELECT 'c','gone','admin',1,13,'',0,0,1
	UNION ALL SELECT 'd','scoped','viewer',0,14,'',1,0,0
	UNION ALL SELECT 'e','requester','viewer',0,15,'',0,1,0
	UNION ALL SELECT 'f','reader','viewer',0,16,'',0,0,0)`

func splitUsersPair(t *testing.T) (*DB, *DB) {
	t.Helper()
	source, target := open(t), open(t)
	migrationFixtures(t, source, `INSERT INTO instance VALUES(1,'fixture',1);`+splitUsersFixture)
	migrationFixtures(t, target, `INSERT INTO instance VALUES(1,'fixture',2)`)
	platformOK(t, SetDatabaseRole(t.Context(), target.SQL(), DatabaseRole{Role: "combined"}, DatabaseRole{Role: "platform", Preparing: true}))
	return source, target
}

func splitUsersReader(t *testing.T, source *DB) *sql.Tx {
	t.Helper()
	ro, err := OpenReadOnly(t.Context(), source.Path())
	platformOK(t, err)
	t.Cleanup(func() { _ = ro.Close() })
	return inventoryTx(t, ro.SQL())
}

func splitUsersCount(t *testing.T, q Querier, want int) {
	t.Helper()
	var got int
	platformOK(t, q.QueryRowContext(t.Context(), `SELECT count(*) FROM main.users`).Scan(&got))
	if got != want {
		t.Fatalf("got %d users, want %d", got, want)
	}
}

func TestCheckSplitUsers(t *testing.T) {
	ctx := t.Context()
	source, target := splitUsersPair(t)
	src := splitUsersReader(t, source)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	writable := inventoryTx(t, source.SQL())
	if CheckSplitUsers(ctx, nil) != ErrConflict || CheckSplitUsers(cancelled, src) != ErrConflict ||
		CheckSplitUsers(ctx, writable) != ErrConflict {
		t.Fatal("accepted invalid source or context")
	}
	platformOK(t, writable.Rollback())
	platformOK(t, CheckSplitUsers(ctx, src))
	// A prior check cannot authorize a different snapshot of the same file.
	migrationFixtures(t, source, `UPDATE users SET disabled=1 WHERE id='a'`)
	fresh := splitUsersReader(t, source)
	tx := inventoryTx(t, target.SQL())
	if StageSplitUsers(ctx, fresh, tx) != ErrConflict || CheckSplitUsers(ctx, fresh) != ErrConflict {
		t.Fatal("accepted changed snapshot without recovery admin")
	}
	splitUsersCount(t, tx, 0)
	platformOK(t, CheckSplitUsers(ctx, src))
	platformOK(t, StageSplitUsers(ctx, src, tx))
	splitUsersCount(t, tx, 6)
	platformOK(t, src.Rollback())
	if CheckSplitUsers(ctx, src) != ErrConflict {
		t.Fatal("accepted finished source")
	}
}

func TestStageSplitUsers(t *testing.T) {
	ctx := t.Context()
	source, target := splitUsersPair(t)
	migrationFixtures(t, source, `INSERT INTO sessions(id_hash,user_id,csrf_hash,created_ms,expires_ms,last_seen_ms)
		VALUES(hex(randomblob(32)),'a',hex(randomblob(32)),1,3,2);
		INSERT INTO sign_in_flows(id,state_hash,binding_hash,purpose,config_version,state,created_ms,expires_ms)
		VALUES('flow',hex(randomblob(32)),hex(randomblob(32)),'sign_in',1,'pending',1,3);
		INSERT INTO bootstrap(id,token_hash,expires_ms) VALUES(1,hex(randomblob(32)),1);
		INSERT INTO teams(id,name) VALUES('t','Fixture');
		INSERT INTO team_member_sources VALUES('t','local','d','read')`)
	src := splitUsersReader(t, source)
	platformOK(t, CheckSplitUsers(ctx, src))
	platformOK(t, target.Tx(ctx, func(tx *sql.Tx) error { return StageSplitUsers(ctx, src, tx) }))
	splitUsersCount(t, target.SQL(), 6)
	for _, id := range []string{"a", "b", "c", "d", "e", "f"} {
		before, err := GetUser(ctx, src, id)
		platformOK(t, err)
		after, err := GetUser(ctx, target.SQL(), id)
		platformOK(t, err)
		if before.ID != after.ID || before.Username != after.Username || before.Role != after.Role ||
			before.Disabled != after.Disabled || before.Retired != after.Retired || before.Created != after.Created ||
			before.PasswordHash != after.PasswordHash || before.DisplayName != after.DisplayName ||
			after.IDPTenant != "" || after.IDPSubject != "" || after.IDPLogin != "" {
			t.Fatal("local identity changed")
		}
	}
	var clean bool
	platformOK(t, target.SQL().QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT 1 FROM users WHERE directory_verified_ms IS NOT NULL OR typeof(password_hash)<>'text')
		AND NOT EXISTS(SELECT 1 FROM sessions) AND NOT EXISTS(SELECT 1 FROM sign_in_flows)
		AND NOT EXISTS(SELECT 1 FROM bootstrap) AND NOT EXISTS(SELECT 1 FROM team_member_sources)
		AND NOT EXISTS(SELECT 1 FROM tenant_members) AND NOT EXISTS(SELECT 1 FROM tenant_role_mappings)`).Scan(&clean))
	if !clean {
		t.Fatal("unexpected authority in target")
	}
	if StageSplitUsers(ctx, src, inventoryTx(t, target.SQL())) == nil {
		t.Fatal("reused populated platform")
	}
	splitUsersCount(t, src, 6)
}

func TestStageSplitUsersRefusals(t *testing.T) {
	for _, tc := range []struct{ name, source, target string }{
		{"source-role", `UPDATE database_role SET role='platform',preparing=1`, ""},
		{"target-role", "", `UPDATE database_role SET role='combined',preparing=0`},
		{"already-active", "", `UPDATE database_role SET preparing=0`},
		{"other-instance", "", `UPDATE instance SET instance_id='other'`},
		{"missing-instance", `DELETE FROM instance`, ""},
		{"blank-instance", `UPDATE instance SET instance_id=''`, `UPDATE instance SET instance_id=''`},
		{"source-grants", `INSERT INTO tenant_members VALUES('a','platform',NULL,'admin',1)`, ""},
		{"grants", "", `INSERT INTO tenant_role_mappings VALUES('platform',NULL,'ldap','group','g','g','admin',1)`},
		{"flow", "", `INSERT INTO sign_in_flows(id,state_hash,binding_hash,purpose,config_version,state,created_ms,expires_ms)
			VALUES('flow',hex(randomblob(32)),hex(randomblob(32)),'sign_in',1,'pending',1,3)`},
		{"bootstrap", "", `INSERT INTO bootstrap(id,token_hash,expires_ms) VALUES(1,hex(randomblob(32)),1)`},
		{"directory", `UPDATE users SET idp_tenant='directory',idp_subject='subject',password_hash='' WHERE id='f'`, ""},
		{"partial-directory", `UPDATE users SET idp_tenant='directory' WHERE id='f'`, ""},
		{"legacy-login", `UPDATE users SET idp_login='directory' WHERE id='f'`, ""},
		{"verification", `UPDATE users SET directory_verified_ms=1 WHERE id='f'`, ""},
		{"ambiguous-role", `UPDATE users SET request_only=1 WHERE id='d'`, ""},
		{"masked-role", `UPDATE users SET team_only=1 WHERE id='b'`, ""},
		{"invalid-disabled", `UPDATE users SET disabled=2 WHERE id='f'`, ""},
		{"empty-id", `UPDATE users SET id='' WHERE id='f'`, ""},
		{"invalid-name", `UPDATE users SET username='invalid name' WHERE id='f'`, ""},
		{"no-verifier", `UPDATE users SET password_hash='' WHERE id='f'`, ""},
		{"no-recovery", `UPDATE users SET disabled=1 WHERE id='a'`, ""},
		{"unknown-column", `ALTER TABLE users ADD COLUMN future_flag INTEGER`, ""},
		{"missing-column", "", `ALTER TABLE users RENAME COLUMN display_name TO other`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source, target := splitUsersPair(t)
			if tc.source != "" {
				migrationFixtures(t, source, tc.source)
			}
			if tc.target != "" {
				migrationFixtures(t, target, tc.target)
			}
			src := splitUsersReader(t, source)
			var want error
			if tc.source != "" {
				want = ErrConflict
			}
			if CheckSplitUsers(t.Context(), src) != want {
				t.Fatal("unexpected source check result")
			}
			tx := inventoryTx(t, target.SQL())
			if StageSplitUsers(t.Context(), src, tx) != ErrConflict {
				t.Fatal("expected safe refusal")
			}
			splitUsersCount(t, tx, 0)
		})
	}
}

func TestStageSplitUsersTransactions(t *testing.T) {
	ctx := t.Context()
	source, target := splitUsersPair(t)
	src := splitUsersReader(t, source)
	tx := inventoryTx(t, target.SQL())
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if StageSplitUsers(ctx, nil, tx) == nil || StageSplitUsers(ctx, src, nil) == nil ||
		StageSplitUsers(ctx, src, src) == nil || StageSplitUsers(cancelled, src, tx) == nil ||
		StageSplitUsers(ctx, inventoryTx(t, source.SQL()), tx) == nil {
		t.Fatal("accepted invalid transaction or context")
	}
	splitUsersCount(t, tx, 0)
	platformOK(t, tx.Rollback())
	if StageSplitUsers(ctx, src, tx) == nil {
		t.Fatal("accepted finished target")
	}
	stop := errors.New("caller stopped staging")
	err := target.Tx(ctx, func(tx *sql.Tx) error {
		if err := StageSplitUsers(ctx, src, tx); err != nil {
			return err
		}
		splitUsersCount(t, tx, 6)
		return stop
	})
	if err != stop {
		t.Fatal("caller rollback failed")
	}
	splitUsersCount(t, target.SQL(), 0)
	migrationFixtures(t, target, `CREATE TRIGGER reject_second BEFORE INSERT ON users WHEN new.id='b'
		BEGIN SELECT raise(ABORT,'synthetic driver detail'); END`)
	err = target.Tx(ctx, func(tx *sql.Tx) error {
		err := StageSplitUsers(ctx, src, tx)
		splitUsersCount(t, tx, 1)
		return err
	})
	if err != ErrConflict {
		t.Fatal("insert failure was not sanitized")
	}
	splitUsersCount(t, target.SQL(), 0)
	splitUsersCount(t, src, 6)
}
