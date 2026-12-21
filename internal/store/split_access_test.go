package store

import (
	"context"
	"database/sql"
	"testing"
)

const splitAccessSession = `INSERT INTO sessions(id_hash,user_id,csrf_hash,created_ms,expires_ms,last_seen_ms)
	VALUES(hex(randomblob(32)),'a',hex(randomblob(32)),1,3,2);`
const splitAccessFlow = `INSERT INTO sign_in_flows(id,state_hash,binding_hash,purpose,config_version,state,created_ms,expires_ms)
	VALUES('flow',hex(randomblob(32)),hex(randomblob(32)),'sign_in',1,'pending',1,3);`

func splitAccessPair(t *testing.T) (*DB, *DB) {
	t.Helper()
	ctx := t.Context()
	source, target := splitUsersPair(t)
	// Two enabled admins and one disabled admin in addition to the retired one.
	// Only g was selected. Session and flow records may exist on the source.
	migrationFixtures(t, source, splitAccessSession+splitAccessFlow+`
		INSERT INTO users(id,username,password_hash,role,disabled,created_ms)
		SELECT 'g','selected',password_hash,'admin',0,17 FROM users WHERE id='a';
		INSERT INTO users(id,username,password_hash,role,disabled,created_ms)
		SELECT 'h','disabled',password_hash,'admin',1,18 FROM users WHERE id='b'`)
	src := splitUsersReader(t, source)
	platformOK(t, target.Tx(ctx, func(tx *sql.Tx) error { return StageSplitUsers(ctx, src, tx) }))
	platformOK(t, src.Rollback())
	// Spell out the expected grants independently of the readback query.
	migrationFixtures(t, target, `INSERT INTO tenants(id,name,is_default,state,generation,schema_version,created_ms,state_ms)
		VALUES('default','Fixture',1,'active',1,(SELECT max(version) FROM schema_migrations),20,20);
		INSERT INTO tenant_members(user_id,target,tenant_id,role,created_ms) VALUES
		('a','default','default','admin',20),('b','default','default','operator',20),
		('d','default','default','scoped',20),('e','default','default','requester',20),
		('f','default','default','viewer',20),('g','default','default','admin',20),
		('h','default','default','admin',20),('g','platform',NULL,'admin',20)`)
	return source, target
}

// Freeze the committed, synthetic pair before any case-specific changes.
// Reopen both files for each child, including the unchanged source.
func splitPairCopies(t *testing.T, build func(*testing.T) (*DB, *DB)) func(*testing.T) (*DB, *DB) {
	t.Helper()
	source, target := build(t)
	from := takeSplitImage(t, inactiveFixture{}, source).data
	to := takeSplitImage(t, inactiveFixture{}, target).data
	return func(t *testing.T) (*DB, *DB) {
		t.Helper()
		return openStoreImage(t, from), openStoreImage(t, to)
	}
}

func TestCheckSplitAccess(t *testing.T) {
	ctx := t.Context()
	source, target := splitAccessPair(t)
	src, dst := splitUsersReader(t, source), splitUsersReader(t, target)
	platformOK(t, CheckSplitAccess(ctx, src, dst, "default", "g"))
	for _, ids := range [][2]string{{"", "g"}, {"default", ""}, {"other", "g"}, {"default", "a"}, {"default", "selected"}} {
		if CheckSplitAccess(ctx, src, dst, ids[0], ids[1]) != ErrConflict {
			t.Fatal("accepted incorrect intent")
		}
	}
	// Each read must stay on the caller's own snapshot, not reopen either file.
	migrationFixtures(t, source, `UPDATE users SET disabled=1 WHERE id='g'`)
	migrationFixtures(t, target, `DELETE FROM tenant_members WHERE user_id='b'`)
	platformOK(t, CheckSplitAccess(ctx, src, dst, "default", "g"))
	if CheckSplitAccess(ctx, splitUsersReader(t, source), dst, "default", "g") != ErrConflict ||
		CheckSplitAccess(ctx, src, splitUsersReader(t, target), "default", "g") != ErrConflict {
		t.Fatal("accepted changed source or target")
	}
	splitUsersCount(t, src, 8)
	splitUsersCount(t, dst, 8)
}

func TestCheckSplitAccessRefusals(t *testing.T) {
	t.Parallel()
	copyPair := splitPairCopies(t, splitAccessPair)
	const replaceRoot = `UPDATE tenant_members SET user_id=`
	const platformOnly = ` WHERE target='platform'`
	const extraTenant = `INSERT INTO tenants(id,name,is_default,state,generation,schema_version,created_ms,state_ms)
		VALUES('extra','Extra',0,'active',1,1,20,20);`
	for _, tc := range []struct{ name, change, admin string }{
		{"different-instance", `UPDATE instance SET instance_id='other'`, "g"},
		{"combined", `UPDATE database_role SET role='combined',preparing=0`, "g"},
		{"already-active", `UPDATE database_role SET preparing=0`, "g"},
		{"not-default", `UPDATE tenants SET is_default=0`, "g"},
		{"suspended", `UPDATE tenants SET state='suspended'`, "g"},
		{"restored", `UPDATE tenants SET generation=2`, "g"},
		{"extra-tenant", extraTenant, "g"},
		{"other-grant", extraTenant + `INSERT INTO tenant_members VALUES('f','extra','extra','viewer',20)`, "g"},
		{"missing-root", `DELETE FROM tenant_members WHERE target='platform'`, "g"},
		{"extra-root", `INSERT INTO tenant_members VALUES('a','platform',NULL,'admin',20)`, "g"},
		{"different-root", replaceRoot + `'a'` + platformOnly, "g"},
		{"disabled-root", replaceRoot + `'h'` + platformOnly, "h"},
		{"retired-root", replaceRoot + `'c'` + platformOnly, "c"},
		{"nonadmin-root", replaceRoot + `'f'` + platformOnly, "f"},
		{"missing-root-default", `DELETE FROM tenant_members WHERE target='default' AND user_id='g'`, "g"},
		{"missing-disabled", `DELETE FROM tenant_members WHERE user_id='h'`, "g"},
		{"wrong-disabled", `UPDATE tenant_members SET role='viewer' WHERE user_id='b'`, "g"},
		{"retired-grant", `INSERT INTO tenant_members VALUES('c','default','default','admin',20)`, "g"},
		{"equal-count-swap", `UPDATE tenant_members SET user_id='c' WHERE user_id='h'`, "g"},
		{"scoped", `UPDATE tenant_members SET role='viewer' WHERE user_id='d'`, "g"},
		{"requester", `UPDATE tenant_members SET role='scoped' WHERE user_id='e'`, "g"},
		{"changed-both", `UPDATE users SET role='admin' WHERE id='f'; UPDATE tenant_members SET role='admin' WHERE user_id='f'`, "g"},
		{"reactivated", `UPDATE users SET disabled=0 WHERE id='h'`, "g"},
		{"missing-retired", `DELETE FROM users WHERE id='c'`, "g"},
		{"extra-user", `INSERT INTO users(id,username,password_hash,role,disabled,retired,created_ms) VALUES('z','extra','','viewer',1,1,1)`, "g"},
		{"directory", `UPDATE users SET idp_tenant='test',idp_subject='external' WHERE id='g'`, "g"},
		{"partial-directory", `UPDATE users SET directory_verified_ms=1 WHERE id='a'`, "g"},
		{"renamed", `UPDATE users SET username='other' WHERE id='g'`, "g"},
		{"changed-verifier", `UPDATE users SET password_hash=(SELECT password_hash FROM users WHERE id='f') WHERE id='g'`, "g"},
		{"root-mapping", `INSERT INTO tenant_role_mappings VALUES('platform',NULL,'ldap','group','g','G','admin',1)`, "g"},
		{"default-mapping", `INSERT INTO tenant_role_mappings VALUES('default','default','ldap','group','g','G','admin',1)`, "g"},
		{"claim", `INSERT INTO platform_verified_groups VALUES('a','ldap','group','g',1)`, "g"},
		{"team", `INSERT INTO teams(id,name) VALUES('t','Test'); INSERT INTO team_member_sources VALUES('t','local','d','manage')`, "g"},
		{"team-claim", `INSERT INTO verified_team_groups VALUES('a','ldap','g')`, "g"},
		{"session", splitAccessSession, "g"},
		{"flow", splitAccessFlow, "g"},
		{"bootstrap", `INSERT INTO bootstrap(id,token_hash,expires_ms) VALUES(1,hex(randomblob(32)),2)`, "g"},
		{"approval", `INSERT INTO approvals(id,kind,state,created_by,created_ms,expires_ms) VALUES('p','single_use','active','g',1,2)`, "g"},
		{"mcp", `INSERT INTO mcp_tokens(id,token_hash,name,user_id,created_by,created_ms) VALUES('m',randomblob(32),'Test','a','a',1)`, "g"},
		{"missing-evidence", `ALTER TABLE sign_in_flows RENAME TO other_flows`, "g"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source, target := copyPair(t)
			migrationFixtures(t, target, tc.change)
			if CheckSplitAccess(t.Context(), splitUsersReader(t, source), splitUsersReader(t, target), "default", tc.admin) != ErrConflict {
				t.Fatal("expected safe refusal")
			}
		})
	}
}

func TestCheckSplitAccessInvalidSource(t *testing.T) {
	copyPair := splitPairCopies(t, splitAccessPair)
	for _, tc := range []struct{ name, change string }{
		{"directory", `UPDATE users SET idp_login='external' WHERE id='g'`},
		{"no-verifier", `UPDATE users SET password_hash='' WHERE id='g'`},
		{"ambiguous-role", `UPDATE users SET team_only=1 WHERE id='e'`},
		{"disabled-root", `UPDATE users SET disabled=1 WHERE id='g'`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source, target := copyPair(t)
			// Matching an invalid source does not establish a valid projection.
			migrationFixtures(t, source, tc.change)
			migrationFixtures(t, target, tc.change)
			if CheckSplitAccess(t.Context(), splitUsersReader(t, source), splitUsersReader(t, target), "default", "g") != ErrConflict {
				t.Fatal("accepted invalid source and matching target")
			}
		})
	}
}

func TestCheckSplitAccessTransactions(t *testing.T) {
	ctx := t.Context()
	source, target := splitAccessPair(t)
	src, dst := splitUsersReader(t, source), splitUsersReader(t, target)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	check := func(ctx context.Context, from, to *sql.Tx) error {
		return CheckSplitAccess(ctx, from, to, "default", "g")
	}
	if check(ctx, nil, dst) != ErrConflict || check(ctx, src, nil) != ErrConflict ||
		check(ctx, src, src) != ErrConflict || check(ctx, dst, src) != ErrConflict ||
		check(cancelled, src, dst) != ErrConflict || check(ctx, inventoryTx(t, source.SQL()), dst) != ErrConflict ||
		check(ctx, src, inventoryTx(t, target.SQL())) != ErrConflict {
		t.Fatal("accepted invalid transaction or context")
	}
	platformOK(t, check(ctx, src, dst))
	platformOK(t, src.Rollback())
	if check(ctx, src, dst) != ErrConflict {
		t.Fatal("accepted closed source")
	}
	platformOK(t, dst.Rollback())
	if check(ctx, splitUsersReader(t, source), dst) != ErrConflict {
		t.Fatal("accepted closed target")
	}
}
