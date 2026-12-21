package store

import (
	"context"
	"database/sql"
	"errors"
	"testing"
)

const projectTenant = "tenant_000000000000000000000001"

func projectPair(t *testing.T) (*DB, *DB) {
	t.Helper()
	ctx := t.Context()
	source, target := splitAdminDB(t), open(t)
	migrationFixtures(t, source, `INSERT INTO users(id,username,password_hash,role,disabled,created_ms)
		SELECT 'usr_000000000000000000000001','disabled',password_hash,'admin',1,17 FROM users WHERE username='locked';
		INSERT INTO users(id,username,password_hash,role,created_ms)
		SELECT 'usr_000000000000000000000002','unused',password_hash,'viewer',18 FROM users WHERE username='scoped'`)
	migrationFixtures(t, target, `INSERT INTO instance VALUES(1,'`+splitAdminInstallation+`',2)`)
	platformOK(t, SetDatabaseRole(ctx, target.SQL(), DatabaseRole{Role: "combined"}, DatabaseRole{Role: "platform", Preparing: true}))
	src := splitUsersReader(t, source)
	platformOK(t, target.Tx(ctx, func(tx *sql.Tx) error { return StageSplitUsers(ctx, src, tx) }))
	platformOK(t, src.Rollback())
	migrationFixtures(t, target, `INSERT INTO tenants(id,name,is_default,state,generation,schema_version,created_ms,state_ms)
		VALUES('`+projectTenant+`','Fixture',1,'active',1,(SELECT max(version) FROM schema_migrations),20,20);
		INSERT INTO tenant_members(user_id,target,tenant_id,role,created_ms)
		SELECT id,'`+projectTenant+`','`+projectTenant+`',CASE username WHEN 'scoped' THEN 'scoped'
			WHEN 'requester' THEN 'requester' ELSE role END,20 FROM users WHERE username<>'gone';
		INSERT INTO tenant_members VALUES('`+splitAdminNamed+`','platform',NULL,'admin',20)`)
	return source, target
}

const projectSession = `INSERT INTO sessions(id_hash,user_id,csrf_hash,created_ms,expires_ms,last_seen_ms,
	order_install_confirm,renewal_confirm,host_adoption_confirm)
	VALUES(hex(randomblob(32)),'` + splitAdminNamed + `',hex(randomblob(32)),1,3,2,1,1,1);`
const projectBootstrap = `INSERT INTO bootstrap VALUES(1,hex(randomblob(32)),3,NULL);`
const projectAnswer = `INSERT INTO idempotent_answers VALUES('fixture','test','one',hex(randomblob(32)),200,'{}',1);`

func projectGraph(t *testing.T, source *DB) {
	t.Helper()
	migrationFixtures(t, source, `INSERT INTO teams(id,name) VALUES('a','Owners'),('b','Review');
		INSERT INTO team_member_sources SELECT 'a','local',id,'manage' FROM users WHERE username='scoped';
		INSERT INTO team_member_sources SELECT 'a','local',id,'read' FROM users WHERE username IN ('requester','locked','gone');
		INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms) VALUES('ca','Fixture','','staging',1);
		INSERT INTO team_ca_profiles VALUES('a','ca');
		INSERT INTO certificates(id,name,names,ca_profile_id,key_policy,environment,created_ms,owner_team_id)
			VALUES('c','Fixture','[]','ca','{}','staging',1,'a');
		INSERT INTO certificate_requests(id,requester_id,team_id,kind,state,environment,production,input,created_ms,updated_ms)
			SELECT 'pending',id,'a','new_certificate','submitted','staging',0,'{}',1,1 FROM users WHERE username='requester';
		INSERT INTO certificate_requests(id,requester_id,team_id,kind,state,environment,production,input,created_ms,updated_ms,reviewer_id,acting_team_id)
			SELECT 'closed',id,'a','renew','rejected','staging',0,'{}',1,2,'`+splitAdminOther+`','b' FROM users WHERE username='gone';
		INSERT INTO mcp_tokens(id,token_hash,name,user_id,created_by,created_ms,revoked_ms)
			SELECT 'm',randomblob(32),'Fixture',id,'`+splitAdminNamed+`',1,2 FROM users WHERE username='locked';
		INSERT INTO alerts(id,object_type,object_id,condition,state,message,opened_ms,updated_ms)
			VALUES('notice','fixture','c','fixture','open','fixture',1,1);
		INSERT INTO alert_clearances SELECT id,'notice',hex(randomblob(32)) FROM users WHERE username='gone';
		INSERT INTO audit_log(ts_ms,actor,action,outcome,prev_hash,hash) VALUES(1,'fixture','fixture','ok','','fixture')`)
	attempt := NewID("split")
	grant := splitAttemptApproval(t, source, attempt)
	_, err := source.SQL().ExecContext(t.Context(), insertSplitAttemptFixture, attempt, splitAdminInstallation, grant, []byte{1}, "staging_started", 2, 3, 3)
	platformOK(t, err)
}

func checkProjectGraph(t *testing.T, tx *sql.Tx) {
	t.Helper()
	var ok bool
	platformOK(t, tx.QueryRowContext(t.Context(), `SELECT
		(SELECT count(*) FROM main.team_member_sources)=4 AND EXISTS(SELECT 1 FROM main.team_member_sources m
			JOIN main.users u ON m.principal=u.id WHERE m.team_id='a' AND m.access='manage' AND u.username='scoped')
		AND EXISTS(SELECT 1 FROM main.team_ca_profiles p JOIN main.certificates c ON p.team_id=c.owner_team_id
			WHERE p.team_id='a' AND p.ca_profile_id=c.ca_profile_id AND c.id='c')
		AND EXISTS(SELECT 1 FROM main.certificate_requests r JOIN main.users u ON u.id=r.requester_id
			WHERE u.username='requester' AND r.state='submitted' AND r.reviewer_id IS NULL AND r.acting_team_id IS NULL)
		AND EXISTS(SELECT 1 FROM main.certificate_requests r JOIN main.users u ON u.id=r.requester_id
			WHERE u.retired=1 AND r.state='rejected' AND r.team_id='a' AND r.acting_team_id='b' AND r.reviewer_id=?1)
		AND EXISTS(SELECT 1 FROM main.mcp_tokens m JOIN main.users u ON m.user_id=u.id
			WHERE u.username='locked' AND u.disabled=1 AND m.created_by=?2 AND m.revoked_ms=2)
		AND EXISTS(SELECT 1 FROM main.alert_clearances a JOIN main.users u ON a.user_id=u.id WHERE u.retired=1 AND a.alert_id='notice')
		AND EXISTS(SELECT 1 FROM main.split_attempts s JOIN main.approvals a ON s.approval_id=a.id
			WHERE s.installation_id=?3 AND s.phase='staging_started' AND a.state='used' AND a.used_by=s.attempt_id)
		AND EXISTS(SELECT 1 FROM main.instance WHERE instance_id=?3)
		AND EXISTS(SELECT 1 FROM main.database_role WHERE role='combined' AND preparing=0)
		AND (SELECT count(*) FROM main.audit_log)=1 AND NOT EXISTS(SELECT 1 FROM main.pragma_foreign_key_check(NULL,'main'))`,
		splitAdminOther, splitAdminNamed, splitAdminInstallation).Scan(&ok))
	if !ok {
		t.Fatal("original relationships or file identity changed")
	}
}

// The public path rejects unknown triggers before the write. Exercise its
// private step in isolation to prove that the caller can still roll back an
// actual partial update, a side effect or a failed post-write comparison.
func TestProjectSplitUsersWriteFault(t *testing.T) {
	for _, tc := range []struct {
		name, fault string
		changes     int64
	}{
		{"abort", `CREATE TRIGGER fault BEFORE UPDATE ON users BEGIN SELECT RAISE(ABORT,'fixture'); END`, 0},
		{"ignore-one", `CREATE TRIGGER fault BEFORE UPDATE ON users WHEN OLD.username='unused' BEGIN SELECT RAISE(IGNORE); END`, 6},
		{"extra-write", `CREATE TRIGGER fault AFTER UPDATE ON users WHEN OLD.username='unused' BEGIN
			UPDATE team_member_sources SET access='read' WHERE access='manage'; END`, 8},
		{"readback", `UPDATE users SET display_name='unexpected' WHERE username='gone'`, 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			source, target := projectPair(t)
			projectGraph(t, source)
			platform := splitUsersReader(t, target)
			tx := inventoryTx(t, source.SQL())
			_, err := tx.ExecContext(ctx, tc.fault)
			platformOK(t, err)
			refuseProjection(t, tx, platform)
			before := transientChanges(t, tx)
			if projectSplitUserRows(ctx, tx, platform) != ErrConflict || transientChanges(t, tx)-before != tc.changes {
				t.Fatal("injected fault did not reach the expected refusal")
			}
			platformOK(t, tx.Rollback())
			fresh := splitUsersReader(t, source)
			platformOK(t, CheckSplitAccess(ctx, fresh, platform, projectTenant, splitAdminNamed))
			checkProjectGraph(t, fresh)
		})
	}
}

func TestProjectSplitUsersReferenceComparison(t *testing.T) {
	ctx := t.Context()
	source, _ := projectPair(t)
	projectGraph(t, source)
	tx := inventoryTx(t, source.SQL())
	before, ok := splitUserReferences(ctx, tx)
	if !ok {
		t.Fatal("missing initial references")
	}
	// All changes below leave foreign_key_check clean. Equal cardinality is
	// not sufficient, nor is the continued existence of every parent.
	for _, change := range []string{
		`UPDATE team_member_sources SET access='read' WHERE access='manage'`,
		`UPDATE certificates SET owner_team_id='b'`,
		`UPDATE team_ca_profiles SET team_id='b'`,
		`UPDATE certificate_requests SET reviewer_id=NULL WHERE id='closed'`,
		`UPDATE mcp_tokens SET created_by=user_id`,
		`UPDATE approvals SET used_by='different'`,
		`DELETE FROM alert_clearances`,
	} {
		_, err := tx.ExecContext(ctx, `SAVEPOINT fixture; `+change)
		platformOK(t, err)
		after, ok := splitUserReferences(ctx, tx)
		if !ok || before == after {
			t.Fatal("reference drift missed")
		}
		_, err = tx.ExecContext(ctx, `ROLLBACK TO fixture; RELEASE fixture`)
		platformOK(t, err)
	}
	checkProjectGraph(t, tx)
}

func projectFixture(ctx context.Context, tx, platform *sql.Tx) error {
	return ProjectSplitUsers(ctx, tx, platform, splitAdminInstallation, projectTenant, splitAdminNamed)
}

func TestProjectSplitUsersRollback(t *testing.T) {
	ctx := t.Context()
	source, target := projectPair(t)
	projectGraph(t, source)
	migrationFixtures(t, source, projectSession+splitAccessFlow+projectBootstrap+projectAnswer)
	platform := splitUsersReader(t, target)
	checkOriginal := func() {
		t.Helper()
		reader := splitUsersReader(t, source)
		platformOK(t, CheckSplitAccess(ctx, reader, platform, projectTenant, splitAdminNamed))
		checkProjectGraph(t, reader)
		var present bool
		platformOK(t, reader.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sessions WHERE order_install_confirm=1
			AND renewal_confirm=1 AND host_adoption_confirm=1) AND EXISTS(SELECT 1 FROM sign_in_flows)
			AND EXISTS(SELECT 1 FROM bootstrap) AND EXISTS(SELECT 1 FROM idempotent_answers)`).Scan(&present))
		if !present {
			t.Fatal("transient state not restored")
		}
		platformOK(t, reader.Rollback())
	}
	writer, err := OpenExisting(ctx, source.Path())
	platformOK(t, err)
	defer writer.Close()
	late := errors.New("later caller step refused")
	err = writer.Tx(ctx, func(tx *sql.Tx) error {
		platformOK(t, DiscardSplitTransient(ctx, tx, splitAdminInstallation))
		before := transientChanges(t, tx)
		platformOK(t, projectFixture(ctx, tx, platform))
		if transientChanges(t, tx)-before != 7 {
			t.Fatal("expected exactly seven non-retired rows changed")
		}
		checkTransientRows(t, tx, false)
		checkProjectGraph(t, tx)
		var exact bool
		platformOK(t, tx.QueryRowContext(ctx, `SELECT count(*)=8 AND count(*) FILTER(WHERE typeof(password_hash)='text'
			AND length(CAST(password_hash AS BLOB))=0 AND idp_tenant='' AND idp_subject='' AND idp_login=''
			AND directory_verified_ms IS NULL)=8 AND sum(disabled)=3 AND sum(retired)=1
			AND sum(team_only)=1 AND sum(request_only)=1 AND count(*) FILTER(WHERE role='admin' AND disabled=0)=2
			FROM main.users`).Scan(&exact))
		if !exact || projectFixture(ctx, tx, platform) != ErrConflict || CheckSplitAccess(ctx, tx, platform, projectTenant, splitAdminNamed) != ErrConflict {
			t.Fatal("invalid projection, replay or reader accepted writer")
		}
		checkOriginal() // A separate reader cannot see the intermediate state.
		return late
	})
	if err != late {
		t.Fatal("caller did not control the final transaction outcome")
	}
	checkOriginal()
	platformOK(t, CheckSplitAccess(ctx, splitUsersReader(t, source), splitUsersReader(t, target), projectTenant, splitAdminNamed))
}
