package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"testing"
)

// Use real migrated seeds, staging, rewrap, discard, projection and cleanup.
// Only metadata is under test: the synthetic audit and order are not proofs.
type inactiveFixture struct {
	clearFixture
	attempt, approval, cell string
	platform                *sql.Tx
}

func newInactiveFixture(t *testing.T) inactiveFixture {
	t.Helper()
	return populateInactiveFixture(t, open(t), open(t))
}

func populateInactiveFixture(t *testing.T, combined, staged *DB) inactiveFixture {
	t.Helper()
	f := inactiveBootstrapFixture(t, combined, staged)
	f.appendAdmissionAndBackup(t, f.db.SQL(), "")
	return stageInactiveFixture(t, f)
}

func inactiveBootstrapFixture(t *testing.T, combined, staged *DB) inactiveFixture {
	t.Helper()
	f := splitBootstrapOnly(t, combined)
	f.staged = staged
	f.insertSpentApproval(t, combined.SQL())
	_, err := combined.SQL().ExecContext(t.Context(), insertSplitAttemptFixture, f.attempt, f.installation, f.approval, []byte{1}, "staging_started", 4, 5, 3)
	platformOK(t, err)
	return f
}

func splitBootstrapOnly(t *testing.T, combined *DB) inactiveFixture {
	t.Helper()
	ctx := t.Context()
	f := inactiveFixture{attempt: NewID("split"), approval: NewID("apv"), cell: NewID("inst")}
	f.transferFixture = transferFixture{db: combined, installation: NewID("inst"), source: transferVault(t, 1), target: transferVault(t, 1)}
	migrationFixtures(t, f.db, splitAuthorityCA+splitAuthorityConsole+secretPlanProbe+`
		UPDATE console_certificate SET hosts='["fixture.invalid"]';
		INSERT INTO users(id,username,password_hash,role,created_ms) VALUES('`+splitAdminNamed+`','admin',
		'$argon2id$v=19$m=65536,t=2,p=4$'||hex(randomblob(11))||'$'||substr(hex(randomblob(22)),1,43),'admin',2);
		INSERT INTO bootstrap VALUES(1,lower(hex(randomblob(32))),10,2);`)
	for _, id := range []string{transferProbe, "sec_aaaaaaaaaaaaaaaaaaaaaaaa", clearConsoleID} {
		sealTransferFixture(t, f.db.SQL(), id, f.transferFixture.source)
	}
	q := f.db.SQL()
	_, err := q.ExecContext(ctx, `UPDATE instance SET instance_id=?`, f.installation)
	platformOK(t, err)
	baseline := map[string][]string{EnvLab: {}, EnvProduction: {}, EnvStaging: {}}
	digest := sha256.Sum256([]byte(JSONString([]any{baseline, map[string]string(nil)})))
	_, err = q.ExecContext(ctx, `UPDATE device_address_policy SET defaults_digest=?,revision=?`, hex.EncodeToString(digest[:]), NewID("net"))
	platformOK(t, err)
	_, err = q.ExecContext(ctx, `INSERT INTO audit_log(ts_ms,actor,action,object_type,object_id,outcome,prev_hash,hash) VALUES
		(1,'system','instance.created','instance',?1,'ok','','fixture'),
		(1,'system','internal_ca.created','internal_ca',?1,'ok','','fixture'),
		(1,'system','console_certificate.issued','console_certificate','01','ok','','fixture'),
		(1,'system','bootstrap.installed','bootstrap','','ok','','fixture'),
		(2,?2,'bootstrap.used','user',?2,'ok','','fixture')`, f.installation, splitAdminNamed)
	platformOK(t, err)
	return f
}

func (f inactiveFixture) insertSpentApproval(t *testing.T, q Querier) {
	t.Helper()
	_, err := q.ExecContext(t.Context(), `INSERT INTO approvals(id,kind,state,action,created_by,created_ms,expires_ms,used_ms,used_by,binding_ids,actions,objects)
		VALUES(?1,'single_use','used','activate_tenant_separation',?2,3,8,4,?3,'null','null',json_array(
		json_object('type','cell_instance','id',?4),json_object('type','installation','id',?5),
		json_object('type','split_admin','id',?2),json_object('type','split_attempt','id',?3),
		json_object('type','split_plan_sha256','id',lower(hex(randomblob(32)))),json_object('type','tenant','id',?6)))`,
		f.approval, splitAdminNamed, f.attempt, f.cell, f.installation, projectTenant)
	platformOK(t, err)
}

func (f inactiveFixture) appendAdmission(t *testing.T, q Querier, prev string) {
	t.Helper()
	_, err := q.ExecContext(t.Context(), `INSERT INTO audit_log(ts_ms,actor,action,object_type,object_id,outcome,prev_hash,hash) VALUES
		(3,?1,'approval.created','approval',?2,'ok',?4,'fixture'),
		(4,?1,'approval.used','approval',?2,'ok','','fixture'),
		(4,?1,'migration.authorized','split_attempt',?3,'ok','','fixture')`, splitAdminNamed, f.approval, f.attempt, prev)
	platformOK(t, err)
}

func (f inactiveFixture) appendAdmissionAndBackup(t *testing.T, q Querier, prev string) {
	t.Helper()
	f.appendAdmission(t, q, prev)
	f.appendBackupEvents(t, q)
}

func (f inactiveFixture) appendBackupEvents(t *testing.T, q Querier) {
	t.Helper()
	_, err := q.ExecContext(t.Context(), `INSERT INTO audit_log(ts_ms,actor,action,object_type,object_id,outcome,prev_hash,hash) VALUES
		(5,'system:migration','migration.backup_publish_intent','instance',?1,'ok','','fixture'),
		(5,'system:migration','migration.backup_created','instance',?1,'ok','','fixture')`, f.installation)
	platformOK(t, err)
}

func stageInactiveFixture(t *testing.T, f inactiveFixture) inactiveFixture {
	t.Helper()
	ctx := t.Context()
	f.source = splitUsersReader(t, f.db)
	migrationFixtures(t, f.staged, `INSERT INTO instance VALUES(1,'`+f.installation+`',5);
		UPDATE database_role SET role='platform',preparing=1;`+secretPlanProbe+`
		UPDATE secrets SET id='sec_eeeeeeeeeeeeeeeeeeeeeeee';`)
	sealTransferFixture(t, f.staged.SQL(), "sec_eeeeeeeeeeeeeeeeeeeeeeee", f.transferFixture.source)
	platformOK(t, f.staged.Tx(ctx, func(tx *sql.Tx) error {
		if err := StageSplitUsers(ctx, f.source, tx); err != nil {
			return err
		}
		if err := StageSplitAuthority(ctx, f.source, tx); err != nil {
			return err
		}
		return StageSplitUpdates(ctx, f.source, tx)
	}))
	migrationFixtures(t, f.staged, `INSERT INTO tenants(id,name,is_default,state,generation,schema_version,created_ms,state_ms)
		VALUES('`+projectTenant+`','Default',1,'active',1,(SELECT max(version) FROM schema_migrations),5,5);
		INSERT INTO tenant_keys(tenant_id,version,wrapping_version,wrapped_dek,ciphertext,state,created_ms)
		VALUES('`+projectTenant+`',1,1,randomblob(60),randomblob(60),'active',5);
		INSERT INTO tenant_members VALUES('`+splitAdminNamed+`','platform',NULL,'admin',5),
		('`+splitAdminNamed+`','`+projectTenant+`','`+projectTenant+`','admin',5);
		INSERT INTO audit_log(ts_ms,actor,action,object_type,object_id,outcome,prev_hash,hash) VALUES
		(5,'system','platform.preparing','instance','`+f.installation+`','ok','','fixture'),
		(5,'`+splitAdminNamed+`','access.prepared','tenant','`+projectTenant+`','ok','','fixture')`)
	f.platform = splitUsersReader(t, f.staged)
	return f
}

func (f inactiveFixture) tenant() DatabaseRole {
	return DatabaseRole{Role: "tenant", TenantID: projectTenant, PlatformInstanceID: f.installation}
}

func (f inactiveFixture) flip(t *testing.T, tx *sql.Tx) {
	t.Helper()
	ctx := t.Context()
	f.prepare(t, tx, f.platform)
	platformOK(t, ClearSplitPlatform(ctx, tx, f.source, f.platform, f.installation))
	_, err := tx.ExecContext(ctx, `UPDATE main.instance SET instance_id=?`, f.cell)
	platformOK(t, err)
	platformOK(t, SetDatabaseRole(ctx, tx, DatabaseRole{Role: "combined"}, f.tenant()))
	f.check(t, tx, f.tenant(), ErrConflict) // not yet F
	_, err = tx.ExecContext(ctx, `INSERT INTO main.audit_log(ts_ms,actor,action,object_type,object_id,outcome,prev_hash,hash)
		VALUES(6,'system:migration','migration.flipped','split_attempt',?,'ok','','fixture')`, f.attempt)
	platformOK(t, err)
}

func (f inactiveFixture) check(t *testing.T, tx *sql.Tx, role DatabaseRole, want error) {
	t.Helper()
	before := transientChanges(t, tx)
	if got := CheckSplitInactive(t.Context(), tx, role, f.installation, f.attempt, f.approval); got != want {
		t.Fatalf("%s: got %v, want %v", role.Role, got, want)
	}
	if transientChanges(t, tx) != before {
		t.Fatal("inactive check wrote to the transaction")
	}
}

func TestCheckSplitInactiveBoundaries(t *testing.T) {
	f := newInactiveFixture(t)
	b, q := DatabaseRole{Role: "combined"}, DatabaseRole{Role: "platform", Preparing: true}
	f.check(t, f.source, b, nil)
	f.check(t, f.platform, q, nil)
	writer := inventoryTx(t, f.db.SQL())
	f.check(t, writer, b, nil)
	f.flip(t, writer)
	f.check(t, writer, f.tenant(), nil)
	f.check(t, writer, b, ErrConflict)
	platformOK(t, writer.Rollback())
	f.check(t, splitUsersReader(t, f.db), b, nil)
	writer = inventoryTx(t, f.db.SQL())
	f.flip(t, writer)
	f.check(t, writer, f.tenant(), nil)
	platformOK(t, writer.Commit())
	f.check(t, f.source, b, nil) // pinned B, not a new observation
	fresh := splitUsersReader(t, f.db)
	f.check(t, fresh, f.tenant(), nil)
	f.check(t, fresh, b, ErrConflict)
}

func TestCheckSplitInactiveInputs(t *testing.T) {
	f := newInactiveFixture(t)
	b := DatabaseRole{Role: "combined"}
	for _, r := range []DatabaseRole{{}, {Role: "combined", Preparing: true}, {Role: "combined", TenantID: projectTenant},
		{Role: "combined", PlatformInstanceID: f.installation}, f.tenant(), {Role: "other"}} {
		f.check(t, f.source, r, ErrConflict)
	}
	f.check(t, f.platform, DatabaseRole{Role: "platform"}, ErrConflict)
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	ended := inventoryTx(t, f.db.SQL())
	platformOK(t, ended.Rollback())
	for _, check := range []struct {
		ctx context.Context
		tx  *sql.Tx
	}{{nil, f.source}, {canceled, f.source}, {t.Context(), nil}, {t.Context(), ended}} {
		if CheckSplitInactive(check.ctx, check.tx, b, f.installation, f.attempt, f.approval) != ErrConflict {
			t.Fatal("unavailable transaction accepted")
		}
	}
	for _, ids := range [][3]string{{NewID("inst"), f.attempt, f.approval}, {f.installation, NewID("split"), f.approval},
		{f.installation, f.attempt, NewID("apv")}, {f.installation, "", f.approval}, {f.installation, f.attempt, ""}} {
		if CheckSplitInactive(t.Context(), f.source, b, ids[0], ids[1], ids[2]) != ErrConflict {
			t.Fatal("wrong binding accepted")
		}
	}
}
