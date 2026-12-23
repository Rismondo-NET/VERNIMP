package store

import (
	"context"
	"database/sql"
	"testing"
)

func finishPlatformFixture(ctx context.Context, tx *sql.Tx, f inactiveFixture) error {
	return FinishSplitPlatform(ctx, tx, f.installation, f.attempt, f.approval, projectTenant, splitAdminNamed)
}

// The caller, never FinishSplitPlatform, supplies the event in the writer.
// This is synthetic metadata only, not a signed or verified audit chain.
func appendPlatformFinishFixture(t *testing.T, tx *sql.Tx, f inactiveFixture) {
	t.Helper()
	_, err := tx.ExecContext(t.Context(), `INSERT INTO main.audit_log(ts_ms,actor,action,object_type,object_id,outcome,prev_hash,hash)
		VALUES(7,'system:migration','platform.activated','split_attempt',?,'ok','fixture','fixture')`, f.attempt)
	platformOK(t, err)
}

func checkFinishedPlatform(t *testing.T, tx *sql.Tx, f inactiveFixture, auditRows int) {
	t.Helper()
	var ok bool
	platformOK(t, tx.QueryRowContext(t.Context(), `SELECT
		(SELECT count(*) FROM main.database_role)=1 AND EXISTS(SELECT 1 FROM main.database_role
			WHERE singleton=1 AND role='platform' AND preparing=0 AND tenant_id IS NULL AND platform_instance_id IS NULL)
		AND (SELECT instance_id FROM main.instance WHERE id=1)=?1
		AND (SELECT count(*) FROM main.tenants)=1 AND EXISTS(SELECT 1 FROM main.tenants
			WHERE id=?2 AND is_default=1 AND generation=1 AND state='active')
		AND (SELECT count(*) FROM main.tenant_members WHERE user_id=?3 AND role='admin')=2
		AND (SELECT count(*) FROM main.audit_log)=?4 AND NOT EXISTS(SELECT 1 FROM main.tenant_routes)
		AND NOT EXISTS(SELECT 1 FROM main.device_claims)`, f.installation, projectTenant, splitAdminNamed, auditRows).Scan(&ok))
	if !ok {
		t.Fatal("unexpected platform state or audit count")
	}
	f.check(t, tx, DatabaseRole{Role: "platform", Preparing: true}, ErrConflict)
}

func refusePlatformFinish(t *testing.T, tx *sql.Tx, f inactiveFixture) {
	t.Helper()
	before := transientChanges(t, tx)
	if finishPlatformFixture(t.Context(), tx, f) != ErrConflict || transientChanges(t, tx) != before {
		t.Fatal("expected platform refusal without changes")
	}
}

func TestFinishSplitPlatform(t *testing.T) {
	ctx := t.Context()
	f := newInactiveFixture(t)
	q := DatabaseRole{Role: "platform", Preparing: true}
	f.check(t, f.platform, q, nil)
	// A later caller error must roll back both the role and the audit append.
	reached := false
	err := f.staged.Tx(ctx, func(tx *sql.Tx) error {
		before := transientChanges(t, tx)
		if err := finishPlatformFixture(ctx, tx, f); err != nil {
			return err
		}
		if transientChanges(t, tx)-before != 1 {
			t.Fatal("expected exactly one role change")
		}
		checkFinishedPlatform(t, tx, f, 2)
		refusePlatformFinish(t, tx, f)
		appendPlatformFinishFixture(t, tx, f)
		checkFinishedPlatform(t, tx, f, 3)
		f.check(t, splitUsersReader(t, f.staged), q, nil)
		reached = true
		return ErrConflict
	})
	if !reached || err != ErrConflict {
		t.Fatal("expected caller rollback after the transition")
	}
	f.check(t, splitUsersReader(t, f.staged), q, nil)

	// Isolated store fixture only: demonstrate visibility, not an authenticated A.
	tx := inventoryTx(t, f.staged.SQL())
	platformOK(t, finishPlatformFixture(ctx, tx, f))
	checkFinishedPlatform(t, tx, f, 2)
	appendPlatformFinishFixture(t, tx, f)
	platformOK(t, tx.Commit())
	f.check(t, f.platform, q, nil) // pinned Q, not a fresh observation
	checkFinishedPlatform(t, splitUsersReader(t, f.staged), f, 3)
	stale := inventoryTx(t, f.staged.SQL())
	refusePlatformFinish(t, stale, f)
	checkFinishedPlatform(t, stale, f, 3)
}

func TestFinishSplitPlatformIDs(t *testing.T) {
	f := newInactiveFixture(t)
	tx := inventoryTx(t, f.staged.SQL())
	for _, tc := range []struct {
		name                                           string
		installation, attempt, approval, tenant, admin string
	}{
		{"installation", NewID("inst"), f.attempt, f.approval, projectTenant, splitAdminNamed},
		{"attempt", f.installation, "split_x", f.approval, projectTenant, splitAdminNamed},
		{"approval", f.installation, f.attempt, "", projectTenant, splitAdminNamed},
		{"tenant", f.installation, f.attempt, f.approval, NewID("tenant"), splitAdminNamed},
		{"admin", f.installation, f.attempt, f.approval, projectTenant, splitAdminOther},
		{"name-not-id", f.installation, f.attempt, f.approval, "Default", splitAdminNamed},
		{"login-not-id", f.installation, f.attempt, f.approval, projectTenant, "admin"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := transientChanges(t, tx)
			if FinishSplitPlatform(t.Context(), tx, tc.installation, tc.attempt, tc.approval, tc.tenant, tc.admin) != ErrConflict ||
				transientChanges(t, tx) != before {
				t.Fatal("accepted unexpected identity or wrote on refusal")
			}
		})
	}
	f.check(t, tx, DatabaseRole{Role: "platform", Preparing: true}, nil)
}

func TestFinishSplitPlatformDrift(t *testing.T) {
	f := newInactiveFixture(t)
	q := DatabaseRole{Role: "platform", Preparing: true}
	for _, tc := range []struct {
		name, setup string
		stillQ      bool // CheckSplitInactive checks data, not the full schema.
	}{
		{"already-active", `UPDATE database_role SET preparing=0`, false},
		{"other-instance", `UPDATE instance SET instance_id='inst_'||lower(hex(randomblob(12)))`, false},
		{"missing-default", `UPDATE tenants SET is_default=0`, false},
		{"extra-tenant", `INSERT INTO tenants(id,name,is_default,state,generation,schema_version,created_ms,state_ms)
			VALUES('tenant_'||lower(hex(randomblob(12))),'Other',0,'active',1,104,5,5)`, false},
		{"suspended", `UPDATE tenants SET state='suspended'`, false},
		{"membership", `UPDATE tenant_members SET role='viewer' WHERE tenant_id IS NOT NULL`, false},
		{"key", `UPDATE tenant_keys SET state='retained'`, false},
		{"route", `INSERT INTO tenant_routes SELECT 'agent_host',randomblob(32),id,5 FROM tenants`, false},
		{"claim", `INSERT INTO device_claims SELECT randomblob(32),id,5 FROM tenants`, false},
		{"seed", `UPDATE heartbeat_settings SET next_attempt_ms=10`, false},
		{"audit-suffix", `INSERT INTO audit_log(ts_ms,actor,action,object_type,object_id,outcome,prev_hash,hash)
			VALUES(6,'fixture','extra','fixture','','ok','fixture','fixture')`, false},
		{"shadow", `CREATE TEMP TABLE database_role AS SELECT * FROM main.database_role`, false},
		{"temp-trigger", `CREATE TEMP TRIGGER unexpected BEFORE UPDATE ON main.database_role BEGIN SELECT 1; END`, false},
		{"main-trigger", `CREATE TRIGGER unexpected AFTER UPDATE OF preparing ON database_role
			BEGIN UPDATE tenants SET generation=2; END`, true},
		{"inert-trigger", `CREATE TRIGGER unexpected BEFORE UPDATE ON database_role BEGIN SELECT 1; END`, true},
		{"incoming-fk", `ALTER TABLE tenant_routes ADD COLUMN unexpected INTEGER REFERENCES database_role(singleton)`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := inventoryTx(t, f.staged.SQL())
			_, err := tx.ExecContext(t.Context(), tc.setup)
			platformOK(t, err)
			if tc.stillQ {
				f.check(t, tx, q, nil)
			}
			refusePlatformFinish(t, tx, f)
		})
	}
	f.check(t, splitUsersReader(t, f.staged), q, nil)
}

func TestFinishSplitPlatformTransactions(t *testing.T) {
	ctx := t.Context()
	f := newInactiveFixture(t)
	refusePlatformFinish(t, f.platform, f)
	original := inventoryTx(t, f.db.SQL())
	refusePlatformFinish(t, original, f)
	f.flip(t, original)
	refusePlatformFinish(t, original, f)
	platformOK(t, original.Rollback())
	tx := inventoryTx(t, f.staged.SQL())
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	before := transientChanges(t, tx)
	if finishPlatformFixture(nil, tx, f) != ErrConflict || finishPlatformFixture(ctx, nil, f) != ErrConflict ||
		finishPlatformFixture(canceled, tx, f) != ErrConflict || transientChanges(t, tx) != before {
		t.Fatal("expected live context and transaction")
	}
	platformOK(t, tx.Rollback())
	if finishPlatformFixture(ctx, tx, f) != ErrConflict {
		t.Fatal("accepted ended transaction")
	}
	conn, err := f.staged.SQL().Conn(ctx)
	platformOK(t, err)
	defer conn.Close()
	_, err = conn.ExecContext(ctx, `PRAGMA foreign_keys=OFF`)
	platformOK(t, err)
	tx, err = conn.BeginTx(ctx, nil)
	platformOK(t, err)
	defer tx.Rollback()
	refusePlatformFinish(t, tx, f)
	platformOK(t, tx.Rollback())
	_, err = conn.ExecContext(ctx, `PRAGMA foreign_keys=ON`)
	platformOK(t, err)
}
