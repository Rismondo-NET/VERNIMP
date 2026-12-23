package store

import (
	"strings"
	"testing"
)

func TestCheckSplitActiveAudit(t *testing.T) {
	t.Parallel()
	img := splitPlatformImage(t, newInactiveFixture(t))
	control := img.openPlatform(t)
	control.checkPublishSource(t, splitUsersReader(t, control.staged), nil)
	for name, alter := range map[string]func(*splitActiveEvent){
		"missing":     nil,
		"gap":         func(e *splitActiveEvent) { e.seq++ },
		"before-Q":    func(e *splitActiveEvent) { e.at = 4 },
		"actor":       func(e *splitActiveEvent) { e.actor = "system" },
		"action":      func(e *splitActiveEvent) { e.action = "migration.completed" },
		"object":      func(e *splitActiveEvent) { e.kind = "instance" },
		"attempt":     func(e *splitActiveEvent) { e.id = NewID("split") },
		"outcome":     func(e *splitActiveEvent) { e.outcome = "failed" },
		"predecessor": func(e *splitActiveEvent) { e.prev = "other" },
		"reused-head": func(e *splitActiveEvent) { e.hash = e.prev },
		"detail":      func(e *splitActiveEvent) { e.detail = nil },
		"extra-field": func(e *splitActiveEvent) { e.detail["extra"] = 1 },
		"version":     func(e *splitActiveEvent) { e.detail["version"] = 2 },
		"flip-seq":    func(e *splitActiveEvent) { e.detail["flip_seq"] = 10 },
		"flip-type":   func(e *splitActiveEvent) { e.detail["flip_seq"] = "11" },
		"flip-hash":   func(e *splitActiveEvent) { e.detail["flip_hash"] = strings.Repeat("0", 64) },
		"plan":        func(e *splitActiveEvent) { e.detail["plan_sha256"] = strings.Repeat("F", 64) },
		"zero-plan":   func(e *splitActiveEvent) { e.detail["plan_sha256"] = strings.Repeat("0", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			f := img.openPlatform(t)
			tx := inventoryTx(t, f.staged.SQL())
			platformOK(t, finishPlatformFixture(t.Context(), tx, f))
			if alter != nil {
				e := f.activationEvent()
				alter(&e)
				e.appendTo(t, tx)
			}
			platformOK(t, tx.Commit())
			reader := splitUsersReader(t, f.staged)
			f.checkPublishSource(t, reader, ErrConflict)
			f.checkActive(t, reader, ErrConflict)
		})
	}
}

func TestCheckSplitActiveIndependentEvidence(t *testing.T) {
	f := newInactiveFixture(t)
	tx := inventoryTx(t, f.staged.SQL())
	platformOK(t, finishPlatformFixture(t.Context(), tx, f))
	// A different well-formed D/F and plausible time are not distinguishable
	// from trusted expectations by this structural reader alone.
	e := f.activationEvent()
	e.detail["plan_sha256"], e.detail["flip_hash"], e.at = strings.Repeat("c", 64), strings.Repeat("d", 64), 9
	e.appendTo(t, tx)
	platformOK(t, tx.Commit())
	f.checkActive(t, splitUsersReader(t, f.staged), nil)
}

func TestCheckSplitActiveDrift(t *testing.T) {
	t.Parallel()
	img := splitPlatformImage(t, newSplitActiveFixture(t))
	control := img.openPlatform(t)
	control.checkActive(t, splitUsersReader(t, control.staged), nil)
	for name, statement := range map[string]string{
		"preparing":  `UPDATE main.database_role SET preparing=1`,
		"no-default": `UPDATE main.tenants SET is_default=0`,
		"suspended":  `UPDATE main.tenants SET state='suspended'`,
		"generation": `UPDATE main.tenants SET generation=2`,
		"extra-tenant": `INSERT INTO main.tenants(id,name,is_default,state,generation,schema_version,created_ms,state_ms)
			VALUES('tenant_'||lower(hex(randomblob(12))),'Other',0,'active',1,107,5,5)`,
		"membership": `UPDATE main.tenant_members SET role='viewer' WHERE tenant_id IS NOT NULL`,
		"key-state":  `UPDATE main.tenant_keys SET state='retained'`,
		"key-box":    `PRAGMA ignore_check_constraints=ON; UPDATE main.tenant_keys SET wrapped_dek=zeroblob(59); PRAGMA ignore_check_constraints=OFF`,
		"key-type":   `PRAGMA ignore_check_constraints=ON; UPDATE main.tenant_keys SET ciphertext=hex(zeroblob(30)); PRAGMA ignore_check_constraints=OFF`,
		"disabled":   `UPDATE main.users SET disabled=1`,
		"verifier":   `UPDATE main.users SET password_hash='not-a-verifier'`,
		"authority":  `UPDATE main.internal_ca SET key_secret_id=(SELECT key_secret_id FROM main.console_certificate)`,
		"probe":      `UPDATE main.secrets SET purpose='other' WHERE object_id='kek-check'`,
		"route":      `INSERT INTO main.tenant_routes SELECT 'agent_host',randomblob(32),id,5 FROM main.tenants`,
		"claim":      `INSERT INTO main.device_claims SELECT randomblob(32),id,5 FROM main.tenants`,
		"session":    projectSession,
		"bootstrap":  projectBootstrap,
		"approval":   `INSERT INTO main.approvals(id,kind,state,created_by,created_ms,expires_ms) VALUES('other','standing','active','fixture',1,9)`,
		"scheduler":  `UPDATE main.heartbeat_settings SET next_attempt_ms=1`,
		"updates":    `UPDATE main.platform_updates SET checked_ms=1,next_ms=2,check_repository='fixture/test'`,
		"policy":     `UPDATE main.access_policy SET revision=2`,
		"trigger":    `CREATE TRIGGER unexpected BEFORE UPDATE ON database_role BEGIN SELECT 1; END`,
		"role-fk":    `ALTER TABLE main.tenant_routes ADD COLUMN unexpected INTEGER REFERENCES database_role(singleton)`,
		"schema":     `ALTER TABLE main.notification_alert_throttle RENAME TO unexpected`,
		"migration":  `INSERT INTO main.schema_migrations(version,name,applied_ms) VALUES(0,'unexpected',0)`,
	} {
		t.Run(name, func(t *testing.T) {
			f := img.openPlatform(t)
			migrationFixtures(t, f.staged, statement)
			reader := splitUsersReader(t, f.staged)
			f.checkActive(t, reader, ErrConflict)
			f.checkPublishSource(t, reader, ErrConflict)
		})
	}
}

func TestCheckSplitActiveForeignKey(t *testing.T) {
	f := newSplitActiveFixture(t)
	migrationFixtures(t, f.staged, `ALTER TABLE main.tenant_members ADD COLUMN unexpected TEXT REFERENCES tenants(id);
		PRAGMA foreign_keys=OFF; UPDATE main.tenant_members SET unexpected='missing' WHERE target='platform';
		PRAGMA foreign_keys=ON`)
	reader := splitUsersReader(t, f.staged)
	rows, err := reader.QueryContext(t.Context(), `PRAGMA main.integrity_check`)
	platformOK(t, err)
	if !splitCompactIntegrityOK(rows) || !inactiveCheck(t.Context(), reader, `SELECT count(*)=1 FROM main.pragma_foreign_key_check(NULL,'main')`) {
		t.Fatal("expected exactly one FK violation despite successful integrity check")
	}
	f.checkActive(t, reader, ErrConflict)
}

func TestCheckSplitActiveReaderState(t *testing.T) {
	f := newSplitActiveFixture(t)
	for name, statement := range map[string]string{
		"ignore-checks": `PRAGMA ignore_check_constraints=ON`,
		"audit":         `CREATE TEMP VIEW audit_log AS SELECT * FROM main.audit_log`,
		"role":          `CREATE TEMP VIEW database_role AS SELECT * FROM main.database_role`,
		"pragma":        `CREATE TEMP TABLE pragma_foreign_key_check(v)`,
		"unrelated":     `CREATE TEMP TABLE unrelated(v)`,
	} {
		t.Run(name, func(t *testing.T) {
			reader := splitUsersReader(t, f.staged)
			f.checkActive(t, reader, nil)
			// The database file remains mode=ro during TEMP setup.
			_, err := reader.ExecContext(t.Context(), `PRAGMA query_only=OFF; `+statement+`; PRAGMA query_only=ON`)
			platformOK(t, err)
			if !inactiveCheck(t.Context(), reader, `PRAGMA query_only`) {
				t.Fatal("reader is not query-only")
			}
			f.checkActive(t, reader, ErrConflict)
		})
	}
	f.checkActive(t, splitUsersReader(t, f.staged), nil)
}
