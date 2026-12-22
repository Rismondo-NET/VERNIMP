package store

import "testing"

func TestCheckSplitPublishSourceDrift(t *testing.T) {
	for name, statement := range map[string]string{
		"no-default": `UPDATE main.tenants SET is_default=0`,
		"extra-tenant": `INSERT INTO main.tenants(id,name,is_default,state,generation,schema_version,created_ms,state_ms)
			VALUES('tenant_'||lower(hex(randomblob(12))),'Other',0,'active',1,107,5,5)`,
		"suspended":  `UPDATE main.tenants SET state='suspended'`,
		"generation": `UPDATE main.tenants SET generation=2`,
		"key-state":  `UPDATE main.tenant_keys SET state='retained'`,
		"route":      `INSERT INTO main.tenant_routes SELECT 'agent_host',randomblob(32),id,5 FROM main.tenants`,
		"claim":      `INSERT INTO main.device_claims SELECT randomblob(32),id,5 FROM main.tenants`,
		"scheduler":  `UPDATE main.heartbeat_settings SET next_attempt_ms=10`,
		"audit-suffix": `INSERT INTO main.audit_log(ts_ms,actor,action,object_type,object_id,outcome,prev_hash,hash)
			VALUES(6,'fixture','extra','fixture','','ok','fixture','fixture')`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newInactiveFixture(t)
			migrationFixtures(t, f.staged, statement)
			f.checkPublishSource(t, splitUsersReader(t, f.staged), ErrConflict)
		})
	}
}

func TestCheckSplitPublishSourceBeyondInactive(t *testing.T) {
	for name, statement := range map[string]string{
		"trigger":      `CREATE TRIGGER unexpected BEFORE UPDATE ON database_role BEGIN SELECT 1; END`,
		"incoming-fk":  `ALTER TABLE main.tenant_routes ADD COLUMN unexpected INTEGER REFERENCES database_role(singleton)`,
		"wrapped-size": `UPDATE main.tenant_keys SET wrapped_dek=zeroblob(59)`,
		"box-size":     `UPDATE main.tenant_keys SET ciphertext=zeroblob(61)`,
		"wrapped-type": `UPDATE main.tenant_keys SET wrapped_dek=hex(zeroblob(30))`,
		"box-type":     `UPDATE main.tenant_keys SET ciphertext=hex(zeroblob(30))`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newInactiveFixture(t)
			migrationFixtures(t, f.staged, `PRAGMA ignore_check_constraints=ON; `+statement+`; PRAGMA ignore_check_constraints=OFF`)
			reader := splitUsersReader(t, f.staged)
			f.check(t, reader, DatabaseRole{Role: "platform", Preparing: true}, nil)
			f.checkPublishSource(t, reader, ErrConflict)
		})
	}
}

func TestCheckSplitPublishSourceForeignKey(t *testing.T) {
	f := newInactiveFixture(t)
	// The membership still matches Q; only the extra fixture FK is broken.
	migrationFixtures(t, f.staged, `ALTER TABLE main.tenant_members ADD COLUMN unexpected TEXT REFERENCES tenants(id);
		PRAGMA foreign_keys=OFF; UPDATE main.tenant_members SET unexpected='missing' WHERE target='platform';
		PRAGMA foreign_keys=ON`)
	reader := splitUsersReader(t, f.staged)
	if !inactiveCheck(t.Context(), reader, `SELECT count(*)=1 FROM main.pragma_foreign_key_check(NULL,'main')`) {
		t.Fatal("fixture did not create exactly one foreign key violation")
	}
	rows, err := reader.QueryContext(t.Context(), `PRAGMA main.integrity_check`)
	platformOK(t, err)
	if !splitCompactIntegrityOK(rows) {
		t.Fatal("expected a clean integrity result despite the broken foreign key")
	}
	f.checkPublishSource(t, reader, ErrConflict)
}

func TestCheckSplitPublishSourceReaderState(t *testing.T) {
	f := newInactiveFixture(t)
	for name, statement := range map[string]string{
		"ignore-checks": `PRAGMA ignore_check_constraints=ON`,
		"role":          `CREATE TEMP VIEW database_role AS SELECT * FROM main.database_role`,
		"tenant":        `CREATE TEMP TABLE tenants AS SELECT * FROM main.tenants`,
		"user":          `CREATE TEMP VIEW users AS SELECT * FROM main.users`,
		"key":           `CREATE TEMP VIEW tenant_keys AS SELECT * FROM main.tenant_keys`,
		"pragma":        `CREATE TEMP TABLE pragma_foreign_key_check(v)`,
		"unrelated":     `CREATE TEMP TABLE unrelated(v)`,
	} {
		t.Run(name, func(t *testing.T) {
			reader := splitUsersReader(t, f.staged)
			f.checkPublishSource(t, reader, nil)
			// The file stays mode=ro. Prepare connection-local state only.
			_, err := reader.ExecContext(t.Context(), `PRAGMA query_only=OFF; `+statement+`; PRAGMA query_only=ON`)
			platformOK(t, err)
			if !inactiveCheck(t.Context(), reader, `PRAGMA query_only`) {
				t.Fatal("reader is not query-only")
			}
			f.checkPublishSource(t, reader, ErrConflict)
		})
	}
	f.checkPublishSource(t, splitUsersReader(t, f.staged), nil)
}
