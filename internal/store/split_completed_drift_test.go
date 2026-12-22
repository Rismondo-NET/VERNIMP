package store

import "testing"

func TestCheckSplitCompletedAudit(t *testing.T) {
	seed := compactCellFixture(t)
	img := takeSplitImage(t, seed, seed.db)
	control := img.openCell(t)
	control.checkCompact(t, splitUsersReader(t, control.db), nil)
	for field, value := range map[string]any{
		"missing": nil, "seq": 13, "ts": 8, "actor": "system", "action": "migration.aborted",
		"type": "instance", "id": NewID("split"), "outcome": "failed", "prev": "other", "hash": "fixture",
		"detail": "{", "version": 2, "plan_sha256": "other", "flip_seq": 10, "flip_hash": "other",
		"platform_seq": 2, "platform_hash": "invalid",
	} {
		t.Run(field, func(t *testing.T) {
			f := completionFor(img.openCell(t))
			tx := f.finish(t)
			if field != "missing" {
				f.appendCompletion(t, tx, map[string]any{field: value})
			}
			platformOK(t, tx.Commit())
			reader := splitUsersReader(t, f.db)
			checkTerminalRead(t, reader, f.terminal, f.tag, nil)
			checkCompleted(t, reader, f.terminal, f.tag, ErrConflict)
		})
	}
}

func TestCheckSplitCompletedFreshness(t *testing.T) {
	f := newCompletedFixture(t)
	pinned := splitUsersReader(t, f.db)
	checkCompleted(t, pinned, f.terminal, f.tag, nil)
	migrationFixtures(t, f.db, `INSERT INTO main.audit_log(ts_ms,actor,action,outcome,prev_hash,hash)
		VALUES(8,'fixture','later','ok','fixture-completed','later')`)
	checkCompleted(t, pinned, f.terminal, f.tag, nil)
	fresh := splitUsersReader(t, f.db)
	checkTerminalRead(t, fresh, f.terminal, f.tag, nil)
	checkCompleted(t, fresh, f.terminal, f.tag, ErrConflict)
}

func TestCheckSplitCompletedOtherHistory(t *testing.T) {
	f := newCompletedFixture(t)
	other := NewID("split")
	grant := splitAttemptApproval(t, f.db, other)
	_, err := f.db.SQL().ExecContext(t.Context(), insertSplitAttemptFixture, other, f.installation, grant, []byte{2}, "aborted", 2, 3, 1)
	platformOK(t, err)
	reader := splitUsersReader(t, f.db)
	checkTerminalRead(t, reader, f.terminal, f.tag, nil)
	checkCompleted(t, reader, f.terminal, f.tag, ErrConflict)
}

func TestCheckSplitCompletedDrift(t *testing.T) {
	seed := newCompletedFixture(t)
	img := takeSplitImage(t, seed.inactiveFixture, seed.db)
	control := completionFor(img.openCell(t))
	checkCompleted(t, splitUsersReader(t, control.db), control.terminal, control.tag, nil)
	for name, statement := range map[string]string{
		"revision":       `UPDATE main.split_attempts SET revision=3`,
		"phase":          `UPDATE main.split_attempts SET phase='aborted'`,
		"tag":            `UPDATE main.split_attempts SET phase_tag=zeroblob(32)`,
		"trigger":        `CREATE TRIGGER unexpected AFTER UPDATE ON split_attempts BEGIN SELECT 1; END`,
		"grant":          `UPDATE main.approvals SET action='other'`,
		"scope":          `UPDATE main.approvals SET objects=json_set(objects,'$[2].id','` + splitAdminOther + `')`,
		"grant-time":     `UPDATE main.approvals SET expires_ms=used_ms`,
		"grant-json":     `UPDATE main.approvals SET objects='{'`,
		"extra-approval": `INSERT INTO main.approvals(id,kind,state,created_by,created_ms,expires_ms) VALUES('other','standing','active','fixture',1,9)`,
		"verifier":       `UPDATE main.users SET password_hash=hex(randomblob(20))`,
		"disabled":       `UPDATE main.users SET disabled=1`,
		"probe":          `UPDATE main.secrets SET purpose='other'`,
		"envelope":       splitAuthorityOther,
		"bootstrap":      projectBootstrap,
		"session":        projectSession,
		"cache":          projectAnswer,
		"platform-seed":  `INSERT INTO main.agent_console_address(singleton) VALUES(1)`,
		"registry": `INSERT INTO main.tenants(id,name,is_default,state,generation,schema_version,created_ms,state_ms)
			VALUES('` + projectTenant + `','Default',1,'active',1,104,5,5)`,
		"scheduler": `UPDATE main.heartbeat_settings SET next_attempt_ms=1`,
		"policy":    `UPDATE main.access_policy SET revision=2`,
		"schema":    `CREATE TABLE main.unexpected(v)`,
		"migration": `INSERT INTO main.schema_migrations(version,name,applied_ms) VALUES(0,'unexpected',0)`,
	} {
		t.Run(name, func(t *testing.T) {
			f := completionFor(img.openCell(t))
			migrationFixtures(t, f.db, statement)
			checkCompleted(t, splitUsersReader(t, f.db), f.terminal, f.tag, ErrConflict)
		})
	}
}

func TestCheckSplitCompletedForeignKey(t *testing.T) {
	f := newCompletedFixture(t)
	// Keep all expected identities intact; isolate a real FK violation in a
	// disposable column outside the selected fields.
	migrationFixtures(t, f.db, `ALTER TABLE main.users ADD COLUMN unexpected TEXT REFERENCES tenants(id);
		PRAGMA foreign_keys=OFF; UPDATE main.users SET unexpected='missing'; PRAGMA foreign_keys=ON`)
	reader := splitUsersReader(t, f.db)
	checkTerminalRead(t, reader, f.terminal, f.tag, nil)
	rows, err := reader.QueryContext(t.Context(), `PRAGMA main.integrity_check`)
	platformOK(t, err)
	if !splitCompactIntegrityOK(rows) || !inactiveCheck(t.Context(), reader, `SELECT count(*)=1 FROM main.pragma_foreign_key_check(NULL,'main')`) {
		t.Fatal("expected one FK violation despite a successful integrity check")
	}
	checkCompleted(t, reader, f.terminal, f.tag, ErrConflict)
}

func TestCheckSplitCompletedReaderState(t *testing.T) {
	f := newCompletedFixture(t)
	for name, statement := range map[string]string{
		"ignore-checks": `PRAGMA ignore_check_constraints=ON`,
		"audit":         `CREATE TEMP VIEW audit_log AS SELECT * FROM main.audit_log`,
		"attempt":       `CREATE TEMP VIEW split_attempts AS SELECT * FROM main.split_attempts`,
		"pragma":        `CREATE TEMP TABLE pragma_foreign_key_check(v)`,
		"unrelated":     `CREATE TEMP TABLE unrelated(v)`,
	} {
		t.Run(name, func(t *testing.T) {
			reader := splitUsersReader(t, f.db)
			checkCompleted(t, reader, f.terminal, f.tag, nil)
			// Underlying file remains mode=ro during TEMP setup.
			_, err := reader.ExecContext(t.Context(), `PRAGMA query_only=OFF; `+statement+`; PRAGMA query_only=ON`)
			platformOK(t, err)
			if !inactiveCheck(t.Context(), reader, `PRAGMA query_only`) {
				t.Fatal("reader is not query-only")
			}
			checkCompleted(t, reader, f.terminal, f.tag, ErrConflict)
		})
	}
	checkCompleted(t, splitUsersReader(t, f.db), f.terminal, f.tag, nil)
}
