package store

import "testing"

func TestClassifySplitRestartAmbiguity(t *testing.T) {
	f := restartOriginal(t, true)
	f.check(t, splitUsersReader(t, f.DB), SplitRestartUnknown)
	f.add(t, "aborted", 4)
	f.check(t, splitUsersReader(t, f.DB), SplitRestartUnknown)
	f.add(t, "completed", 4)
	f.check(t, splitUsersReader(t, f.DB), SplitRestartTerminal)
	f.add(t, "staging_started", 3)
	f.check(t, splitUsersReader(t, f.DB), SplitRestartUnknown)
	migrationFixtures(t, f.DB, `UPDATE split_attempts SET phase='completed',revision=4 WHERE phase='staging_started'`)
	f.check(t, splitUsersReader(t, f.DB), SplitRestartUnknown)

	g := restartOriginal(t, false)
	g.add(t, "publishing_intent", 1)
	migrationFixtures(t, g.DB, `DROP INDEX split_attempts_one_open`)
	g.add(t, "admitted", 0)
	g.check(t, splitUsersReader(t, g.DB), SplitRestartUnknown)
}

func TestClassifySplitRestartDuplicateHistory(t *testing.T) {
	f := restartOriginal(t, false)
	f.add(t, "aborted", 1)
	// Simulate lost constraints only in this disposable database. A duplicate
	// terminal row does not occupy the open slot but is not a second attempt.
	migrationFixtures(t, f.DB, `ALTER TABLE split_attempts RENAME TO original;
		CREATE TABLE split_attempts AS SELECT * FROM original UNION ALL SELECT * FROM original`)
	f.check(t, splitUsersReader(t, f.DB), SplitRestartUnknown)
}

func TestClassifySplitRestartEmptyDrift(t *testing.T) {
	for name, setup := range map[string]string{
		"missing-register":  `DROP TABLE split_attempts`,
		"view-instead":      `ALTER TABLE split_attempts RENAME TO original; CREATE VIEW split_attempts AS SELECT * FROM original`,
		"missing-approvals": `ALTER TABLE approvals RENAME TO missing`,
		"missing-role":      `DELETE FROM database_role`,
		"extra-role":        `INSERT INTO database_role(singleton,role) VALUES(2,'combined')`,
		"missing-instance":  `DELETE FROM instance`,
		"extra-instance":    `INSERT INTO instance VALUES(2,'other',1)`,
		"wrong-instance":    `UPDATE instance SET instance_id='inst_'||lower(hex(randomblob(12)))`,
		"empty-tenant":      `UPDATE database_role SET tenant_id=''`,
		"empty-platform":    `UPDATE database_role SET platform_instance_id=''`,
		"preparing":         `UPDATE database_role SET preparing=1`,
		"trigger":           `CREATE TRIGGER unexpected BEFORE UPDATE ON split_attempts BEGIN SELECT 1; END`,
	} {
		t.Run(name, func(t *testing.T) {
			f := restartOriginal(t, false)
			migrationFixtures(t, f.DB, `PRAGMA ignore_check_constraints=ON; `+setup+`; PRAGMA ignore_check_constraints=OFF`)
			f.check(t, splitUsersReader(t, f.DB), SplitRestartUnknown)
		})
	}
}

func TestClassifySplitRestartWrongRole(t *testing.T) {
	f := restartOriginal(t, false)
	migrationFixtures(t, f.DB, `UPDATE database_role SET role='platform',preparing=1`)
	f.role = DatabaseRole{Role: "platform", Preparing: true}
	f.check(t, splitUsersReader(t, f.DB), SplitRestartUnknown)
	migrationFixtures(t, f.DB, `UPDATE database_role SET preparing=0`)
	f.role.Preparing = false
	f.check(t, splitUsersReader(t, f.DB), SplitRestartUnknown)
	f.add(t, "admitted", 0)
	f.check(t, splitUsersReader(t, f.DB), SplitRestartUnknown)

	g := restartOriginal(t, true)
	g.add(t, "staging_started", 3)
	_, err := g.SQL().ExecContext(t.Context(), `UPDATE instance SET instance_id=?`, g.installation)
	platformOK(t, err)
	g.instance = g.installation
	g.check(t, splitUsersReader(t, g.DB), SplitRestartUnknown)
	migrationFixtures(t, g.DB, `UPDATE instance SET instance_id='inst_AAAAAAAAAAAAAAAAAAAAAAAA'`)
	g.instance = "inst_AAAAAAAAAAAAAAAAAAAAAAAA"
	g.check(t, splitUsersReader(t, g.DB), SplitRestartUnknown)
}

func TestClassifySplitRestartRegisterDrift(t *testing.T) {
	// The current attempt looks fine. Even one invalid older row must veto it.
	for name, assignment := range map[string]string{
		"another-installation": `installation_id='inst_'||lower(hex(randomblob(12)))`,
		"phase":                `phase='unknown'`,
		"case":                 `phase='ABORTED'`,
		"underflow":            `revision=0`,
		"overflow":             `revision=5`,
		"fractional-revision":  `revision=2.5`,
		"fractional-admission": `admitted_ms=2.5,changed_ms=3`,
		"fractional-change":    `changed_ms=2.5`,
		"zero":                 `admitted_ms=0`,
		"backdated":            `changed_ms=1`,
		"order-empty":          `order_body=x''`,
		"order-long":           `order_body=zeroblob(16385)`,
		"order-text":           `order_body='invalid'`,
		"order-tag":            `order_tag=zeroblob(31)`,
		"phase-tag":            `phase_tag=zeroblob(33)`,
		"text-tag":             `phase_tag=hex(zeroblob(16))`,
	} {
		t.Run(name, func(t *testing.T) {
			f := restartOriginal(t, false)
			f.add(t, "aborted", 2)
			// Unknown spellings themselves occupy the file-wide open slot.
			if name == "phase" || name == "case" {
				f.add(t, "aborted", 1)
			} else {
				f.add(t, "backup_started", 2)
			}
			migrationFixtures(t, f.DB, `PRAGMA ignore_check_constraints=ON; UPDATE split_attempts SET `+assignment+` WHERE phase='aborted' AND revision=2; PRAGMA ignore_check_constraints=OFF`)
			f.check(t, splitUsersReader(t, f.DB), SplitRestartUnknown)
		})
	}
}

func TestClassifySplitRestartRevisions(t *testing.T) {
	for rev, phase := range []string{"admitted", "publishing_intent", "backup_started", "staging_started", "completed"} {
		t.Run(phase, func(t *testing.T) {
			f := restartOriginal(t, rev == 4)
			f.add(t, phase, rev)
			if rev == 0 {
				migrationFixtures(t, f.DB, `PRAGMA ignore_check_constraints=ON; UPDATE split_attempts SET changed_ms=3; PRAGMA ignore_check_constraints=OFF`)
				f.check(t, splitUsersReader(t, f.DB), SplitRestartUnknown)
			}
			migrationFixtures(t, f.DB, `PRAGMA ignore_check_constraints=ON; UPDATE split_attempts SET changed_ms=2,revision=revision+1; PRAGMA ignore_check_constraints=OFF`)
			f.check(t, splitUsersReader(t, f.DB), SplitRestartUnknown)
		})
	}
}

func TestClassifySplitRestartSpending(t *testing.T) {
	for name, setup := range map[string]string{
		"orphan":       `PRAGMA foreign_keys=OFF; DELETE FROM approvals; PRAGMA foreign_keys=ON`,
		"unregistered": `DELETE FROM split_attempts`,
		"wrong-spend":  `UPDATE approvals SET used_by='other'`,
		"wrong-action": `UPDATE approvals SET action='other'`,
		"wrong-kind":   `UPDATE approvals SET kind='standing'`,
		"wrong-state":  `UPDATE approvals SET state='active'`,
		"null-time":    `UPDATE approvals SET used_ms=NULL`,
		"late":         `UPDATE approvals SET used_ms=3,expires_ms=4`,
		"duplicate-spend": `INSERT INTO approvals(id,kind,state,created_by,created_ms,expires_ms,used_ms,used_by)
			SELECT 'apv_'||lower(hex(randomblob(12))),kind,state,created_by,created_ms,expires_ms,used_ms,used_by FROM approvals`,
		"bad-attempt": `PRAGMA ignore_check_constraints=ON; UPDATE split_attempts SET attempt_id=upper(attempt_id);
			UPDATE approvals SET used_by=upper(used_by); PRAGMA ignore_check_constraints=OFF`,
		"bad-approval": `PRAGMA foreign_keys=OFF; PRAGMA ignore_check_constraints=ON;
			UPDATE split_attempts SET approval_id=approval_id||char(0); UPDATE approvals SET id=id||char(0);
			PRAGMA ignore_check_constraints=OFF; PRAGMA foreign_keys=ON`,
	} {
		t.Run(name, func(t *testing.T) {
			f := restartOriginal(t, false)
			f.add(t, "aborted", 1)
			migrationFixtures(t, f.DB, setup)
			f.check(t, splitUsersReader(t, f.DB), SplitRestartUnknown)
		})
	}
}

func TestClassifySplitRestartReaderState(t *testing.T) {
	f := restartOriginal(t, false)
	f.add(t, "backup_started", 2)
	for name, setup := range map[string]string{
		"ignored":   `PRAGMA ignore_check_constraints=ON`,
		"temp":      `CREATE TEMP VIEW split_attempts AS SELECT * FROM main.split_attempts WHERE 0`,
		"unrelated": `CREATE TEMP TABLE unrelated(v)`,
	} {
		t.Run(name, func(t *testing.T) {
			tx := splitUsersReader(t, f.DB)
			f.check(t, tx, SplitRestartOpen)
			_, err := tx.ExecContext(t.Context(), `PRAGMA query_only=OFF; `+setup+`; PRAGMA query_only=ON`)
			platformOK(t, err)
			if !inactiveCheck(t.Context(), tx, `PRAGMA query_only`) {
				t.Fatal("reader not query-only")
			}
			f.check(t, tx, SplitRestartUnknown)
		})
	}
	f.check(t, splitUsersReader(t, f.DB), SplitRestartOpen)
}
