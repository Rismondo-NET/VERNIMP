package store

import "testing"

func TestCheckSplitTerminalDrift(t *testing.T) {
	for _, to := range []string{"completed", "aborted"} {
		t.Run(to, func(t *testing.T) {
			f := newTerminalFixture(t, to)
			// A different, unused-by-this-attempt approval makes it possible
			// to change the register's FK without breaking referential integrity.
			other := NewID("split")
			grant := splitAttemptApproval(t, f.DB, other)
			tx := inventoryTx(t, f.SQL())
			platformOK(t, f.finish(t.Context(), tx))
			checkTerminalRead(t, tx, f.step, f.newTag, nil)
			platformOK(t, tx.Commit())

			cases := map[string]string{
				"phase":             `UPDATE split_attempts SET phase=CASE phase WHEN 'completed' THEN 'aborted' ELSE 'completed' END`,
				"revision":          `UPDATE split_attempts SET revision=3`,
				"attempt":           `UPDATE split_attempts SET attempt_id='split_'||lower(hex(randomblob(12)))`,
				"installation":      `UPDATE split_attempts SET installation_id='inst_'||lower(hex(randomblob(12)))`,
				"approval":          `UPDATE split_attempts SET approval_id='` + grant + `'`,
				"admission":         `UPDATE split_attempts SET admitted_ms=admitted_ms+1`,
				"changed":           `UPDATE split_attempts SET changed_ms=changed_ms+1`,
				"tag":               `UPDATE split_attempts SET phase_tag=zeroblob(32)`,
				"text-tag":          `PRAGMA ignore_check_constraints=ON; UPDATE split_attempts SET phase_tag=CAST(phase_tag AS TEXT); PRAGMA ignore_check_constraints=OFF`,
				"order-body":        `PRAGMA ignore_check_constraints=ON; UPDATE split_attempts SET order_body=zeroblob(0); PRAGMA ignore_check_constraints=OFF`,
				"order-tag":         `PRAGMA ignore_check_constraints=ON; UPDATE split_attempts SET order_tag=zeroblob(31); PRAGMA ignore_check_constraints=OFF`,
				"missing-register":  `DROP TABLE split_attempts`,
				"missing-attempt":   `DELETE FROM split_attempts`,
				"role":              `UPDATE database_role SET role='platform',tenant_id=NULL,platform_instance_id=NULL`,
				"missing-role":      `DELETE FROM database_role`,
				"instance":          `UPDATE instance SET instance_id='inst_'||lower(hex(randomblob(12)))`,
				"missing-instance":  `DELETE FROM instance`,
				"standing":          `UPDATE approvals SET kind='standing'`,
				"not-used":          `UPDATE approvals SET state='active'`,
				"missing-time":      `UPDATE approvals SET used_ms=NULL`,
				"late-use":          `UPDATE approvals SET used_ms=6,expires_ms=8`,
				"wrong-spend":       `UPDATE approvals SET used_by='other'`,
				"duplicate-spend":   `UPDATE approvals SET used_by=(SELECT attempt_id FROM split_attempts)`,
				"missing-approvals": `ALTER TABLE approvals RENAME TO missing_approvals`,
				"other-open":        `INSERT INTO split_attempts VALUES('` + other + `','inst_'||lower(hex(randomblob(12))),'` + grant + `',x'01',zeroblob(32),'admitted',zeroblob(32),3,3,0)`,
				"register-shadow":   `CREATE TEMP TABLE split_attempts AS SELECT * FROM main.split_attempts`,
				"approval-shadow":   `CREATE TEMP VIEW approvals AS SELECT * FROM main.approvals`,
				"instance-shadow":   `CREATE TEMP TABLE instance AS SELECT * FROM main.instance`,
				"role-shadow":       `CREATE TEMP TABLE database_role AS SELECT * FROM main.database_role`,
				"trigger":           `CREATE TRIGGER unexpected BEFORE UPDATE ON split_attempts BEGIN SELECT 1; END`,
			}
			if to == "completed" {
				cases["tenant"] = `UPDATE database_role SET tenant_id='tenant_'||lower(hex(randomblob(12)))`
				cases["platform-link"] = `UPDATE database_role SET platform_instance_id='inst_'||lower(hex(randomblob(12)))`
			} else {
				cases["empty-not-null"] = `PRAGMA ignore_check_constraints=ON; UPDATE database_role SET tenant_id=''; PRAGMA ignore_check_constraints=OFF`
			}
			for name, setup := range cases {
				t.Run(name, func(t *testing.T) {
					writer := inventoryTx(t, f.SQL())
					_, err := writer.ExecContext(t.Context(), setup)
					platformOK(t, err)
					checkTerminalRead(t, writer, f.step, f.newTag, ErrConflict)
				})
			}
			checkTerminalRead(t, splitUsersReader(t, f.DB), f.step, f.newTag, nil)
		})
	}
}
