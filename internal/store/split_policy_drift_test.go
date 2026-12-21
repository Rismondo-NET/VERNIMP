package store

import "testing"

func TestCheckStagedSplitAccessPolicyDrift(t *testing.T) {
	t.Parallel()
	for name, setup := range map[string]string{
		"no-policy":          `DELETE FROM access_policy`,
		"extra-row":          `INSERT INTO access_policy(singleton) VALUES(2)`,
		"wrong-singleton":    `UPDATE access_policy SET singleton=2`,
		"zero":               `UPDATE access_policy SET revision=0`,
		"negative":           `UPDATE access_policy SET revision=-1`,
		"fractional":         `UPDATE access_policy SET revision=1.5`,
		"blob-revision":      `UPDATE access_policy SET revision=x'31'`,
		"requests":           `UPDATE access_policy SET requests_disabled=2`,
		"grants":             `UPDATE access_policy SET grants_disabled=-1`,
		"adoption":           `UPDATE access_policy SET adoption_disabled='false'`,
		"unassigned":         `UPDATE access_policy SET unassigned_disabled=0.5`,
		"windows":            `UPDATE access_policy SET windows_destinations_disabled=x'30'`,
		"new-column":         `ALTER TABLE access_policy ADD COLUMN other_disabled INTEGER NOT NULL DEFAULT 0`,
		"hidden-column":      `ALTER TABLE access_policy ADD COLUMN other_disabled INTEGER GENERATED ALWAYS AS (0) VIRTUAL`,
		"changed-column":     `ALTER TABLE access_policy RENAME COLUMN grants_disabled TO other_disabled`,
		"missing-table":      `ALTER TABLE access_policy RENAME TO missing`,
		"view":               `ALTER TABLE access_policy RENAME TO original; CREATE VIEW access_policy AS SELECT * FROM original`,
		"no-role":            `DELETE FROM database_role`,
		"extra-role":         `INSERT INTO database_role(singleton,role) VALUES(2,'combined')`,
		"tenant-link":        `UPDATE database_role SET tenant_id=''`,
		"platform-link":      `UPDATE database_role SET platform_instance_id=''`,
		"tenant":             `UPDATE database_role SET role='tenant',preparing=0,tenant_id='tenant_'||lower(hex(randomblob(12))),platform_instance_id='inst_'||lower(hex(randomblob(12)))`,
		"preparing":          `UPDATE database_role SET preparing=1-preparing`,
		"no-instance":        `DELETE FROM instance`,
		"extra-instance":     `INSERT INTO instance VALUES(2,'fixture',1)`,
		"other-installation": `UPDATE instance SET instance_id='inst_'||lower(hex(randomblob(12)))`,
	} {
		t.Run(name, func(t *testing.T) {
			source, target, id := splitPolicyPair(t)
			from, to := splitUsersReader(t, source), splitUsersReader(t, target)
			checkPolicyPair(t, from, to, id, nil)
			// Mutate both disposable files independently. Even matching
			// malformed values must not become an accepted policy.
			for _, db := range []*DB{source, target} {
				migrationFixtures(t, db, `PRAGMA ignore_check_constraints=ON; `+setup+`; PRAGMA ignore_check_constraints=OFF`)
			}
			badFrom, badTo := splitUsersReader(t, source), splitUsersReader(t, target)
			checkPolicyRead(t, badFrom, id, AccessPolicy{}, ErrConflict)
			checkPolicyPair(t, badFrom, to, id, ErrConflict)
			checkPolicyPair(t, from, badTo, id, ErrConflict)
			checkPolicyPair(t, badFrom, badTo, id, ErrConflict)
		})
	}
}

func TestCheckStagedSplitAccessPolicyReaderState(t *testing.T) {
	source, target, id := splitPolicyPair(t)
	from, to := splitUsersReader(t, source), splitUsersReader(t, target)
	for name, setup := range map[string]string{
		"ignore-checks": `PRAGMA ignore_check_constraints=ON`,
		"policy":        `CREATE TEMP VIEW access_policy AS SELECT * FROM main.access_policy`,
		"identity":      `CREATE TEMP TABLE instance AS SELECT * FROM main.instance`,
		"role":          `CREATE TEMP VIEW database_role AS SELECT * FROM main.database_role`,
		"pragma":        `CREATE TEMP TABLE pragma_table_xinfo(v)`,
	} {
		t.Run(name, func(t *testing.T) {
			badFrom, badTo := splitUsersReader(t, source), splitUsersReader(t, target)
			checkPolicyPair(t, badFrom, badTo, id, nil)
			// Only the connection-local TEMP schema changes; mode stays ro.
			for _, tx := range []Querier{badFrom, badTo} {
				_, err := tx.ExecContext(t.Context(), `PRAGMA query_only=OFF; `+setup+`; PRAGMA query_only=ON`)
				platformOK(t, err)
				var queryOnly bool
				platformOK(t, tx.QueryRowContext(t.Context(), `PRAGMA query_only`).Scan(&queryOnly))
				if !queryOnly {
					t.Fatal("expected query-only snapshot")
				}
			}
			checkPolicyRead(t, badFrom, id, AccessPolicy{}, ErrConflict)
			checkPolicyPair(t, badFrom, to, id, ErrConflict)
			checkPolicyPair(t, from, badTo, id, ErrConflict)
		})
	}
	checkPolicyPair(t, from, to, id, nil)
}
