package store

import (
	"context"
	"database/sql"
	"testing"
)

func (f inactiveFixture) registerAdmission(t *testing.T, tx *sql.Tx) {
	t.Helper()
	f.insertSpentApproval(t, tx)
	_, err := tx.ExecContext(t.Context(), insertSplitAttemptFixture, f.attempt, f.installation, f.approval, []byte{1}, "admitted", 4, 4, 0)
	platformOK(t, err)
}

func (f inactiveFixture) checkAdmission(t *testing.T, tx *sql.Tx, want error) {
	t.Helper()
	before := transientChanges(t, tx)
	if got := CheckSplitLocalAdmission(t.Context(), tx, f.installation, f.attempt, f.approval); got != want {
		t.Fatalf("local admission: got %v, want %v", got, want)
	}
	if transientChanges(t, tx) != before {
		t.Fatal("admission check wrote to the transaction")
	}
}

func TestCheckSplitLocalAdmissionBoundary(t *testing.T) {
	f := splitBootstrapOnly(t, open(t))
	e := localSplitLogin()
	e.appendTo(t, f.db.SQL())
	migrationFixtures(t, f.db, projectSession)
	for _, commit := range []bool{false, true} {
		tx := inventoryTx(t, f.db.SQL())
		f.registerAdmission(t, tx)
		f.appendAdmission(t, tx, e.hash)
		f.checkAdmission(t, tx, ErrConflict) // confirming session still present
		platformOK(t, DeleteUserSessions(t.Context(), tx, splitAdminNamed))
		f.checkAdmission(t, tx, nil)
		f.check(t, tx, DatabaseRole{Role: "combined"}, ErrConflict)
		f.checkAdmission(t, tx, nil)
		if !commit {
			platformOK(t, tx.Rollback())
			reader := splitUsersReader(t, f.db)
			if !inactiveCheck(t.Context(), reader, `SELECT (SELECT count(*) FROM sessions)=1 AND
				(SELECT count(*) FROM audit_log)=6 AND NOT EXISTS(SELECT 1 FROM approvals) AND NOT EXISTS(SELECT 1 FROM split_attempts)`) {
				t.Fatal("caller rollback did not restore the pre-admission snapshot")
			}
			platformOK(t, reader.Rollback())
			continue
		}
		platformOK(t, tx.Commit())
	}
	reader := splitUsersReader(t, f.db)
	f.checkAdmission(t, reader, ErrConflict) // even the exact query-only snapshot
	platformOK(t, reader.Rollback())
	tx := inventoryTx(t, f.db.SQL())
	f.checkAdmission(t, tx, nil)
	// Advancing only the register or only the history must not turn admission into B.
	_, err := tx.ExecContext(t.Context(), `UPDATE split_attempts SET phase='staging_started',revision=3,changed_ms=5`)
	platformOK(t, err)
	f.checkAdmission(t, tx, ErrConflict)
	f.check(t, tx, DatabaseRole{Role: "combined"}, ErrConflict)
	f.appendBackupEvents(t, tx)
	f.check(t, tx, DatabaseRole{Role: "combined"}, nil)
	f.checkAdmission(t, tx, ErrConflict)
}

func TestCheckSplitLocalAdmissionHistory(t *testing.T) {
	t.Parallel()
	f := splitBootstrapOnly(t, open(t))
	for _, name := range []string{"no-login", "denied", "actor", "method", "zone", "twice", "misplaced", "wrong-approval", "wrong-attempt", "backups"} {
		t.Run(name, func(t *testing.T) {
			tx := inventoryTx(t, f.db.SQL())
			f.registerAdmission(t, tx)
			e := localSplitLogin()
			copy := f
			switch name {
			case "denied":
				e.outcome = "denied"
			case "actor":
				e.actor = splitAdminOther
			case "method":
				e.detail = `{"method":"ldap","source":"192.0.2.40"}`
			case "zone":
				e.detail = `{"source":"fe80::1%lab"}`
			case "twice":
				e.appendTo(t, tx)
			case "wrong-approval":
				copy.approval = NewID("apv")
			case "wrong-attempt":
				copy.attempt = NewID("split")
			}
			switch name {
			case "no-login", "misplaced":
				f.appendAdmission(t, tx, "")
				if name == "misplaced" {
					e.appendTo(t, tx)
				}
			case "backups":
				e.appendTo(t, tx)
				f.appendAdmissionAndBackup(t, tx, e.hash)
			default:
				e.appendTo(t, tx)
				copy.appendAdmission(t, tx, e.hash)
			}
			// What happened before the approval is history. The approval, its
			// use and the authorization must follow each other at the head.
			switch name {
			case "misplaced", "wrong-approval", "wrong-attempt", "backups":
				f.checkAdmission(t, tx, ErrConflict)
			default:
				f.checkAdmission(t, tx, nil)
			}
		})
	}
}

func localAdmissionFixture(t *testing.T) (inactiveFixture, *sql.Tx) {
	t.Helper()
	f := splitBootstrapOnly(t, open(t))
	tx := inventoryTx(t, f.db.SQL())
	e := localSplitLogin()
	e.appendTo(t, tx)
	f.registerAdmission(t, tx)
	f.appendAdmission(t, tx, e.hash)
	f.checkAdmission(t, tx, nil)
	return f, tx
}

func TestCheckSplitLocalAdmissionDrift(t *testing.T) {
	t.Parallel()
	f, tx := localAdmissionFixture(t)
	change := func(name, statement string, want error) {
		t.Run(name, func(t *testing.T) {
			_, err := tx.ExecContext(t.Context(), `SAVEPOINT admission_drift`)
			platformOK(t, err)
			defer func() {
				_, err := tx.ExecContext(t.Context(), `ROLLBACK TO admission_drift; RELEASE admission_drift`)
				platformOK(t, err)
			}()
			_, err = tx.ExecContext(t.Context(), statement)
			platformOK(t, err)
			f.checkAdmission(t, tx, want)
		})
	}
	// Content of an installation in use is carried and never refused here.
	for name, statement := range map[string]string{
		"bootstrap":      `UPDATE bootstrap SET used_ms=NULL`,
		"other-user":     `INSERT INTO users(id,username,password_hash,role,created_ms) SELECT '` + splitAdminOther + `','other',password_hash,role,1 FROM users`,
		"seed":           `UPDATE heartbeat_settings SET next_attempt_ms=1`,
		"access":         `UPDATE access_policy SET revision=2`,
		"device":         `UPDATE device_address_policy SET defaults_digest='',revision=lower(hex(randomblob(16)))`,
		"work":           `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms) VALUES('j','test','j','test','j','needs_attention',0,1,1)`,
		"other-approval": `INSERT INTO approvals(id,kind,state,created_by,created_ms,expires_ms) VALUES('other','standing','active','fixture',1,9)`,
	} {
		change(name, statement, nil)
	}
	for name, statement := range map[string]string{
		"role":         `UPDATE database_role SET role='platform',preparing=1`,
		"installation": `UPDATE split_attempts SET installation_id='inst_'||lower(hex(randomblob(12)))`,
		"admin":        `UPDATE users SET role='operator'`,
		"disabled":     `UPDATE users SET disabled=1`,
		"external":     `UPDATE users SET directory_verified_ms=1`,
		"verifier":     `UPDATE users SET password_hash=''`,
		"session":      projectSession,
		"authority":    `UPDATE internal_ca SET key_secret_id=(SELECT key_secret_id FROM console_certificate)`,
		"envelope":     splitAuthorityOther,
		"state":        `UPDATE approvals SET state='active'`,
		"spent-by":     `UPDATE approvals SET used_by='other'`,
		"scope":        `UPDATE approvals SET objects='[]'`,
		"aborted":      `UPDATE split_attempts SET phase='aborted',revision=1`,
		"other-attempt": `INSERT INTO approvals(id,kind,state,created_by,created_ms,expires_ms) VALUES('apv_'||lower(hex(randomblob(12))),'single_use','used','fixture',1,9);
			INSERT INTO split_attempts SELECT 'split_'||lower(hex(randomblob(12))),installation_id,(SELECT id FROM approvals WHERE created_by='fixture'),order_body,order_tag,'aborted',phase_tag,admitted_ms,changed_ms,1 FROM split_attempts`,
		"register-form": `PRAGMA ignore_check_constraints=ON; UPDATE split_attempts SET order_tag=zeroblob(31); PRAGMA ignore_check_constraints=OFF`,
		"changed":       `PRAGMA ignore_check_constraints=ON; UPDATE split_attempts SET changed_ms=5; PRAGMA ignore_check_constraints=OFF`,
		"revision":      `PRAGMA ignore_check_constraints=ON; UPDATE split_attempts SET revision=1; PRAGMA ignore_check_constraints=OFF`,
		"counter":       `UPDATE main.sqlite_sequence SET seq=10 WHERE name='audit_log'`,
		"migration":     `INSERT INTO schema_migrations(version,name,applied_ms) VALUES(0,'unexpected',0)`,
		"table":         `CREATE TABLE main.unexpected(v)`,
		"temp":          `CREATE TEMP TABLE sessions(v)`,
	} {
		change(name, statement, ErrConflict)
	}
	f.checkAdmission(t, tx, nil)
}

func TestCheckSplitLocalAdmissionInputs(t *testing.T) {
	f, tx := localAdmissionFixture(t)
	ctx := t.Context()
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	for _, c := range []context.Context{nil, cancelled} {
		if CheckSplitLocalAdmission(c, tx, f.installation, f.attempt, f.approval) != ErrConflict {
			t.Fatal("unusable context accepted")
		}
	}
	other := f
	other.attempt = NewID("split")
	other.checkAdmission(t, tx, ErrConflict)
	other = f
	other.approval = NewID("apv")
	other.checkAdmission(t, tx, ErrConflict)
	other = f
	other.installation = NewID("inst")
	other.checkAdmission(t, tx, ErrConflict)
	for _, pragma := range []string{"query_only", "ignore_check_constraints", "read_uncommitted", "defer_foreign_keys"} {
		t.Run(pragma, func(t *testing.T) {
			_, err := tx.ExecContext(ctx, `PRAGMA `+pragma+`=ON`)
			platformOK(t, err)
			f.checkAdmission(t, tx, ErrConflict)
			_, err = tx.ExecContext(ctx, `PRAGMA `+pragma+`=OFF`)
			platformOK(t, err)
			f.checkAdmission(t, tx, nil)
		})
	}
	platformOK(t, tx.Rollback())
	for _, ended := range []*sql.Tx{nil, tx} {
		if CheckSplitLocalAdmission(ctx, ended, f.installation, f.attempt, f.approval) != ErrConflict {
			t.Fatal("unusable transaction accepted")
		}
	}
}
