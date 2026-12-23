package store

import (
	"context"
	"database/sql"
	"errors"
	"testing"
)

func splitUpdatesPair(t *testing.T) (*DB, *DB) {
	t.Helper()
	source, target := open(t), open(t)
	migrationFixtures(t, source, `INSERT INTO instance VALUES(1,'fixture',1)`)
	migrationFixtures(t, target, `INSERT INTO instance VALUES(1,'fixture',2)`)
	platformOK(t, SetDatabaseRole(t.Context(), target.SQL(), DatabaseRole{Role: "combined"}, DatabaseRole{Role: "platform", Preparing: true}))
	return source, target
}

func splitUpdatesReader(t *testing.T, source *DB) *sql.Tx {
	t.Helper()
	ro, err := OpenReadOnly(t.Context(), source.Path())
	platformOK(t, err)
	t.Cleanup(func() { _ = ro.Close() })
	return inventoryTx(t, ro.SQL())
}

// Synthetic audit facts only; chain verification belongs to the caller.
const splitUpdateAudit = `INSERT INTO audit_log(ts_ms,actor,action,object_type,object_id,outcome,detail,prev_hash,hash) VALUES `
const splitUpdateCheck = `UPDATE platform_updates SET check_repository='fixture/catalog',checked_ms=6,next_ms=100;
	` + splitUpdateAudit + `
	(5,'test','update.check_intent','system','platform_updates','ok','{}','','fixture'),
	(7,'test','update.check_result','system','platform_updates','ok','{"cause":""}','','fixture');`
const splitUpdateInstall = `UPDATE platform_updates SET request_id='update_a',request_action='install',request_ms=2,
	request_version='1.0.1',observed_request='update_a';` + splitUpdateAudit + `
	(3,'test','update.install_requested','system','platform_updates','ok','{"request_id":"update_a","version":"1.0.1","release_id":1}','','fixture');`
const splitUpdateComplete = splitUpdateAudit + `
	(4,'system:update','update.root_result','system','platform_updates','ok',
	'{"request_id":"update_a","version":"1.0.1","installed":"1.0.1","state":"Update complete","cause":""}','','fixture');`

func TestCheckSplitUpdates(t *testing.T) {
	ctx := t.Context()
	source, target := splitUpdatesPair(t)
	migrationFixtures(t, source, splitUpdateCheck)
	src := splitUpdatesReader(t, source)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	writable := inventoryTx(t, source.SQL())
	if CheckSplitUpdates(ctx, nil) != ErrConflict || CheckSplitUpdates(cancelled, src) != ErrConflict ||
		CheckSplitUpdates(ctx, writable) != ErrConflict {
		t.Fatal("accepted invalid source or context")
	}
	platformOK(t, writable.Rollback())
	platformOK(t, CheckSplitUpdates(ctx, src))
	migrationFixtures(t, source, `UPDATE platform_updates SET policy_revision='changed'`)
	fresh := splitUpdatesReader(t, source)
	tx := inventoryTx(t, target.SQL())
	var before, after int64
	platformOK(t, tx.QueryRowContext(ctx, `SELECT total_changes()`).Scan(&before))
	if StageSplitUpdates(ctx, fresh, tx) != ErrConflict || CheckSplitUpdates(ctx, fresh) != ErrConflict {
		t.Fatal("accepted a changed snapshot with an invalid revision")
	}
	platformOK(t, tx.QueryRowContext(ctx, `SELECT total_changes()`).Scan(&after))
	if before != after {
		t.Fatal("target changed on refusal")
	}
	platformOK(t, CheckSplitUpdates(ctx, src))
	platformOK(t, StageSplitUpdates(ctx, src, tx))
	platformOK(t, src.Rollback())
	if CheckSplitUpdates(ctx, src) != ErrConflict {
		t.Fatal("accepted finished source")
	}
}

func TestStageSplitUpdates(t *testing.T) {
	for _, tc := range []struct {
		name, setup, observed string
	}{
		{"empty", "", ""},
		{"policy", `UPDATE platform_updates SET daily=0,policy_revision='policy_'||lower(hex(randomblob(12)));`, ""},
		{"checked", splitUpdateCheck, ""},
		{"installed", splitUpdateInstall + splitUpdateComplete + splitUpdateCheck, "update_a"},
		{"checked-again", splitUpdateInstall + splitUpdateComplete + splitUpdateCheck + splitUpdateCheck, "update_a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			source, target := splitUpdatesPair(t)
			if tc.setup != "" {
				migrationFixtures(t, source, tc.setup)
			}
			const policy = `SELECT daily,policy_revision,check_repository,checked_ms,next_ms FROM platform_updates`
			before := readMigrationRows(t, source, policy).rows[0]
			src := splitUpdatesReader(t, source)
			platformOK(t, CheckSplitUpdates(ctx, src))
			platformOK(t, target.Tx(ctx, func(tx *sql.Tx) error { return StageSplitUpdates(ctx, src, tx) }))
			platformOK(t, CheckStagedSplitUpdates(ctx, src, splitUpdatesReader(t, target)))
			after := readMigrationRows(t, target, policy).rows[0]
			for i := range before {
				if before[i] != after[i] {
					t.Fatal("policy or check history changed")
				}
			}
			var clean bool
			platformOK(t, target.SQL().QueryRowContext(ctx, `SELECT observed_request=? AND request_id='' AND request_action=''
				AND request_ms=0 AND request_version='' AND request_resolution='' AND request_installed_version=''
				AND request_resolved_ms=0 AND candidate='' AND token_id IS NULL AND failure=''
				AND NOT EXISTS(SELECT 1 FROM audit_log) FROM platform_updates WHERE one=1`, tc.observed).Scan(&clean))
			if !clean {
				t.Fatal("carried request, candidate or audit state, or lost de-duplication marker")
			}
			var unchanged bool
			platformOK(t, src.QueryRowContext(ctx, `SELECT request_id=? FROM platform_updates WHERE one=1`, tc.observed).Scan(&unchanged))
			if !unchanged {
				t.Fatal("source request changed")
			}
		})
	}
}

func TestStageSplitUpdatesRefusals(t *testing.T) {
	t.Parallel()
	const installed = splitUpdateInstall + splitUpdateComplete + splitUpdateCheck
	const badResult = splitUpdateAudit + `(4,'system:update','update.root_result','system','platform_updates','ok',
		'{"request_id":"update_a","state":"Recovery required","cause":""}','','fixture');`
	const intent = splitUpdateAudit + `(8,'test','update.check_intent','system','platform_updates','ok','{}','','fixture');`
	for _, tc := range []struct{ name, source, target string }{
		{"missing-source", `DELETE FROM platform_updates`, ""},
		{"missing-target", "", `DELETE FROM platform_updates`},
		{"different-instance", "", `UPDATE instance SET instance_id='other'`},
		{"missing-instance", `DELETE FROM instance`, ""},
		{"active-platform", "", `UPDATE database_role SET preparing=0`},
		{"not-combined", `UPDATE database_role SET role='platform',preparing=1`, ""},
		{"target-policy", "", `UPDATE platform_updates SET daily=0`},
		{"target-history", "", splitUpdateCheck},
		{"target-intent", "", intent},
		{"target-request", "", splitUpdateInstall},
		{"missing-revision", `UPDATE platform_updates SET policy_revision=''`, ""},
		{"new-column", `ALTER TABLE platform_updates ADD COLUMN future TEXT`, ""},
		{"token-reference", `INSERT INTO secrets(id,object_id,purpose,key_version,wrapped_dek,ciphertext,created_ms)
			VALUES('ref','fixture/catalog','platform-update-token',1,zeroblob(1),zeroblob(1),1);
			UPDATE platform_updates SET token_id='ref'`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source, target := splitUpdatesPair(t)
			if tc.source != "" {
				migrationFixtures(t, source, tc.source)
			}
			if tc.target != "" {
				migrationFixtures(t, target, tc.target)
			}
			src := splitUpdatesReader(t, source)
			var want error
			if tc.source != "" {
				want = ErrConflict
			}
			if CheckSplitUpdates(t.Context(), src) != want {
				t.Fatal("unexpected source check result")
			}
			tx := inventoryTx(t, target.SQL())
			var before, after int64
			platformOK(t, tx.QueryRowContext(t.Context(), `SELECT total_changes()`).Scan(&before))
			if StageSplitUpdates(t.Context(), src, tx) != ErrConflict {
				t.Fatal("expected safe refusal")
			}
			platformOK(t, tx.QueryRowContext(t.Context(), `SELECT total_changes()`).Scan(&after))
			if before != after {
				t.Fatal("target changed on refusal")
			}
		})
	}
}

// Whatever the last check or request left behind, the platform receives the
// policy and the marker against repeating the request, and nothing to act on.
// Whether a request is still open is decided in package splitpreflight.
func TestStageSplitUpdatesHistory(t *testing.T) {
	t.Parallel()
	const installed = splitUpdateInstall + splitUpdateComplete + splitUpdateCheck
	const badResult = splitUpdateAudit + `(4,'system:update','update.root_result','system','platform_updates','ok',
		'{"request_id":"update_a","state":"Recovery required","cause":""}','','fixture');`
	const intent = splitUpdateAudit + `(8,'test','update.check_intent','system','platform_updates','ok','{}','','fixture');`
	for _, tc := range []struct{ name, source string }{
		{"candidate", splitUpdateCheck + `UPDATE platform_updates SET candidate='{}'`},
		{"check-failure", splitUpdateCheck + `UPDATE platform_updates SET failure='update_check_failed'`},
		{"check-in-progress", splitUpdateCheck + intent},
		{"no-check-evidence", `UPDATE platform_updates SET checked_ms=1,next_ms=2,check_repository='fixture/catalog'`},
		{"bad-schedule", splitUpdateCheck + `UPDATE platform_updates SET next_ms=0`},
		{"no-repository", splitUpdateCheck + `UPDATE platform_updates SET check_repository=''`},
		{"dangling-observation", `UPDATE platform_updates SET observed_request='update_old'`},
		{"partial-request", `UPDATE platform_updates SET request_action='install'`},
		{"unknown", `UPDATE platform_updates SET request_resolution='Request unconfirmed'`},
		{"prepare", installed + `UPDATE platform_updates SET request_action='prepare'`},
		{"install", splitUpdateInstall + `UPDATE platform_updates SET observed_request=''`},
		{"cancel", installed + `UPDATE platform_updates SET request_action='cancel'`},
		{"reconciled", installed + `UPDATE platform_updates SET request_resolution='failure_checked',request_resolved_ms=4`},
		{"observed-only", splitUpdateInstall + splitUpdateCheck},
		{"recovery", splitUpdateInstall + badResult + splitUpdateCheck},
		{"wrong-version", installed + `UPDATE platform_updates SET request_version='1.0.2'`},
		{"wrong-observation", installed + `UPDATE platform_updates SET observed_request='update_b'`},
		{"no-later-check", splitUpdateInstall + splitUpdateComplete},
		{"new-root", installed + badResult},
		{"new-root-before-recheck", installed + badResult + splitUpdateCheck},
		{"malformed-result", splitUpdateInstall + splitUpdateAudit + `(4,'system:update','update.root_result','system','platform_updates','ok','not-json','','fixture');` + splitUpdateCheck},
		{"later-request", installed + splitUpdateAudit + `(8,'test','update.prepare_requested','system','platform_updates','ok','{}','','fixture');`},
		{"open-hold", `INSERT INTO alerts(id,object_type,object_id,condition,state,message,opened_ms,updated_ms)
			VALUES('hold','system','platform_updates','update_hold_stuck','open','fixture',1,1)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			source, target := splitUpdatesPair(t)
			migrationFixtures(t, source, tc.source)
			src := splitUpdatesReader(t, source)
			platformOK(t, CheckSplitUpdates(ctx, src))
			platformOK(t, target.Tx(ctx, func(tx *sql.Tx) error { return StageSplitUpdates(ctx, src, tx) }))
			staged := splitUpdatesReader(t, target)
			platformOK(t, CheckStagedSplitUpdates(ctx, src, staged))
			if !inactiveCheck(ctx, staged, `SELECT request_id='' AND request_action='' AND request_ms=0 AND request_version=''
				AND request_resolution='' AND request_installed_version='' AND request_resolved_ms=0 AND candidate='' AND failure=''
				AND NOT EXISTS(SELECT 1 FROM alerts) AND NOT EXISTS(SELECT 1 FROM audit_log) FROM platform_updates`) {
				t.Fatal("the platform received a request, a release or a failure")
			}
			var request, marker string
			platformOK(t, src.QueryRowContext(ctx, `SELECT request_id FROM platform_updates`).Scan(&request))
			platformOK(t, staged.QueryRowContext(ctx, `SELECT observed_request FROM platform_updates`).Scan(&marker))
			if request != "" && marker != request {
				t.Fatal("the platform could observe the old request again")
			}
		})
	}
}

func stagedSplitUpdatesPair(t *testing.T) (*DB, *DB) {
	t.Helper()
	ctx := t.Context()
	source, target := splitUpdatesPair(t)
	migrationFixtures(t, source, splitUpdateInstall+splitUpdateComplete+splitUpdateCheck)
	src := splitUpdatesReader(t, source)
	platformOK(t, target.Tx(ctx, func(tx *sql.Tx) error { return StageSplitUpdates(ctx, src, tx) }))
	platformOK(t, src.Rollback())
	// Normal platform preparation has its own, unrelated audit events.
	migrationFixtures(t, target, splitUpdateAudit+`(9,'system','platform.preparing','instance','fixture','ok','{}','','fixture')`)
	return source, target
}

func TestCheckStagedSplitUpdates(t *testing.T) {
	ctx := t.Context()
	source, target := stagedSplitUpdatesPair(t)
	src, dst := splitUpdatesReader(t, source), splitUpdatesReader(t, target)
	platformOK(t, CheckStagedSplitUpdates(ctx, src, dst))
	migrationFixtures(t, source, `UPDATE platform_updates SET checked_ms=checked_ms+1`)
	migrationFixtures(t, target, `UPDATE platform_updates SET request_id=observed_request`)
	platformOK(t, CheckStagedSplitUpdates(ctx, src, dst))
	if CheckStagedSplitUpdates(ctx, splitUpdatesReader(t, source), dst) != ErrConflict ||
		CheckStagedSplitUpdates(ctx, src, splitUpdatesReader(t, target)) != ErrConflict {
		t.Fatal("accepted a changed source or target request")
	}
}

func TestCheckStagedSplitUpdatesRefusals(t *testing.T) {
	t.Parallel()
	copyPair := splitPairCopies(t, stagedSplitUpdatesPair)
	for _, tc := range []struct{ name, change string }{
		{"daily", `UPDATE platform_updates SET daily=0`},
		{"revision", `UPDATE platform_updates SET policy_revision='policy_'||lower(hex(randomblob(12)))`},
		{"repository", `UPDATE platform_updates SET check_repository='Fixture/catalog'`},
		{"checked", `UPDATE platform_updates SET checked_ms=checked_ms+1`},
		{"next", `UPDATE platform_updates SET next_ms=next_ms+1`},
		{"marker-missing", `UPDATE platform_updates SET observed_request=''`},
		{"marker-changed", `UPDATE platform_updates SET observed_request='update_b'`},
		{"request-id", `UPDATE platform_updates SET request_id=observed_request`},
		{"action", `UPDATE platform_updates SET request_action='install'`},
		{"requested", `UPDATE platform_updates SET request_ms=2`},
		{"version", `UPDATE platform_updates SET request_version='1.0.1'`},
		{"resolution", `UPDATE platform_updates SET request_resolution='failure_checked'`},
		{"installed", `UPDATE platform_updates SET request_installed_version='1.0.1'`},
		{"resolved", `UPDATE platform_updates SET request_resolved_ms=4`},
		{"copied-request", `UPDATE platform_updates SET request_id=observed_request,request_action='install',request_ms=2,request_version='1.0.1'`},
		{"candidate", `UPDATE platform_updates SET candidate='{}'`},
		{"failure", `UPDATE platform_updates SET failure='update_check_failed'`},
		{"token-reference", `INSERT INTO secrets(id,object_id,purpose,key_version,wrapped_dek,ciphertext,created_ms)
			VALUES('ref','fixture/catalog','platform-update-token',1,zeroblob(1),zeroblob(1),1);
			UPDATE platform_updates SET token_id='ref'`},
		{"target-audit", splitUpdateAudit + `(10,'test','update.check_intent','system','platform_updates','ok','{}','','fixture')`},
		{"release-alert", `INSERT INTO alerts(id,object_type,object_id,condition,state,message,opened_ms,updated_ms)
			VALUES('warning','release','fixture','problem','open','fixture',1,1)`},
		{"missing", `DELETE FROM platform_updates`},
		{"extra-row", `ALTER TABLE platform_updates RENAME TO original;
			CREATE TABLE platform_updates AS SELECT * FROM original;
			INSERT INTO platform_updates SELECT * FROM original;
			UPDATE platform_updates SET one=2,candidate='{}' WHERE rowid=2`},
		{"new-column", `ALTER TABLE platform_updates ADD COLUMN future TEXT`},
		{"wrong-instance", `UPDATE instance SET instance_id='other'`},
		{"wrong-role", `UPDATE database_role SET role='combined',preparing=0`},
		{"active", `UPDATE database_role SET preparing=0`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source, target := copyPair(t)
			migrationFixtures(t, target, tc.change)
			if CheckStagedSplitUpdates(t.Context(), splitUpdatesReader(t, source), splitUpdatesReader(t, target)) != ErrConflict {
				t.Fatal("expected safe readback refusal")
			}
		})
	}
}

func TestCheckStagedSplitUpdatesUnexpectedMarker(t *testing.T) {
	ctx := t.Context()
	source, target := splitUpdatesPair(t)
	src := splitUpdatesReader(t, source)
	platformOK(t, target.Tx(ctx, func(tx *sql.Tx) error { return StageSplitUpdates(ctx, src, tx) }))
	migrationFixtures(t, target, `UPDATE platform_updates SET observed_request='update_a'`)
	if CheckStagedSplitUpdates(ctx, src, splitUpdatesReader(t, target)) != ErrConflict {
		t.Fatal("accepted observation without source history")
	}
}

func TestCheckStagedSplitUpdatesTransactions(t *testing.T) {
	ctx := t.Context()
	source, target := stagedSplitUpdatesPair(t)
	src, dst := splitUpdatesReader(t, source), splitUpdatesReader(t, target)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if CheckStagedSplitUpdates(ctx, nil, dst) != ErrConflict || CheckStagedSplitUpdates(ctx, src, nil) != ErrConflict ||
		CheckStagedSplitUpdates(ctx, src, src) != ErrConflict || CheckStagedSplitUpdates(ctx, dst, src) != ErrConflict ||
		CheckStagedSplitUpdates(cancelled, src, dst) != ErrConflict ||
		CheckStagedSplitUpdates(ctx, inventoryTx(t, source.SQL()), dst) != ErrConflict ||
		CheckStagedSplitUpdates(ctx, src, inventoryTx(t, target.SQL())) != ErrConflict {
		t.Fatal("accepted invalid transaction or context")
	}
	platformOK(t, CheckStagedSplitUpdates(ctx, src, dst))
	platformOK(t, src.Rollback())
	if CheckStagedSplitUpdates(ctx, src, dst) != ErrConflict {
		t.Fatal("accepted closed source")
	}
	platformOK(t, dst.Rollback())
	if CheckStagedSplitUpdates(ctx, splitUpdatesReader(t, source), dst) != ErrConflict {
		t.Fatal("accepted closed target")
	}
}

func TestStageSplitUpdatesRollback(t *testing.T) {
	ctx := t.Context()
	source, target := splitUpdatesPair(t)
	migrationFixtures(t, source, splitUpdateInstall+splitUpdateComplete+splitUpdateCheck)
	src := splitUpdatesReader(t, source)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	stop := errors.New("stop before commit")
	err := target.Tx(ctx, func(tx *sql.Tx) error {
		if StageSplitUpdates(ctx, nil, tx) == nil || StageSplitUpdates(ctx, src, nil) == nil ||
			StageSplitUpdates(ctx, src, src) == nil || StageSplitUpdates(cancelled, src, tx) == nil ||
			StageSplitUpdates(ctx, inventoryTx(t, source.SQL()), tx) == nil {
			t.Fatal("invalid context or transaction accepted")
		}
		if err := StageSplitUpdates(ctx, src, tx); err != nil {
			return err
		}
		if StageSplitUpdates(ctx, src, tx) == nil {
			t.Fatal("reused a staged history")
		}
		return stop
	})
	if err != stop {
		t.Fatal("staging did not reach caller rollback")
	}
	var empty bool
	platformOK(t, target.SQL().QueryRowContext(ctx, `SELECT observed_request='' AND checked_ms=0 AND next_ms=0
		AND check_repository='' FROM platform_updates WHERE one=1`).Scan(&empty))
	if !empty {
		t.Fatal("rollback retained staged state")
	}
	migrationFixtures(t, target, `CREATE TRIGGER refuse BEFORE UPDATE ON platform_updates BEGIN SELECT raise(IGNORE); END`)
	if StageSplitUpdates(ctx, src, inventoryTx(t, target.SQL())) != ErrConflict {
		t.Fatal("ignored write reported success")
	}
}
