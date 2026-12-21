package store

import (
	"context"
	"testing"
)

func TestFinishSplitPhaseTransactions(t *testing.T) {
	f := newTerminalFixture(t, "aborted")
	ctx := t.Context()
	ended := inventoryTx(t, f.SQL())
	platformOK(t, ended.Rollback())
	reader := splitUsersReader(t, f.DB)
	f.refuse(t, reader)
	tx := inventoryTx(t, f.SQL())
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	before := transientChanges(t, tx)
	if f.finish(nil, tx) != ErrConflict || f.finish(canceled, tx) != ErrConflict || f.finish(ctx, nil) != ErrConflict ||
		f.finish(ctx, ended) != ErrConflict || transientChanges(t, tx) != before {
		t.Fatal("expected a live writable transaction and context")
	}
	platformOK(t, tx.Rollback())
	conn, err := f.SQL().Conn(ctx)
	platformOK(t, err)
	defer conn.Close()
	_, err = conn.ExecContext(ctx, `PRAGMA foreign_keys=OFF`)
	platformOK(t, err)
	tx, err = conn.BeginTx(ctx, nil)
	platformOK(t, err)
	defer tx.Rollback()
	f.refuse(t, tx)
	platformOK(t, tx.Rollback())
	_, err = conn.ExecContext(ctx, `PRAGMA foreign_keys=ON`)
	platformOK(t, err)
}

func TestFinishSplitPhaseInputs(t *testing.T) {
	for _, to := range []string{"completed", "aborted"} {
		t.Run(to, func(t *testing.T) {
			f := newTerminalFixture(t, to)
			tx := inventoryTx(t, f.SQL())
			for _, tc := range []struct {
				name string
				edit func(*terminalFixture)
			}{
				{"attempt", func(x *terminalFixture) { x.step.AttemptID = NewID("split") }},
				{"approval", func(x *terminalFixture) { x.step.ApprovalID = NewID("apv") }},
				{"installation", func(x *terminalFixture) { x.step.InstallationID = NewID("inst") }},
				{"instance", func(x *terminalFixture) { x.step.InstanceID = NewID("inst") }},
				{"tenant", func(x *terminalFixture) { x.step.Role.TenantID = NewID("tenant") }},
				{"link", func(x *terminalFixture) { x.step.Role.PlatformInstanceID = NewID("inst") }},
				{"preparing", func(x *terminalFixture) { x.step.Role.Preparing = true }},
				{"platform", func(x *terminalFixture) { x.step.Role = DatabaseRole{Role: "platform"} }},
				{"wrong-outcome", func(x *terminalFixture) {
					x.step.To = "completed"
					if to == "completed" {
						x.step.To = "aborted"
					}
				}},
				{"repeat-staging", func(x *terminalFixture) { x.step.To = "staging_started" }},
				{"unknown", func(x *terminalFixture) { x.step.To = "unknown" }},
				{"admission", func(x *terminalFixture) { x.step.AdmittedMS++ }},
				{"last-change", func(x *terminalFixture) { x.step.PreviousMS++ }},
				{"clock-regression", func(x *terminalFixture) { x.step.NextMS = x.step.PreviousMS - 1 }},
				{"old-tag", func(x *terminalFixture) { x.oldTag = make([]byte, 32) }},
				{"short-old", func(x *terminalFixture) { x.oldTag = x.oldTag[:31] }},
				{"missing-new", func(x *terminalFixture) { x.newTag = nil }},
				{"long-new", func(x *terminalFixture) { x.newTag = make([]byte, 33) }},
				{"unchanged-tag", func(x *terminalFixture) { x.newTag = append([]byte(nil), x.oldTag...) }},
			} {
				t.Run(tc.name, func(t *testing.T) {
					x := f
					tc.edit(&x)
					x.refuse(t, tx)
					f.check(t, tx)
				})
			}
		})
	}
}

// Change the expectation and the stored values together: a stale CAS alone
// must not be responsible for rejecting malformed identities or timestamps.
func TestFinishSplitPhaseInvalidPredecessor(t *testing.T) {
	f := newTerminalFixture(t, "completed")
	for _, tc := range []struct {
		name string
		edit func(*SplitTerminal)
	}{
		{"original-as-cell", func(s *SplitTerminal) { s.InstanceID = s.InstallationID }},
		{"invalid-cell", func(s *SplitTerminal) { s.InstanceID = "inst_x" }},
		{"invalid-tenant", func(s *SplitTerminal) { s.Role.TenantID = "default" }},
		{"wrong-platform", func(s *SplitTerminal) { s.Role.PlatformInstanceID = NewID("inst") }},
		{"zero-admission", func(s *SplitTerminal) { s.AdmittedMS = 0 }},
		{"before-admission", func(s *SplitTerminal) { s.PreviousMS = s.AdmittedMS - 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := f
			s := &x.step
			tc.edit(s)
			tx := inventoryTx(t, f.SQL())
			ctx := t.Context()
			_, err := tx.ExecContext(ctx, `UPDATE main.instance SET instance_id=?`, s.InstanceID)
			platformOK(t, err)
			_, err = tx.ExecContext(ctx, `UPDATE main.database_role SET tenant_id=?,platform_instance_id=?`, s.Role.TenantID, s.Role.PlatformInstanceID)
			platformOK(t, err)
			_, err = tx.ExecContext(ctx, `PRAGMA ignore_check_constraints=ON`)
			platformOK(t, err)
			_, err = tx.ExecContext(ctx, `UPDATE main.split_attempts SET admitted_ms=?,changed_ms=?`, s.AdmittedMS, s.PreviousMS)
			platformOK(t, err)
			_, err = tx.ExecContext(ctx, `PRAGMA ignore_check_constraints=OFF`)
			platformOK(t, err)
			x.refuse(t, tx)
		})
	}
}

func TestFinishSplitPhaseSource(t *testing.T) {
	for _, to := range []string{"completed", "aborted"} {
		t.Run(to, func(t *testing.T) {
			f := newTerminalFixture(t, to)
			cases := map[string]string{
				"platform":         `UPDATE database_role SET role='platform',tenant_id=NULL,platform_instance_id=NULL`,
				"missing-role":     `DELETE FROM database_role`,
				"other-instance":   `UPDATE instance SET instance_id='inst_000000000000000000000000'`,
				"missing-instance": `DELETE FROM instance`,
				"installation":     `UPDATE split_attempts SET installation_id='inst_000000000000000000000000'`,
				"wrong-phase":      `UPDATE split_attempts SET phase='backup_started'`,
				"wrong-revision":   `UPDATE split_attempts SET revision=2`,
				"completed":        `UPDATE split_attempts SET phase='completed',revision=4`,
				"aborted":          `UPDATE split_attempts SET phase='aborted',revision=4`,
				"missing-attempt":  `DELETE FROM split_attempts`,
				"missing-register": `DROP TABLE split_attempts`,
				"order-tag":        `PRAGMA ignore_check_constraints=ON; UPDATE split_attempts SET order_tag=zeroblob(31); PRAGMA ignore_check_constraints=OFF`,
				"order-body":       `PRAGMA ignore_check_constraints=ON; UPDATE split_attempts SET order_body='x'; PRAGMA ignore_check_constraints=OFF`,
				"phase-tag":        `PRAGMA ignore_check_constraints=ON; UPDATE split_attempts SET phase_tag=CAST(phase_tag AS TEXT); PRAGMA ignore_check_constraints=OFF`,
				"unspent":          `UPDATE approvals SET state='active'`,
				"used-elsewhere":   `UPDATE approvals SET used_by='other'`,
				"duplicate-spend": `INSERT INTO approvals(id,kind,state,created_by,created_ms,expires_ms,used_ms,used_by)
					SELECT 'apv_000000000000000000000000',kind,state,created_by,created_ms,expires_ms,used_ms,used_by FROM approvals`,
				"main-trigger": `CREATE TRIGGER unexpected AFTER UPDATE ON split_attempts BEGIN UPDATE instance SET instance_id='other'; END`,
				"temp-trigger": `CREATE TEMP TRIGGER unexpected BEFORE UPDATE ON main.split_attempts BEGIN SELECT 1; END`,
				"extra-open": `DROP INDEX split_attempts_one_open;
					INSERT INTO approvals(id,kind,state,created_by,created_ms,expires_ms,used_ms,used_by)
					VALUES('apv_000000000000000000000000','single_use','used','fixture',1,3,2,'other');
					INSERT INTO split_attempts VALUES('split_000000000000000000000000','inst_000000000000000000000000',
					'apv_000000000000000000000000',x'02',zeroblob(32),'admitted',zeroblob(32),1,1,0)`,
			}
			if to == "completed" {
				cases["combined"] = `UPDATE database_role SET role='combined',tenant_id=NULL,platform_instance_id=NULL`
				cases["tenant"] = `UPDATE database_role SET tenant_id='tenant_000000000000000000000000'`
				cases["platform-link"] = `UPDATE database_role SET platform_instance_id='inst_000000000000000000000000'`
			} else {
				cases["linked"] = `UPDATE database_role SET role='tenant',tenant_id='tenant_000000000000000000000000',
					platform_instance_id=(SELECT instance_id FROM instance)`
			}
			for name, setup := range cases {
				t.Run(name, func(t *testing.T) {
					tx := inventoryTx(t, f.SQL())
					_, err := tx.ExecContext(t.Context(), setup)
					platformOK(t, err)
					f.refuse(t, tx)
				})
			}
			f.check(t, f.SQL())
		})
	}
}
