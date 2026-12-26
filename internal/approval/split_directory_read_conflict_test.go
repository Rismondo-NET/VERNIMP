package approval

import (
	"database/sql"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestSplitDirectoryReadEnrollment(t *testing.T) {
	ctx, f := t.Context(), newDirectoryApprovals(t)
	// Synthetic stored grant only. No enrollment or credential is created.
	grant := Approval{ID: store.NewID("apv"), Kind: Standing, State: StateActive,
		Action: ActionACMEEnroll, Objects: []Ref{{Type: "acme_profile", ID: "fixture"}},
		CAProfileID: "ca", Actions: []string{ActionACMEEnroll}, CreatedBy: f.binding.UserID,
		Created: f.at, Expires: f.at.Add(time.Hour)}
	if err := f.s.DB.Tx(ctx, func(tx *sql.Tx) error { return f.s.insert(ctx, tx, grant, noCAPolicy) }); err != nil {
		t.Fatal("could not seed synthetic enrollment row")
	}
	f.commitWithdrawal(t)
	f.readCheck(t, f.reader(t), nil)
	f.fixtureChange(t, `UPDATE alerts SET state='closed',closed_ms=updated_ms WHERE object_id=?`, grant.ID)
	f.readCheck(t, f.reader(t), store.ErrConflict)
	// Only renewal standing grants treat zero as an open end.
	f.fixtureChange(t, `UPDATE approvals SET expires_ms=0 WHERE id=?`, grant.ID)
	f.readCheck(t, f.reader(t), nil)
}

func TestSplitDirectoryReadMode(t *testing.T) {
	f := newDirectoryApprovals(t)
	f.commitWithdrawal(t)
	for name, change := range map[string]string{
		"not-query-only": `PRAGMA query_only=OFF`,
		"dirty-reads":    `PRAGMA read_uncommitted=ON`,
		"checks-off":     `PRAGMA ignore_check_constraints=ON`,
		"deferred":       `PRAGMA defer_foreign_keys=ON`,
		"shadow":         `PRAGMA query_only=OFF; CREATE TEMP TABLE approvals(id); PRAGMA query_only=ON`,
	} {
		t.Run(name, func(t *testing.T) {
			tx := f.reader(t)
			f.readCheck(t, tx, nil)
			if _, err := tx.ExecContext(t.Context(), change); err != nil {
				t.Fatal("could not set fixture reader mode")
			}
			f.readCheck(t, tx, store.ErrConflict)
		})
	}
}

func TestSplitDirectoryReadDrift(t *testing.T) {
	for name, change := range map[string]string{
		"combined":         `UPDATE database_role SET role='combined',tenant_id=NULL,platform_instance_id=NULL`,
		"platform":         `UPDATE database_role SET role='platform',tenant_id=NULL,platform_instance_id=NULL`,
		"enabled":          `UPDATE users SET disabled=0 WHERE username='fixture:first'`,
		"retired":          `UPDATE users SET retired=1,idp_subject='',idp_tenant='' WHERE username='fixture:first'`,
		"local":            `UPDATE users SET idp_subject='',idp_tenant='' WHERE username='fixture:first'`,
		"partial":          `UPDATE users SET idp_subject='' WHERE username='fixture:first'`,
		"creator-storage":  `UPDATE approvals SET created_by=cast(created_by AS BLOB) WHERE certificate_id='own' AND kind='standing'`,
		"broken-record":    `UPDATE approvals SET objects='{' WHERE certificate_id='taken' AND kind='standing'`,
		"two-confirmers":   `UPDATE approvals SET objects=replace(objects,'"confirmedBy":','"confirmedBy":"other","confirmedBy":') WHERE certificate_id='taken' AND kind='standing'`,
		"case-drift":       `UPDATE approvals SET objects=replace(objects,'confirmedBy','ConfirmedBy') WHERE certificate_id='taken' AND kind='standing'`,
		"single-transfer":  `UPDATE approvals SET objects=json_object('confirmedBy',created_by) WHERE kind='single_use' AND state='active' AND created_by=(SELECT id FROM users WHERE username='fixture:peer')`,
		"scope-read-error": `UPDATE approvals SET certificate_id='absent' WHERE certificate_id='taken' AND kind='standing'`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newDirectoryApprovals(t)
			f.commitWithdrawal(t)
			f.fixtureChange(t, change)
			f.readCheck(t, f.reader(t), store.ErrConflict)
		})
	}
}
