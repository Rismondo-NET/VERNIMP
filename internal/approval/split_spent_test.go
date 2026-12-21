package approval

import (
	"context"
	"database/sql"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

func spentExpectation(t *testing.T) SpentSplit {
	t.Helper()
	version, err := store.LatestSchemaVersion()
	if err != nil {
		t.Fatal(err)
	}
	p := splitrecovery.Plan{
		IntentRef:      splitrecovery.IntentRef{AttemptID: store.NewID("split"), ApprovalID: store.NewID("apv"), InstallationID: store.NewID("inst")},
		CellInstanceID: store.NewID("inst"), TenantID: store.NewID("tenant"), TenantName: "Example", AdminID: store.NewID("usr"),
		ServerVersion: "0.1.37", SchemaVersion: version, H0: audit.Head{Seq: 1, Rows: 1, Hash: strings.Repeat("a", 64)},
		ProjectionSHA256: strings.Repeat("b", 64), PreviewMS: 1000, DeadlineMS: 61000,
	}
	d, err := p.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return SpentSplit{Plan: p, Digest: d, Actor: p.AdminID, AttemptID: p.AttemptID, CreatedMS: 2000, UsedMS: 2100, ExpiresMS: 3000}
}

// Independent v1 ordering, not the builder under test.
func spentTestRefs(e SpentSplit) []Ref {
	return []Ref{
		{"cell_instance", e.Plan.CellInstanceID}, {"installation", e.Plan.InstallationID},
		{"split_admin", e.Plan.AdminID}, {"split_attempt", e.Plan.AttemptID},
		{"split_plan_sha256", e.Digest}, {"tenant", e.Plan.TenantID},
	}
}

func spentDatabase(t *testing.T) *store.DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "spent.db")
	dbfixture.Seed(t, path)
	db, err := store.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func spentTx(t *testing.T, db *store.DB) *sql.Tx {
	t.Helper()
	tx, err := db.SQL().BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tx.Rollback() })
	return tx
}

// Synthetic final row only. No issuer, session or audit event is involved.
func seedSpent(t *testing.T, tx *sql.Tx, e SpentSplit) {
	t.Helper()
	a := Approval{Kind: SingleUse, Action: splitrecovery.PlanAction, Objects: spentTestRefs(e)}
	_, err := tx.ExecContext(t.Context(), `INSERT INTO main.approvals
		(id,kind,state,action,objects,binding_ids,actions,reason,created_by,created_ms,used_ms,used_by,expires_ms)
		VALUES(?,'single_use','used','activate_tenant_separation',?,?,?,
		'Activate tenant separation for the reviewed migration plan.',?,?,?,?,?)`,
		e.Plan.ApprovalID, a.encodedObjects(), store.JSONString(a.BindingIDs), store.JSONString(a.Actions),
		e.Actor, e.CreatedMS, e.UsedMS, e.AttemptID, e.ExpiresMS)
	if err != nil {
		t.Fatal("could not seed synthetic spent row")
	}
}

func verifySpent(t *testing.T, tx *sql.Tx, e SpentSplit, want error) {
	t.Helper()
	changes := func() int64 {
		var count int64
		if err := tx.QueryRowContext(t.Context(), `SELECT total_changes()`).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	before := changes()
	if CheckSpentSplit(t.Context(), tx, e) != want || before != changes() {
		t.Fatal("unexpected spent row result or database change")
	}
}

func TestSplitApprovalRefs(t *testing.T) {
	e := spentExpectation(t)
	got, err := splitApprovalRefs(e.Plan, e.Digest)
	if err != nil || !slices.Equal(got, spentTestRefs(e)) {
		t.Fatal("noncanonical references")
	}
	got[0].ID = "changed"
	again, err := splitApprovalRefs(e.Plan, e.Digest)
	if err != nil || !slices.Equal(again, spentTestRefs(e)) {
		t.Fatal("reference builder shared its result")
	}
	for _, d := range []string{"", e.Digest + " ", strings.Repeat("0", 64)} {
		if refs, err := splitApprovalRefs(e.Plan, d); err != ErrInvalid || refs != nil {
			t.Fatal("builder accepted wrong plan digest")
		}
	}
	e.Plan.SchemaVersion--
	if refs, err := splitApprovalRefs(e.Plan, ""); err != ErrInvalid || refs != nil {
		t.Fatal("builder accepted invalid plan")
	}
}

func TestCheckSpentSplitTransactions(t *testing.T) {
	db, e := spentDatabase(t), spentExpectation(t)
	ctx := t.Context()
	tx := spentTx(t, db)
	verifySpent(t, tx, e, ErrInvalid)
	seedSpent(t, tx, spentExpectation(t))
	verifySpent(t, tx, e, ErrInvalid)
	seedSpent(t, tx, e)
	verifySpent(t, tx, e, nil)
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if CheckSpentSplit(ctx, nil, e) != ErrInvalid || CheckSpentSplit(ctx, tx, e) != ErrInvalid {
		t.Fatal("nil or finished transaction accepted")
	}
	reader, err := store.OpenReadOnly(ctx, db.Path())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reader.Close() })
	snapshot := spentTx(t, reader)
	var ro int
	if err := snapshot.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&ro); err != nil || ro != 1 {
		t.Fatal("missing read-only snapshot")
	}
	if CheckSpentSplit(cancelled, snapshot, e) != ErrInvalid {
		t.Fatal("cancelled check accepted")
	}
	verifySpent(t, snapshot, e, nil)
	writer := spentTx(t, db)
	other := spentExpectation(t)
	other.AttemptID = e.AttemptID
	seedSpent(t, writer, other)
	verifySpent(t, writer, e, ErrInvalid)
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
	verifySpent(t, snapshot, e, nil)
	verifySpent(t, spentTx(t, reader), e, ErrInvalid)
}

func TestCheckSpentSplitExactRow(t *testing.T) {
	db, e := spentDatabase(t), spentExpectation(t)
	for name, change := range map[string]string{
		"id": `id='other'`, "kind": `kind='standing'`, "active": `state='active'`, "revoked": `state='revoked'`,
		"action": `action='retry'`, "creator": `created_by='other'`, "attempt": `used_by='other'`,
		"automatic": `auto=1`, "mcp": `via='mcp'`, "replacement": `superseded_by='other'`,
		"revoked at zero": `revoked_ms=0`, "revoker": `revoked_by='other'`, "expiry noted": `expiry_noted=1`,
		"certificate": `certificate_id='other'`, "profile": `ca_profile_id='other'`,
		"binding": `binding_ids='["other"]'`, "actions": `actions='["retry"]'`,
		"different empty bindings": `binding_ids='[]'`, "different empty actions": `actions='[]'`,
		"reason": `reason=reason||' '`, "created": `created_ms=created_ms+1`, "used": `used_ms=used_ms+1`,
		"expiry": `expires_ms=expires_ms+1`, "unused": `used_ms=NULL`, "fraction": `used_ms=2100.5`,
		"objects blob": `objects=CAST(objects AS BLOB)`, "actor blob": `created_by=CAST(created_by AS BLOB)`,
		"malformed": `objects='['`, "whitespace": `objects=objects||' '`,
		"duplicate field": `objects=replace(objects,'"type":','"type":"other","type":')`,
		"unknown field":   `objects=replace(objects,'"id":','"extra":0,"id":')`,
		"aliased field":   `objects=replace(objects,'"type":','"Type":')`,
	} {
		t.Run(name, func(t *testing.T) {
			tx := spentTx(t, db)
			seedSpent(t, tx, e)
			if _, err := tx.ExecContext(t.Context(), `UPDATE main.approvals SET `+change); err != nil {
				t.Fatal("could not change synthetic row")
			}
			verifySpent(t, tx, e, ErrInvalid)
		})
	}
}

func TestCheckSpentSplitObjects(t *testing.T) {
	db, e := spentDatabase(t), spentExpectation(t)
	tx := spentTx(t, db)
	seedSpent(t, tx, e)
	check := func(refs []Ref) {
		t.Helper()
		if _, err := tx.ExecContext(t.Context(), `UPDATE main.approvals SET objects=?`, store.JSONString(refs)); err != nil {
			t.Fatal(err)
		}
		verifySpent(t, tx, e, ErrInvalid)
	}
	refs := spentTestRefs(e)
	check(refs[1:])
	check(append(refs, refs[0]))
	check(append(refs, Ref{"certificate", "extra"}))
	for i := range refs {
		changed := slices.Clone(refs)
		changed[i].ID += "x"
		check(changed)
	}
	refs[0], refs[1] = refs[1], refs[0]
	check(refs)
	if _, err := tx.ExecContext(t.Context(), `CREATE TEMP TABLE approvals AS SELECT * FROM main.approvals`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(t.Context(), `UPDATE temp.approvals SET objects=?`, store.JSONString(spentTestRefs(e))); err != nil {
		t.Fatal(err)
	}
	verifySpent(t, tx, e, ErrInvalid)
}

func TestCheckSpentSplitIndependentExpectation(t *testing.T) {
	db, e := spentDatabase(t), spentExpectation(t)
	tx := spentTx(t, db)
	seedSpent(t, tx, e)
	for name, change := range map[string]func(*SpentSplit){
		"invalid plan":   func(x *SpentSplit) { x.Plan.SchemaVersion-- },
		"different name": func(x *SpentSplit) { x.Plan.TenantName += " 2" },
		"digest":         func(x *SpentSplit) { x.Digest += " " },
		"actor":          func(x *SpentSplit) { x.Actor = store.NewID("usr") },
		"attempt":        func(x *SpentSplit) { x.AttemptID = store.NewID("split") },
		"created":        func(x *SpentSplit) { x.CreatedMS-- },
		"used":           func(x *SpentSplit) { x.UsedMS-- },
		"expires":        func(x *SpentSplit) { x.ExpiresMS++ },
	} {
		t.Run(name, func(t *testing.T) {
			x := e
			change(&x)
			verifySpent(t, tx, x, ErrInvalid)
		})
	}
	verifySpent(t, tx, e, nil)
}

func TestCheckSpentSplitRequiresPlanBinding(t *testing.T) {
	db := spentDatabase(t)
	// Even a row matching every supplied field cannot override the plan.
	for name, change := range map[string]func(*SpentSplit){
		"actor":                              func(e *SpentSplit) { e.Actor = store.NewID("usr") },
		"attempt":                            func(e *SpentSplit) { e.AttemptID = store.NewID("split") },
		"changed projection with old digest": func(e *SpentSplit) { e.Plan.ProjectionSHA256 = strings.Repeat("c", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			e := spentExpectation(t)
			change(&e)
			tx := spentTx(t, db)
			seedSpent(t, tx, e)
			verifySpent(t, tx, e, ErrInvalid)
		})
	}
}

func TestCheckSpentSplitHistoricTimes(t *testing.T) {
	db := spentDatabase(t)
	for _, tc := range []struct {
		name                   string
		created, used, expires int64
		want                   error
	}{
		{"instant at preview", 1000, 1000, 1001, nil},
		{"last millisecond", 1000, 60999, 61000, nil},
		{"distinct approval lifetime", 1000, 60999, 61001, nil},
		{"before preview", 999, 1000, 1001, ErrInvalid},
		{"before creation", 1001, 1000, 1002, ErrInvalid},
		{"at expiry", 1000, 1001, 1001, ErrInvalid},
		{"at plan deadline", 1000, 61000, 61001, ErrInvalid},
		{"beyond maximum grant lifetime", 1000, 1001, 1001 + MaxSingleUseTTL.Milliseconds(), ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := spentExpectation(t)
			e.CreatedMS, e.UsedMS, e.ExpiresMS = tc.created, tc.used, tc.expires
			tx := spentTx(t, db)
			seedSpent(t, tx, e)
			verifySpent(t, tx, e, tc.want)
		})
	}
}
