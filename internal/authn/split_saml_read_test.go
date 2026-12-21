package authn

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
)

func TestSplitSAMLReadWriter(t *testing.T) {
	ctx := t.Context()
	f := prepareSplitSAML(t)
	f.activate(t)
	u := f.oldGuest(t)
	f.lossMapping(t, splitSecond, accessGroup, authz.Admin)
	f.lossMapping(t, splitSecond, splitOtherGroup, authz.Viewer)
	other := SAMLCellGeneration{f.platformID, splitFirst, 10}
	missing := SAMLCellGeneration{f.platformID, splitMissing, 7}
	c := f.checked(t, samldouble.Login{Groups: []string{splitOtherGroup}})
	before, err := f.service.Audit.Head(ctx)
	accessOK(t, err)
	if out, err := c.changes(t, missing, other); err != errSAMLCellRights || len(out) != 4 {
		t.Fatal("missing first refusal")
	}
	first := f.decisionRows(t, before, 5)
	pair := checkSAMLIntent(t, first[0], u.ID, splitFirst, 1, "operator", "assignment_lost")
	// A later observation and a changed registry are not completion evidence.
	q := f.service.DB.SQL()
	row, err := store.GetTenant(ctx, q, splitFirst)
	accessOK(t, err)
	accessOK(t, f.service.DB.Tx(ctx, func(tx *sql.Tx) error {
		return store.PublishTenantGeneration(ctx, tx, splitFirst, 1, 3, row.SchemaVersion)
	}))
	next := f.checked(t, samldouble.Login{GroupsOverage: true})
	if !errors.Is(next.run(t), ErrIncompleteGroups) {
		t.Fatal("missing second refusal")
	}
	next = f.checked(t, samldouble.Login{Groups: []string{accessGroup}})
	accessOK(t, store.SetUserDisabled(ctx, q, u.ID, true))
	if code, _ := ProblemCode(next.run(t)); code != entraid.AccountDisabled {
		t.Fatal("missing blocked-account refusal")
	}
	accessOK(t, f.service.Audit.Append(ctx, audit.Event{Actor: "system", Action: "fixture.completed", ObjectID: u.ID,
		Detail: map[string]any{"correlationId": pair}}))
	head, err := f.service.Audit.Head(ctx)
	accessOK(t, err)
	reopened, err := store.OpenReadOnly(ctx, f.service.DB.Path())
	accessOK(t, err)
	defer reopened.Close()
	tx, err := reopened.SQL().BeginTx(ctx, nil)
	accessOK(t, err)
	defer tx.Rollback()
	got, err := ReadSAMLRevocationIntentsTx(ctx, tx, f.platformID, head)
	accessOK(t, err)
	if len(got) != 8 {
		t.Fatal("lost an obligation across batches")
	}
	for i, want := range []SAMLRevocationIntent{
		{SAMLCellGeneration{f.platformID, splitFirst, 1}, u.ID, pair, authz.Operator, SAMLRevokeLost, first[0].Seq, first[0].Hash},
		{other, u.ID, pair, "", SAMLRevokeUnresolved, first[1].Seq, first[1].Hash},
		{missing, u.ID, pair, "", SAMLRevokeUnresolved, first[2].Seq, first[2].Hash},
		{SAMLCellGeneration{f.platformID, splitSecond, 1}, u.ID, pair, authz.Admin, SAMLRevokeChanged, first[3].Seq, first[3].Hash},
	} {
		if got[i] != want {
			t.Fatal("wrong historical user, generation, reason or chain identity")
		}
	}
	if got[4].Generation != 3 || got[4].Reason != SAMLRevokeIncomplete || got[5].Reason != SAMLRevokeIncomplete ||
		got[6].Reason != SAMLRevokeBlocked || got[7].Reason != SAMLRevokeBlocked || got[4].CorrelationID == pair ||
		got[4].CorrelationID == got[6].CorrelationID || got[7].PreviousRole != "" {
		t.Fatal("later observations lost their own identity")
	}
	again, err := ReadSAMLRevocationIntentsTx(ctx, tx, f.platformID, head)
	if err != nil || !slices.Equal(got, again) {
		t.Fatal("read consumed or reordered work")
	}
}

// The fixture chains synthetic audit rows through AppendTx. It deliberately
// knows no current user, mapping or journal for the historical target.
type samlReadFixture struct {
	tx                   *sql.Tx
	platform, user, pair string
	writer               *audit.Writer
}

func newSAMLReadFixture(t *testing.T) samlReadFixture {
	t.Helper()
	tx, id, _, now := samlTargetFixture(t)
	return samlReadFixture{tx, id, store.NewID("usr"), store.NewID("pair"), audit.New(nil, clock.NewFake(now))}
}

func (f samlReadFixture) event(tenant string, generation int) audit.Event {
	return audit.Event{Actor: "system", Action: "directory.saml_revocation", ObjectType: "user", ObjectID: f.user, Outcome: "intended",
		Detail: map[string]any{"tenantId": tenant, "generation": generation, "correlationId": f.pair,
			"previousRole": "", "reason": "unresolved_generation"}}
}

func (f samlReadFixture) append(t *testing.T, e audit.Event) {
	t.Helper()
	accessOK(t, f.writer.AppendTx(t.Context(), f.tx, e))
}

// Synthetic expected heads only. An operational caller must supply an
// independent trusted reference, never derive it from the data being checked.
func (f samlReadFixture) head(t *testing.T) audit.Head {
	t.Helper()
	var h audit.Head
	accessOK(t, f.tx.QueryRowContext(t.Context(), `SELECT seq,hash,(SELECT count(*) FROM audit_log) FROM audit_log ORDER BY seq DESC LIMIT 1`).Scan(&h.Seq, &h.Hash, &h.Rows))
	return h
}

func requireSAMLReadConflict(t *testing.T, ctx context.Context, tx *sql.Tx, platform string, h audit.Head) {
	t.Helper()
	if out, err := ReadSAMLRevocationIntentsTx(ctx, tx, platform, h); out != nil || !errors.Is(err, store.ErrConflict) {
		t.Fatal("ambiguous history returned success or a partial result")
	}
}

func TestSplitSAMLReadAll(t *testing.T) {
	ctx := t.Context()
	f := newSAMLReadFixture(t)
	f.append(t, audit.Event{Actor: "system", Action: "fixture.begin"})
	old := f.head(t)
	got, err := ReadSAMLRevocationIntentsTx(ctx, f.tx, f.platform, old)
	if err != nil || got == nil || len(got) != 0 {
		t.Fatal("valid nonempty chain with no intents")
	}
	for i := 1; i <= 1001; i++ {
		f.append(t, f.event(splitFirst, i))
	}
	last := int(1) << (strconv.IntSize - 2)
	last++ // above the exact float64 range on 64-bit platforms
	e := f.event(splitFirst, last)
	e.Detail["reason"], e.Detail["previousRole"] = "reconcile", "scoped"
	f.append(t, e)
	f.user, f.pair = store.NewID("usr"), store.NewID("pair")
	e = f.event(splitFirst, 1)
	e.Detail["reason"] = "reconcile"
	f.append(t, e)
	head := f.head(t)
	changes := samlCount(t, f.tx, `SELECT total_changes()`)
	got, err = ReadSAMLRevocationIntentsTx(ctx, f.tx, f.platform, head)
	accessOK(t, err)
	if len(got) != 1003 || got[1001].Generation != last || got[1001].PreviousRole != authz.Scoped ||
		got[1002].Seq != head.Seq || got[1002].Hash != head.Hash || got[1002].UserID != f.user || got[1002].Reason != SAMLRevokeReconcile ||
		got[1002].PreviousRole != "" || samlCount(t, f.tx, `SELECT total_changes()`) != changes {
		t.Fatal("paged, rounded, merged or mutated the history")
	}
	for i := 0; i < 1001; i++ {
		if got[i].Generation != i+1 || got[i].Seq != old.Seq+int64(i)+1 {
			t.Fatal("generation order is not numeric")
		}
	}
	requireSAMLReadConflict(t, ctx, f.tx, f.platform, old)
}

func TestSplitSAMLReadSchema(t *testing.T) {
	ctx := t.Context()
	f := newSAMLReadFixture(t)
	f.append(t, f.event(splitFirst, 1))
	for _, tc := range []struct {
		name   string
		change func(*audit.Event)
	}{
		{"actor", func(e *audit.Event) { e.Actor = f.user }},
		{"object", func(e *audit.Event) { e.ObjectType = "tenant" }},
		{"user", func(e *audit.Event) { e.ObjectID = accessGuest }},
		{"outcome", func(e *audit.Event) { e.Outcome = "ok" }},
		{"tenant", func(e *audit.Event) { e.Detail["tenantId"] = accessDirectory }},
		{"correlation", func(e *audit.Event) { e.Detail["correlationId"] = "pair_00000000000000000000000F" }},
		{"zero", func(e *audit.Event) { e.Detail["generation"] = 0 }},
		{"negative", func(e *audit.Event) { e.Detail["generation"] = -1 }},
		{"fraction", func(e *audit.Event) { e.Detail["generation"] = 1.25 }},
		{"string", func(e *audit.Event) { e.Detail["generation"] = "2" }},
		{"extra", func(e *audit.Event) { e.Detail["extra"] = "fixture" }},
		{"oversize", func(e *audit.Event) { e.Detail["reason"] = strings.Repeat("x", 257) }},
		{"null", func(e *audit.Event) { e.Detail["previousRole"] = nil }},
		{"missing", func(e *audit.Event) { delete(e.Detail, "previousRole") }},
		{"key case", func(e *audit.Event) { delete(e.Detail, "previousRole"); e.Detail["PreviousRole"] = "" }},
		{"unknown", func(e *audit.Event) { e.Detail["reason"] = "completed" }},
		{"lost", func(e *audit.Event) { e.Detail["reason"] = "assignment_lost" }},
		{"changed", func(e *audit.Event) { e.Detail["reason"] = "role_changed" }},
		{"blocked", func(e *audit.Event) { e.Detail["reason"], e.Detail["previousRole"] = "account_blocked", "operator" }},
		{"incomplete", func(e *audit.Event) { e.Detail["reason"], e.Detail["previousRole"] = "incomplete", "viewer" }},
		{"unresolved", func(e *audit.Event) { e.Detail["previousRole"] = "admin" }},
		{"invalid role", func(e *audit.Event) { e.Detail["reason"], e.Detail["previousRole"] = "reconcile", "fixture" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := f.tx.ExecContext(ctx, `SAVEPOINT intent_schema`)
			accessOK(t, err)
			e := f.event(splitSecond, 2)
			tc.change(&e)
			f.append(t, e)
			h := f.head(t)
			accessOK(t, audit.CheckSnapshot(ctx, f.tx, h.Seq, h.Hash))
			requireSAMLReadConflict(t, ctx, f.tx, f.platform, h)
			_, err = f.tx.ExecContext(ctx, `ROLLBACK TO intent_schema; RELEASE intent_schema`)
			accessOK(t, err)
		})
	}
}

func TestSplitSAMLReadCanonical(t *testing.T) {
	const raw = `{"correlationId":"pair_000000000000000000000001","generation":1,"previousRole":"requester","reason":"assignment_lost","tenantId":"tenant_000000000000000000000001"}`
	if d, ok := parseSAMLIntentDetail(raw); !ok || d.PreviousRole != authz.Requester {
		t.Fatal("canonical intent rejected")
	}
	for _, bad := range []string{
		raw + " ", raw + raw, raw[:len(raw)-1], strings.Repeat(" ", 257) + raw,
		strings.Replace(raw, `"generation":1`, `"generation":2,"generation":1`, 1),
		strings.Replace(raw, `"generation":1`, `"generation":1e0`, 1),
		strings.Replace(raw, `"generation":1`, `"generation":9223372036854775808`, 1),
		strings.Replace(raw, `"requester"`, `"\u0072equester"`, 1),
	} {
		if d, ok := parseSAMLIntentDetail(bad); ok || d != (samlIntentDetail{}) {
			t.Fatal("noncanonical intent returned data")
		}
	}
}
