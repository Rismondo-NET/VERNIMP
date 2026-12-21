package authn

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Stage with the real bound writer, not the receipt's event constructor.
// Negative controls vary the event before append, never the committed chain.
func stagedGuest(t *testing.T, n int, change func(*audit.Event)) (*guestPrepareFixture, SAMLGuestStagedPlan) {
	t.Helper()
	return stagedGuestFixture(t, n, change, "")
}

func stagedGuestFixture(t *testing.T, n int, change func(*audit.Event), fault string) (*guestPrepareFixture, SAMLGuestStagedPlan) {
	t.Helper()
	ctx := t.Context()
	p, e := guestHandoffInputs(t, n == 1)
	role := authz.Operator
	if n == 1 {
		role = authz.Viewer
	}
	e = guestHandoffCommit(t, p, e, n, role)
	h, c := e.Handoff, p.plan.Cells[n]
	p.clk.Advance(time.Second)
	created := p.clk.Now()
	if fault == "before handoff" {
		created = e.Now.Add(-time.Millisecond)
	}
	marker := audit.Event{Actor: "system", Action: "directory.saml_guest_staged", ObjectType: "user", ObjectID: h.UserID, Outcome: "staged",
		Detail: map[string]any{"platformSeq": h.PlatformHead.Seq, "platformHash": h.PlatformHead.Hash,
			"tenantId": c.TenantID, "generation": c.Generation, "createdMs": store.Ms(created)}}
	if change != nil {
		change(&marker)
	}
	accessOK(t, c.DB.Tx(ctx, func(tx *sql.Tx) error {
		if fault != "marker only" {
			if err := store.StageSplitSAMLGuestCell(ctx, tx, p.bindings[n], SourceDirectory, created); err != nil {
				return err
			}
		}
		switch fault {
		case "row only":
			return nil
		case "before creation":
			p.clk.StepBack(time.Millisecond)
		case "interposed":
			if err := c.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "fixture.interposed"}); err != nil {
				return err
			}
		}
		return c.Audit.AppendTx(ctx, tx, marker)
	}))
	head, err := c.Audit.Head(ctx)
	accessOK(t, err)
	p.clk.Advance(time.Second)
	e.Now = p.clk.Now()
	plan := SAMLGuestStagedPlan{Plan: p.plan, Expected: e, CellHead: head, Created: created}
	plan.Plan.Cells = slices.Clone(p.plan.Cells)
	plan.Check = func(ctx context.Context, pt, ct *sql.Tx, target SAMLRevocationTarget, b store.SplitCellDirectoryBinding) error {
		i := slices.Index(e.Targets, target)
		if i < 0 || b != p.bindings[i] || b.UserRole != "" || pt == ct || !samlReceiptReader(ctx, pt) || !samlReceiptReader(ctx, ct) ||
			samlCount(t, pt, `SELECT count(*) FROM approvals WHERE created_by=?1 OR used_by=?1 OR revoked_by=?1`, h.UserID) != 0 ||
			samlCount(t, ct, `SELECT count(*) FROM approvals`) != 0 || audit.CheckSnapshot(ctx, pt, h.PlatformHead.Seq, h.PlatformHead.Hash) != nil {
			return store.ErrConflict
		}
		if i == n {
			return store.CheckStagedSplitSAMLGuestCell(ctx, ct, b, SourceDirectory, created)
		}
		return store.CheckSplitCellDirectoryAbsent(ctx, ct, b, SourceDirectory)
	}
	return p, plan
}

func rejectStagedGuest(t *testing.T, ctx context.Context, s *Service, plan SAMLGuestStagedPlan) {
	t.Helper()
	if head, err := s.RecordSAMLGuestStaged(ctx, plan); err != store.ErrConflict || head != (audit.Head{}) {
		t.Fatal("expected neutral conflict without evidence")
	}
}

func TestSplitSAMLGuestStagedPins(t *testing.T) {
	t.Parallel()
	p, good := stagedGuest(t, 0, nil)
	ctx := t.Context()
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	rejectStagedGuest(t, stopped, p.service, good)
	rejectStagedGuest(t, ctx, nil, good)
	rejectStagedGuest(t, ctx, New(p.service.DB, p.clk, p.service.Audit), good)
	pending := []SAMLCellGeneration{p.plan.Cells[1].SAMLCellGeneration}
	for name, change := range map[string]func(*SAMLGuestStagedPlan){
		"no pair":          func(x *SAMLGuestStagedPlan) { x.Check = nil },
		"no journal":       func(x *SAMLGuestStagedPlan) { x.Plan.CheckJournal = nil },
		"no platform read": func(x *SAMLGuestStagedPlan) { x.Plan.OpenPlatformReader = nil },
		"no cell read":     func(x *SAMLGuestStagedPlan) { x.Plan.Cells[1].OpenReader = nil },
		"no writer":        func(x *SAMLGuestStagedPlan) { x.Plan.Cells[0].Audit = nil },
		"no db":            func(x *SAMLGuestStagedPlan) { x.Plan.Cells[1].DB = nil },
		"original head":    func(x *SAMLGuestStagedPlan) { x.Plan.PlatformHead = x.Expected.Handoff.PlatformHead },
		"installation":     func(x *SAMLGuestStagedPlan) { x.Plan.PlatformInstanceID = store.NewID("inst") },
		"pending plan":     func(x *SAMLGuestStagedPlan) { x.Plan.Pending = pending },
		"pending handoff":  func(x *SAMLGuestStagedPlan) { x.Expected.Pending = pending },
		"missing sibling": func(x *SAMLGuestStagedPlan) {
			x.Plan.Cells = x.Plan.Cells[:1]
			x.Expected.Targets = x.Expected.Targets[:1]
		},
		"duplicate":      func(x *SAMLGuestStagedPlan) { x.Plan.Cells[1] = x.Plan.Cells[0] },
		"order":          func(x *SAMLGuestStagedPlan) { slices.Reverse(x.Plan.Cells) },
		"generation":     func(x *SAMLGuestStagedPlan) { x.Plan.Cells[1].Generation++ },
		"cell instance":  func(x *SAMLGuestStagedPlan) { x.Plan.Cells[0].CellInstanceID = store.NewID("inst") },
		"original cell":  func(x *SAMLGuestStagedPlan) { x.Plan.Cells[0].Head = x.CellHead },
		"sibling pin":    func(x *SAMLGuestStagedPlan) { x.Plan.Cells[1].Head = x.Plan.Cells[0].Head },
		"no successor":   func(x *SAMLGuestStagedPlan) { x.CellHead = x.Expected.Handoff.CellHead },
		"wrong rows":     func(x *SAMLGuestStagedPlan) { x.CellHead.Rows++ },
		"wrong hash":     func(x *SAMLGuestStagedPlan) { x.CellHead.Hash = x.Expected.Before.Hash },
		"genesis":        func(x *SAMLGuestStagedPlan) { x.CellHead.Hash = audit.GenesisHash },
		"identity":       func(x *SAMLGuestStagedPlan) { x.Expected.IDPSubject = accessDirectory },
		"user":           func(x *SAMLGuestStagedPlan) { x.Expected.Handoff.UserID = store.NewID("usr") },
		"claims":         func(x *SAMLGuestStagedPlan) { x.Expected.Claims = x.Expected.Claims[:1] },
		"mapping":        func(x *SAMLGuestStagedPlan) { x.Expected.Mappings = nil },
		"original flow":  func(x *SAMLGuestStagedPlan) { x.Expected.PendingFlow.ConfigVersion++ },
		"expired":        func(x *SAMLGuestStagedPlan) { x.Expected.Now = p.flow.Expires },
		"no time":        func(x *SAMLGuestStagedPlan) { x.Created = time.Time{} },
		"precision":      func(x *SAMLGuestStagedPlan) { x.Created = x.Created.Add(time.Nanosecond) },
		"future":         func(x *SAMLGuestStagedPlan) { x.Created = x.Expected.Now.Add(time.Second) },
		"wrong creation": func(x *SAMLGuestStagedPlan) { x.Created = x.Created.Add(-time.Millisecond) },
	} {
		t.Run(name, func(t *testing.T) {
			x := good
			x.Plan.Cells = slices.Clone(good.Plan.Cells)
			change(&x)
			rejectStagedGuest(t, t.Context(), p.service, x)
			p.decisionRows(t, good.Expected.Handoff.PlatformHead, 0)
		})
	}
	p.noGuestEntry(t)
}

func TestSplitSAMLGuestStagedMarker(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*audit.Event){
		"actor":         func(e *audit.Event) { e.Actor = "anonymous" },
		"action":        func(e *audit.Event) { e.Action = "fixture.other" },
		"object":        func(e *audit.Event) { e.ObjectType = "tenant" },
		"user":          func(e *audit.Event) { e.ObjectID = store.NewID("usr") },
		"outcome":       func(e *audit.Event) { e.Outcome = "completed" },
		"platform seq":  func(e *audit.Event) { e.Detail["platformSeq"] = 0 },
		"platform hash": func(e *audit.Event) { e.Detail["platformHash"] = audit.GenesisHash },
		"tenant":        func(e *audit.Event) { e.Detail["tenantId"] = splitSecond },
		"generation":    func(e *audit.Event) { e.Detail["generation"] = 2 },
		"created":       func(e *audit.Event) { e.Detail["createdMs"] = 1 },
		"missing":       func(e *audit.Event) { delete(e.Detail, "tenantId") },
		"extra":         func(e *audit.Event) { e.Detail["extra"] = true },
	} {
		t.Run(name, func(t *testing.T) {
			p, x := stagedGuest(t, 0, change)
			ctx := t.Context()
			c := p.plan.Cells[0]
			tx := samlReceiptSnapshot(t, &Service{DB: c.DB})
			accessOK(t, audit.CheckSnapshot(ctx, tx, x.CellHead.Seq, x.CellHead.Hash))
			accessOK(t, store.CheckStagedSplitSAMLGuestCell(ctx, tx, p.bindings[0], SourceDirectory, x.Created))
			rejectStagedGuest(t, ctx, p.service, x)
			p.decisionRows(t, x.Expected.Handoff.PlatformHead, 0)
			p.noGuestEntry(t)
		})
	}
}

func TestSplitSAMLGuestStagedCells(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"marker only", "row only", "before handoff", "before creation", "interposed",
		"display", "time", "role", "retired", "verified", "approval", "sibling user", "selected end", "sibling end"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			p, x := stagedGuestFixture(t, 0, nil, mode)
			first, second := p.plan.Cells[0], p.plan.Cells[1]
			stmt := map[string]string{
				"display":  `UPDATE users SET display_name='changed'`,
				"time":     `UPDATE users SET created_ms=created_ms+1`,
				"role":     `UPDATE users SET request_only=0`,
				"retired":  `UPDATE users SET retired=1,idp_tenant='',idp_subject=''`,
				"verified": `UPDATE users SET directory_verified_ms=created_ms`,
				"approval": `INSERT INTO approvals(id,kind,state,created_by,created_ms,expires_ms) SELECT 'fixture','standing','active',id,created_ms,created_ms+1 FROM users`,
			}[mode]
			switch mode {
			case "marker only", "row only", "before handoff", "before creation", "interposed":
				// Already committed by the fixture with an independently verified head.
			case "sibling user":
				accessOK(t, second.DB.Tx(ctx, func(tx *sql.Tx) error {
					return store.StageSplitSAMLGuestCell(ctx, tx, p.bindings[1], SourceDirectory, x.Created)
				}))
			case "selected end", "sibling end":
				w := first.Audit
				if mode == "sibling end" {
					w = second.Audit
				}
				accessOK(t, w.Append(ctx, audit.Event{Actor: "system", Action: "fixture.later"}))
			default:
				res, err := first.DB.SQL().ExecContext(ctx, stmt)
				accessOK(t, err)
				if n, err := res.RowsAffected(); err != nil || n != 1 {
					t.Fatal("expected one fixture change")
				}
			}
			// Even an affirmative app callback cannot replace authn's own store checks.
			x.Check = func(context.Context, *sql.Tx, *sql.Tx, SAMLRevocationTarget, store.SplitCellDirectoryBinding) error {
				return nil
			}
			rejectStagedGuest(t, ctx, p.service, x)
			p.decisionRows(t, x.Expected.Handoff.PlatformHead, 0)
			p.noGuestEntry(t)
		})
	}
}

func TestSplitSAMLGuestStagedReaders(t *testing.T) {
	t.Parallel()
	p, good := stagedGuest(t, 0, nil)
	for _, mode := range []string{"platform live", "platform cell", "platform error", "platform writable", "cell platform", "cell live", "cell sibling", "cell pair", "cell error", "cell path", "cell writable"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			x := good
			x.Plan.Cells = slices.Clone(good.Plan.Cells)
			var platform, transferred *store.DB
			x.Plan.OpenPlatformReader = func(ctx context.Context) (*store.DB, error) {
				var err error
				switch mode {
				case "platform live":
					return p.service.DB, nil
				case "platform cell":
					return p.plan.Cells[0].DB, nil
				case "platform writable":
					platform, err = store.Open(ctx, p.service.DB.Path())
				default:
					platform, err = p.plan.OpenPlatformReader(ctx)
				}
				accessOK(t, err)
				if mode == "platform error" {
					return platform, context.Canceled
				}
				return platform, nil
			}
			x.Plan.Cells[0].OpenReader = func(ctx context.Context) (*store.DB, error) {
				var err error
				switch mode {
				case "cell platform":
					return p.service.DB, nil
				case "cell live":
					return p.plan.Cells[0].DB, nil
				case "cell sibling":
					return p.plan.Cells[1].DB, nil
				case "cell pair":
					return platform, nil
				case "cell error":
					transferred, err = p.plan.Cells[0].OpenReader(ctx)
					accessOK(t, err)
					return transferred, context.Canceled
				case "cell path":
					transferred, err = p.plan.Cells[1].OpenReader(ctx)
				case "cell writable":
					transferred, err = store.Open(ctx, p.plan.Cells[0].DB.Path())
				default:
					t.Fatal("invalid platform reader accepted")
				}
				accessOK(t, err)
				return transferred, nil
			}
			rejectStagedGuest(t, ctx, p.service, x)
			for _, db := range []*store.DB{platform, transferred} {
				if db != nil && db.SQL().PingContext(ctx) == nil {
					_ = db.Close()
					t.Fatal("transferred reader leaked")
				}
			}
			p.decisionRows(t, x.Expected.Handoff.PlatformHead, 0)
			p.noGuestEntry(t) // queries every live pool
		})
	}
}

func TestSplitSAMLGuestStagedCommit(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"first reader", "selected check", "sibling check", "lost earlier journal", "cancel pair", "changed writer", "intervening flow", "intervening head", "intervening cell", "write error", "extra write", "lost at event", "second reader", "lost after commit", "later head", "changed facts", "later cell", "later sibling", "last check", "expired"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			p, x := stagedGuest(t, 0, nil)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			writer, q := p.service.Audit, p.service.DB.SQL()
			var reads, writes, checks int
			wantReads, wantWrites, receipts, suffix := 2, 1, 1, 1
			switch mode {
			case "first reader", "selected check", "sibling check", "lost earlier journal", "cancel pair", "changed writer", "intervening flow", "intervening head", "intervening cell":
				wantReads, wantWrites, receipts, suffix = 1, 0, 0, 0
				if mode == "intervening head" {
					suffix = 1
				}
			case "write error", "extra write", "lost at event":
				wantReads, receipts, suffix = 1, 0, 0
			case "later head":
				suffix = 2
			}
			later := audit.Event{Actor: "system", Action: "fixture.later"}
			check := x.Check
			x.Check = func(ctx context.Context, pt, ct *sql.Tx, target SAMLRevocationTarget, b store.SplitCellDirectoryBinding) error {
				if err := check(ctx, pt, ct, target, b); err != nil {
					t.Fatal("unexpected independent check failure")
				}
				checks++
				if (checks == 1 && mode == "selected check") || (checks == 2 && mode == "sibling check") || (checks == 4 && mode == "last check") {
					return context.Canceled
				}
				if checks == 2 {
					switch mode {
					case "lost earlier journal":
						delete(p.journals, splitFirst)
					case "cancel pair":
						cancel()
					case "changed writer":
						p.service.Audit = p.plan.Cells[0].Audit
					case "intervening flow":
						_, err := p.fed.StartSignIn(ctx)
						accessOK(t, err)
					case "intervening head":
						accessOK(t, writer.Append(ctx, later))
					case "intervening cell":
						accessOK(t, p.plan.Cells[0].Audit.Append(ctx, later))
					}
				}
				if checks == 4 && mode == "expired" {
					p.clk.Advance(SignInFlowLifetime)
				}
				return nil
			}
			writer.Observe(func(ctx context.Context, tx *sql.Tx, event audit.Event, _ time.Time) error {
				if event.Action != SAMLGuestStagedReceiptAction {
					return nil
				}
				writes++
				if reads != 1 || checks != 2 {
					t.Fatal("write before both independent checks")
				}
				switch mode {
				case "write error":
					return context.Canceled
				case "extra write":
					_, err := tx.ExecContext(ctx, `UPDATE users SET display_name='changed' WHERE id=?`, p.root.ID)
					return err
				case "lost at event":
					delete(p.journals, splitSecond)
				}
				return nil
			})
			x.Plan.OpenPlatformReader = func(ctx context.Context) (*store.DB, error) {
				reads++
				if reads == 1 && mode == "first reader" {
					return nil, context.Canceled
				}
				if reads == 2 {
					p.decisionRows(t, x.Expected.Handoff.PlatformHead, 1)
					switch mode {
					case "second reader":
						return nil, context.Canceled
					case "lost after commit":
						p.gateOpen = true
					case "later head":
						accessOK(t, writer.Append(ctx, later))
					case "changed facts":
						_, err := q.ExecContext(ctx, `UPDATE platform_verified_groups SET verified_ms=verified_ms-1 WHERE user_id=?`, x.Expected.Handoff.UserID)
						accessOK(t, err)
					case "later cell":
						accessOK(t, p.plan.Cells[0].Audit.Append(ctx, later))
					case "later sibling":
						accessOK(t, p.plan.Cells[1].Audit.Append(ctx, later))
					}
				}
				return p.plan.OpenPlatformReader(ctx)
			}
			rejectStagedGuest(t, ctx, p.service, x)
			p.service.Audit = writer
			if reads != wantReads || writes != wantWrites || ((mode == "last check" || mode == "expired") && checks != 4) {
				t.Fatalf("wrong commit boundary or retry: reads=%d writes=%d pairs=%d", reads, writes, checks)
			}
			p.decisionRows(t, x.Expected.Handoff.PlatformHead, suffix)
			if samlCount(t, q, `SELECT count(*) FROM audit_log WHERE action=?`, SAMLGuestStagedReceiptAction) != receipts ||
				samlCount(t, q, `SELECT count(*) FROM users WHERE display_name='changed'`) != 0 {
				t.Fatal("lost observation, duplicate receipt or observer side effect")
			}
			tx := samlReceiptSnapshot(t, &Service{DB: p.plan.Cells[0].DB})
			accessOK(t, store.CheckStagedSplitSAMLGuestCell(t.Context(), tx, p.bindings[0], SourceDirectory, x.Created))
			checkedSAML{fed: p.fed, flow: p.flow}.state(t, store.FlowFailed, entraid.Internal)
			p.noGuestEntry(t)
		})
	}
}

func TestSplitSAMLGuestStaged(t *testing.T) {
	t.Parallel()
	for n, name := range []string{"default operator", "nondefault viewer"} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			p, plan := stagedGuest(t, n, nil)
			h := plan.Expected.Handoff
			var readers []*store.DB
			var platforms, pairs int
			opens := make([]int, len(p.plan.Cells))
			plan.Plan.OpenPlatformReader = func(ctx context.Context) (*store.DB, error) {
				p.decisionRows(t, h.PlatformHead, platforms)
				platforms++
				r, err := p.plan.OpenPlatformReader(ctx)
				readers = append(readers, r)
				return r, err
			}
			for i, c := range p.plan.Cells {
				plan.Plan.Cells[i].OpenReader = func(ctx context.Context) (*store.DB, error) {
					opens[i]++
					r, err := c.OpenReader(ctx)
					readers = append(readers, r)
					return r, err
				}
			}
			check := plan.Check
			plan.Check = func(ctx context.Context, pt, ct *sql.Tx, target SAMLRevocationTarget, b store.SplitCellDirectoryBinding) error {
				i, phase := pairs%2, pairs/2
				if target != plan.Expected.Targets[i] || platforms != phase+1 || opens[i] != 1+2*phase ||
					samlCount(t, pt, `SELECT count(*) FROM audit_log`) != h.PlatformHead.Rows+phase {
					t.Fatal("unexpected paired reader phase or generation")
				}
				pairs++
				return check(ctx, pt, ct, target, b)
			}
			head, err := p.service.RecordSAMLGuestStaged(ctx, plan)
			accessOK(t, err)
			if platforms != 2 || pairs != 4 || !slices.Equal(opens, []int{3, 3}) || len(p.bindings) != 2 {
				t.Fatal("missing independent snapshots or repeated absence callback")
			}
			seen := map[*sql.DB]bool{}
			for _, r := range readers {
				if seen[r.SQL()] || r.SQL().PingContext(ctx) == nil {
					t.Fatal("reader reused or still open")
				}
				seen[r.SQL()] = true
			}
			if raw, err := json.Marshal(plan); err != nil || string(raw) != "{}" {
				t.Fatal("operational inputs escaped into JSON")
			}
			actual, work := samlReceiptWork(t, p.service, p.platformID)
			if head != actual || len(work) != 0 {
				t.Fatal("incorrect observation head or unexpected work")
			}
			row := p.decisionRows(t, h.PlatformHead, 1)[0]
			d := row.Detail
			if row.Actor != "system" || row.Action != "directory.saml_guest_staged_receipt" || row.Outcome != "observed" ||
				row.ObjectType != "user" || row.ObjectID != h.UserID || row.Hash != head.Hash || len(d) != 8 ||
				d["platformSeq"] != float64(h.PlatformHead.Seq) || d["platformHash"] != h.PlatformHead.Hash ||
				d["tenantId"] != h.Projection.Target.TenantID || d["generation"] != float64(h.Projection.Target.Generation) ||
				d["createdMs"] != float64(store.Ms(plan.Created)) || d["cellInstanceId"] != h.Projection.CellInstanceID ||
				d["cellSeq"] != float64(plan.CellHead.Seq) || d["cellHash"] != plan.CellHead.Hash {
				t.Fatal("incorrect receipt or unexpected audit field")
			}
			for i, c := range p.plan.Cells {
				after, err := c.Audit.Head(ctx)
				accessOK(t, err)
				tx := samlReceiptSnapshot(t, &Service{DB: c.DB})
				if i != n {
					if after != c.Head || samlCount(t, tx, `SELECT count(*) FROM users`) != 0 {
						t.Fatal("sibling changed")
					}
					continue
				}
				accessOK(t, store.CheckStagedSplitSAMLGuestCell(ctx, tx, p.bindings[i], SourceDirectory, plan.Created))
				if after != plan.CellHead || after.Seq != h.CellHead.Seq+1 || samlCount(t, tx, `SELECT count(*) FROM users WHERE disabled=1 AND request_only=1`) != 1 {
					t.Fatal("staged account or cell changed")
				}
			}
			rejectGuestHandoff(t, ctx, samlReceiptSnapshot(t, p.service), plan.Expected)
			plan.Plan = p.plan
			rejectStagedGuest(t, ctx, p.service, plan)
			p.decisionRows(t, head, 0)
			checkedSAML{fed: p.fed, flow: p.flow}.state(t, store.FlowFailed, entraid.Internal)
			p.noGuestEntry(t)
		})
	}
}
