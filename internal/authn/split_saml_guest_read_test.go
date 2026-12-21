package authn

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
)

// Only inert synthetic rows; neither a browser nor a bearer value exists.
func (p *guestPrepareFixture) readSession(t *testing.T, id string) {
	t.Helper()
	now := p.clk.Now()
	accessOK(t, store.CreateSession(t.Context(), p.service.DB.SQL(), store.Session{UserID: id,
		IDHash: digest(store.NewID("fixture")), CSRFHash: digest(store.NewID("fixture")),
		Created: now, LastSeen: now, Expires: now.Add(time.Minute)}))
}

func TestSplitSAMLGuestReadBound(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"confirmed", "missing", "nil", "error", "error with handle", "writer", "live cell",
		"other file", "closed", "not query only", "dirty", "cancel", "expired"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			p := newGuestPrepare(t, samldouble.Login{Groups: []string{accessGroup}, Roles: []string{"Fixture.Read"}})
			p.readSession(t, p.root.ID)
			open := p.plan.OpenPlatformReader
			var transferred *store.DB
			calls := 0
			p.plan.OpenPlatformReader = func(ctx context.Context) (*store.DB, error) {
				calls++
				if calls != 1 || len(p.bindings) != 2 {
					t.Fatal("unexpected read order or automatic retry")
				}
				// A distinct connection must already see both committed events.
				p.decisionRows(t, p.plan.PlatformHead, 2)
				switch mode {
				case "nil":
					return nil, nil
				case "error":
					return nil, errors.New("synthetic reader failure")
				case "writer":
					return p.service.DB, nil
				case "live cell":
					return p.plan.Cells[0].DB, nil
				case "other file":
					open = p.plan.Cells[0].OpenReader
				}
				reader, err := open(ctx)
				accessOK(t, err)
				transferred = reader
				switch mode {
				case "error with handle":
					return reader, errors.New("synthetic partial open")
				case "closed":
					accessOK(t, reader.Close())
				case "not query only":
					_, err = reader.SQL().ExecContext(ctx, `PRAGMA query_only=OFF`)
				case "dirty":
					_, err = reader.SQL().ExecContext(ctx, `PRAGMA read_uncommitted=ON`)
				case "cancel":
					cancel()
				case "expired":
					p.clk.Advance(SignInFlowLifetime)
				}
				accessOK(t, err)
				return reader, nil
			}
			if mode == "missing" {
				p.plan.OpenPlatformReader = nil
			}
			out, err := p.fed.PrepareSAMLGuest(ctx, p.in, p.plan)
			if mode == "confirmed" {
				if err != nil || calls != 1 || out.UserID != p.bindings[0].UserID || out.Selected != p.plan.Cells[0].SAMLCellGeneration {
					t.Fatal("missing confirmed guest")
				}
			} else if err != store.ErrConflict || out != (SAMLGuestPreparation{}) {
				t.Fatal("returned unconfirmed guest or non-neutral error")
			}
			if transferred != nil && transferred.SQL().PingContext(t.Context()) == nil {
				t.Fatal("leaked platform reader")
			}
			q := p.service.DB.SQL()
			if samlCount(t, q, `SELECT count(*) FROM sessions WHERE user_id=?`, p.root.ID) != 1 ||
				samlCount(t, p.plan.Cells[0].DB.SQL(), `SELECT count(*) FROM users`) != 0 {
				t.Fatal("closed or changed a live database")
			}
			if mode == "missing" {
				if calls != 0 || len(p.bindings) != 0 || samlCount(t, q, `SELECT count(*) FROM users WHERE idp_subject=?`, accessGuest) != 0 {
					t.Fatal("persisted guest with incomplete plan")
				}
				p.decisionRows(t, p.plan.PlatformHead, 0)
			} else {
				if calls != 1 || samlCount(t, q, `SELECT count(*) FROM users WHERE id=?`, p.bindings[0].UserID) != 1 ||
					samlCount(t, q, `SELECT count(*) FROM sessions`) != 1 {
					t.Fatal("read failure retried or changed a committed denial")
				}
				p.decisionRows(t, p.plan.PlatformHead, 2)
				checkedSAML{fed: p.fed, flow: p.flow}.state(t, store.FlowFailed, entraid.Internal)
			}
		})
	}
}

func TestSplitSAMLGuestReadDrift(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"later head", "identity", "display", "role", "disabled", "created", "verified", "session",
		"missing fact", "other fact", "extra fact", "fact timestamp", "flow state", "flow problem", "flow binding", "flow result",
		"settings", "prior test", "generation", "new assignment", "journal", "nontext display", "nontext empty result"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			p := newGuestPrepare(t, samldouble.Login{Groups: []string{accessGroup}})
			q, open := p.service.DB.SQL(), p.plan.OpenPlatformReader
			calls := 0
			p.plan.OpenPlatformReader = func(ctx context.Context) (*store.DB, error) {
				calls++
				if calls != 1 || len(p.bindings) != 2 {
					t.Fatal("unexpected platform read")
				}
				id := p.bindings[0].UserID
				change := func(stmt string, args ...any) {
					t.Helper()
					r, err := q.ExecContext(ctx, stmt, args...)
					accessOK(t, err)
					n, err := r.RowsAffected()
					if err != nil || n != 1 {
						t.Fatal("expected one synthetic change after commit")
					}
				}
				switch mode {
				case "later head":
					accessOK(t, p.service.Audit.Append(ctx, audit.Event{Actor: "system", Action: "fixture.later"}))
				case "identity":
					change(`UPDATE users SET idp_subject=? WHERE id=?`, splitOtherGroup, id)
				case "display":
					change(`UPDATE users SET display_name=display_name||'!' WHERE id=?`, id)
				case "nontext display":
					change(`UPDATE users SET display_name=CAST(display_name AS BLOB) WHERE id=?`, id)
				case "role":
					change(`UPDATE users SET role='viewer' WHERE id=?`, id)
				case "disabled":
					accessOK(t, store.SetUserDisabled(ctx, q, id, true))
				case "created":
					change(`UPDATE users SET created_ms=created_ms+1 WHERE id=?`, id)
				case "verified":
					change(`UPDATE users SET directory_verified_ms=created_ms WHERE id=?`, id)
				case "session":
					p.readSession(t, id)
				case "missing fact":
					accessOK(t, p.service.DB.Tx(ctx, func(tx *sql.Tx) error {
						return store.ReplacePlatformVerifiedGroups(ctx, tx, id, nil, p.clk.Now())
					}))
				case "other fact":
					change(`UPDATE platform_verified_groups SET value=? WHERE user_id=?`, splitOtherGroup, id)
				case "extra fact":
					change(`INSERT INTO platform_verified_groups(user_id,source,kind,value,verified_ms)
						SELECT user_id,source,'app_role','Fixture.Read',verified_ms FROM platform_verified_groups WHERE user_id=?`, id)
				case "fact timestamp":
					change(`UPDATE platform_verified_groups SET verified_ms=verified_ms+1 WHERE user_id=?`, id)
				case "flow state":
					change(`UPDATE sign_in_flows SET state=? WHERE id=?`, store.FlowExchanging, p.flow.ID)
				case "flow problem":
					change(`UPDATE sign_in_flows SET problem=? WHERE id=?`, entraid.NoRole, p.flow.ID)
				case "flow binding":
					change(`UPDATE sign_in_flows SET binding_hash=? WHERE id=?`, digest(store.NewID("fixture")), p.flow.ID)
				case "flow result":
					change(`UPDATE sign_in_flows SET result='fixture' WHERE id=?`, p.flow.ID)
				case "nontext empty result":
					change(`UPDATE sign_in_flows SET result=CAST(result AS BLOB) WHERE id=?`, p.flow.ID)
				case "settings":
					change(`UPDATE sign_in_settings SET version=version+1`)
				case "prior test":
					change(`UPDATE sign_in_settings SET tested_subject=?`, accessGuest)
				case "generation":
					accessOK(t, p.service.DB.Tx(ctx, func(tx *sql.Tx) error {
						row, err := store.GetTenant(ctx, tx, splitSecond)
						if err != nil {
							return err
						}
						return store.PublishTenantGeneration(ctx, tx, row.ID, 1, 2, row.SchemaVersion)
					}))
				case "new assignment":
					p.lossMapping(t, splitSecond, accessGroup, authz.Admin)
				case "journal":
					clear(p.journals)
				}
				return open(ctx)
			}
			out, err := p.fed.PrepareSAMLGuest(ctx, p.in, p.plan)
			if calls != 1 || err != store.ErrConflict || out != (SAMLGuestPreparation{}) {
				t.Fatal("drift accepted or exposed a partial result")
			}
			count := 2
			if mode == "later head" {
				count++
			}
			p.decisionRows(t, p.plan.PlatformHead, count)
			if samlCount(t, q, `SELECT count(*) FROM users WHERE id=?`, p.bindings[0].UserID) != 1 {
				t.Fatal("confirmation attempted compensation")
			}
		})
	}
}

func TestSplitSAMLGuestReadHead(t *testing.T) {
	t.Parallel()
	p := newGuestPrepare(t, samldouble.Login{Groups: []string{accessGroup}})
	_, err := p.fed.PrepareSAMLGuest(t.Context(), p.in, p.plan)
	accessOK(t, err)
	h, err := p.service.Audit.Head(t.Context())
	accessOK(t, err)
	tx := samlReceiptSnapshot(t, p.service)
	pin := samlGuestPin{head: h}
	if !pin.matchesHead(t.Context(), tx, p.plan.PlatformHead) {
		t.Fatal("expected exact committed head")
	}
	for _, wrong := range []audit.Head{p.plan.PlatformHead, {Seq: h.Seq, Rows: h.Rows, Hash: p.plan.PlatformHead.Hash},
		{Seq: h.Seq, Rows: h.Rows + 1, Hash: h.Hash}, {Seq: h.Seq - 1, Rows: h.Rows, Hash: h.Hash}} {
		pin.head = wrong
		if pin.matchesHead(t.Context(), tx, p.plan.PlatformHead) {
			t.Fatal("accepted a mismatched writer pin")
		}
	}
}
