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

func TestSplitSAMLGuestClosedJournals(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	// The ordinary login below requires this case's own local password.
	f := prepareSplitSAML(t)
	first, second := f.activateCells(t)
	p := prepareGuestFlow(t, samldouble.Login{Groups: []string{splitOtherGroup}}, f, first, second)
	p.lossMapping(t, splitSecond, splitOtherGroup, authz.Admin)
	s := p.service
	// The same live writers must deny normal entry both before and after
	// preparation, including fallback to another otherwise allowed cell.
	blocked := func() {
		t.Helper()
		if session, err := s.Login(ctx, p.root.Username, p.local, "fixture"); !errors.Is(err, store.ErrConflict) || session.Token != "" {
			t.Fatal("ordinary local login was not fenced at admission")
		}
		accessOK(t, s.DB.Tx(ctx, func(tx *sql.Tx) error {
			if id, err := s.Audit.LoginTenant(ctx, tx, splitFirst, []string{splitSecond}); id != "" || err != store.ErrConflict {
				return errors.New("login fallback entered a closed tenant")
			}
			for _, c := range p.plan.Cells {
				if s.Audit.MatchesTenant(ctx, tx, c.TenantID, c.DB, c.Audit) ||
					s.Audit.SessionEntry(ctx, tx, p.root.ID, "", c.TenantID) != store.ErrConflict {
					return errors.New("maintenance binding authorized a normal journal operation")
				}
			}
			return nil
		}))
		if samlCount(t, s.DB.SQL(), `SELECT count(*) FROM sessions`) != 0 {
			t.Fatal("closed gate retained a session")
		}
	}
	blocked()
	before := p.readyCalls
	out, err := p.fed.PrepareSAMLGuest(ctx, p.in, p.plan)
	accessOK(t, err)
	if before == 0 || p.readyCalls != before || out.Selected != p.plan.Cells[1].SAMLCellGeneration || len(p.bindings) != 2 || out.UserID != p.bindings[0].UserID {
		t.Fatal("preparation consulted Ready, missed a binding or selected the wrong generation")
	}
	blocked()
	checkedSAML{fed: p.fed, flow: p.flow}.state(t, store.FlowFailed, entraid.Internal)
	p.decisionRows(t, p.plan.PlatformHead, 2)
	for _, c := range p.plan.Cells {
		h, err := c.Audit.Head(ctx)
		if err != nil || h != c.Head || samlCount(t, c.DB.SQL(), `SELECT count(*) FROM users`) != 0 {
			t.Fatal("maintenance changed a cell")
		}
	}
	if arrival, err := p.guest(t, entraid.RoleViewer); !errors.Is(err, ErrSession) || arrival.Session != nil || arrival.Problem != entraid.Internal {
		t.Fatal("preparation enabled a public callback")
	}
}

func TestSplitSAMLGuestJournalFence(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"missing", "ready without binding", "gate open", "wrong default", "stale generation", "foreign writer",
		"binding error", "lost during selection", "lost during last cell read", "gate reopened at confirmation"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			p := newGuestPrepare(t, samldouble.Login{Groups: []string{accessGroup}})
			switch mode {
			case "missing", "ready without binding":
				p.plan.CheckJournal = nil
				p.gateOpen = mode == "ready without binding"
			case "gate open":
				p.gateOpen = true
			case "wrong default", "stale generation", "foreign writer":
				j := p.journals[splitSecond] // no mapping, still mandatory
				switch mode {
				case "wrong default":
					j.Default = true
				case "stale generation":
					j.Generation++
				case "foreign writer":
					j.Writer = p.journals[splitFirst].Writer
				}
				p.journals[splitSecond] = j
			case "binding error":
				p.plan.CheckJournal = func(context.Context, SAMLRevocationTarget, *store.DB, *audit.Writer) error {
					return errors.New("synthetic journal error")
				}
			case "lost during selection":
				p.lossMapping(t, splitSecond, accessGroup, authz.Admin)
				p.service.Audit.Observe(func(_ context.Context, _ *sql.Tx, e audit.Event, _ time.Time) error {
					switch e.Action {
					case "user.created":
						delete(p.journals, splitFirst)
					case "session.sign_in":
						t.Fatal("selection continued after losing the preferred binding")
					}
					return nil
				})
			case "lost during last cell read":
				open := p.plan.Cells[1].OpenReader
				p.plan.Cells[1].OpenReader = func(ctx context.Context) (*store.DB, error) {
					delete(p.journals, splitFirst)
					return open(ctx)
				}
			}
			reads := 0
			open := p.plan.OpenPlatformReader
			p.plan.OpenPlatformReader = func(ctx context.Context) (*store.DB, error) {
				reads++
				if mode == "gate reopened at confirmation" {
					p.gateOpen = true
				}
				return open(ctx)
			}
			out, err := p.fed.PrepareSAMLGuest(ctx, p.in, p.plan)
			if err != store.ErrConflict || out != (SAMLGuestPreparation{}) || p.readyCalls != 0 {
				t.Fatal("lost binding returned a result, leaked an error or fell back to Ready")
			}
			q := p.service.DB.SQL()
			if samlCount(t, q, `SELECT count(*) FROM sessions`) != 0 {
				t.Fatal("unexpected session")
			}
			guests := samlCount(t, q, `SELECT count(*) FROM users WHERE idp_subject=?`, accessGuest)
			if mode == "gate reopened at confirmation" {
				if reads != 1 || guests != 1 || len(p.bindings) != 2 {
					t.Fatal("unexpected retry or compensation after commit")
				}
				p.decisionRows(t, p.plan.PlatformHead, 2)
				checkedSAML{fed: p.fed, flow: p.flow}.state(t, store.FlowFailed, entraid.Internal)
			} else {
				if reads != 0 || guests != 0 || samlCount(t, q, `SELECT count(*) FROM platform_verified_groups`) != 0 {
					t.Fatal("committed despite missing maintenance evidence")
				}
				p.decisionRows(t, p.plan.PlatformHead, 0)
				checkedSAML{fed: p.fed, flow: p.flow}.state(t, store.FlowExchanging, "")
			}
		})
	}
}
