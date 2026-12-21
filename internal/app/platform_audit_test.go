package app

import (
	"database/sql"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestSplitOlderCellAndMatchingAnchor(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, opt := splitSite(t, 2)
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	cell := a.splitCells[0]
	path := cell.DB.Path()
	splitCheck(t, cell.Audit.Append(ctx, audit.Event{Actor: "fixture", Action: "fixture.first"}))
	splitCheck(t, a.Close())
	// Save an intact, independently verifiable file pair while closed.
	for _, name := range []string{path, path + ".audit-anchor"} {
		data, err := os.ReadFile(name)
		splitCheck(t, err)
		splitCheck(t, os.WriteFile(name+".earlier", data, 0600))
	}
	a, err = New(ctx, s.cfg, opt)
	splitCheck(t, err)
	cell = a.splitCells[0]
	splitCheck(t, cell.Audit.Append(ctx, audit.Event{Actor: "fixture", Action: "fixture.second"}))
	head, err := cell.Audit.Head(ctx)
	splitCheck(t, err)
	splitCheck(t, a.Platform.DB.Tx(ctx, func(tx *sql.Tx) error {
		return a.Platform.Audit.RecordTenantHead(ctx, tx, string(cell.ID), "fixture-set", head)
	}))
	splitCheck(t, cell.Audit.Append(ctx, audit.Event{Actor: "fixture", Action: "fixture.later"}))
	splitCheck(t, a.Close())
	a, err = New(ctx, s.cfg, opt)
	splitCheck(t, err)
	if len(a.splitCells) != 2 {
		t.Fatal("valid extension of checkpoint refused")
	}
	splitCheck(t, a.Close())
	for _, name := range []string{path, path + ".audit-anchor"} {
		splitCheck(t, os.Rename(name, name+".current"))
		splitCheck(t, os.Rename(name+".earlier", name))
	}
	a, err = New(ctx, s.cfg, opt)
	splitCheck(t, err)
	defer a.Close()
	var n int
	splitCheck(t, a.Platform.DB.SQL().QueryRow(`SELECT count(*) FROM alerts WHERE object_id='cell-000' AND condition=? AND state='open'`, cellUnavailable).Scan(&n))
	if n != 1 || a.API.SessionCell(ctx, "cell-000") != nil || a.API.SessionCell(ctx, "cell-001") == nil {
		t.Fatal("older pair not isolated and reported")
	}
}

func TestSplitDurableChainHold(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, opt := splitSite(t, 2)
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	restart := func() {
		t.Helper()
		splitCheck(t, a.Close())
		a, err = New(ctx, s.cfg, opt)
		splitCheck(t, err)
	}
	const id = "cell-000"
	check := func(held, ready bool) {
		t.Helper()
		got, err := tenantChainHeld(ctx, a.Platform.DB.SQL(), id)
		splitCheck(t, err)
		if got != held || (a.API.SessionCell(ctx, id) != nil) != ready || a.API.SessionCell(ctx, "cell-001") == nil {
			t.Fatal("unexpected hold or admission state")
		}
	}
	// A runtime alarm with healthy files proves startup checks alone do not clear it.
	splitCheck(t, a.splitCells[0].raiseChain(ctx, "fixture"))
	check(true, false)
	restart()
	check(true, false)
	q := a.Platform.DB.SQL()
	_, err = q.Exec(`CREATE TRIGGER block_close BEFORE INSERT ON audit_log WHEN NEW.action='alert.closed' BEGIN SELECT RAISE(ABORT,'fixture'); END`)
	splitCheck(t, err)
	if a.ReleaseTenantChain(ctx, "fixture-operator", id) == nil {
		t.Fatal("release survived audit failure")
	}
	check(true, false)
	_, err = q.Exec(`DROP TRIGGER block_close`)
	splitCheck(t, err)
	splitCheck(t, a.ReleaseTenantChain(ctx, "fixture-operator", id))
	check(false, false)
	if !errors.Is(a.ReleaseTenantChain(ctx, "fixture-operator", id), ErrNoChainAlert) {
		t.Fatal("duplicate release")
	}
	var count int
	splitCheck(t, q.QueryRow(`SELECT count(*) FROM audit_log WHERE action='audit.tenant_quarantine_released' AND object_id=? AND actor='fixture-operator'`, id).Scan(&count))
	if count != 1 {
		t.Fatal("release was not atomic")
	}
	restart()
	check(false, true)
	// A prior release must not suppress a new incident, even at the same time.
	splitCheck(t, a.splitCells[0].raiseChain(ctx, "fixture"))
	check(true, false)
	splitCheck(t, a.ReleaseTenantChain(ctx, "fixture-operator", id))
	a.splitCells[0].anchorPass(ctx)
	check(false, false)
	restart()
	check(false, true)
}

func TestSplitChainHoldRetry(t *testing.T) {
	t.Parallel()
	const id = "cell-000"
	for _, mode := range []string{"anchor", "stop", "still failing", "commit unknown", "released"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			s, opt := splitSite(t, 2)
			a, err := New(ctx, s.cfg, opt)
			splitCheck(t, err)
			c, p := a.splitCells[0], a.Platform
			q := p.DB.SQL()
			walks := c.Audit.Walks()
			_, err = q.Exec(`CREATE TRIGGER block_hold BEFORE INSERT ON audit_log
				WHEN NEW.action='alert.opened' AND json_extract(NEW.detail,'$.condition')='tenant_audit_chain'
				BEGIN SELECT RAISE(ABORT,'fixture'); END`)
			splitCheck(t, err)
			if c.raiseChain(ctx, "fixture") == nil {
				t.Fatal("missing simulated write error")
			}
			c.anchorPass(ctx) // still blocked
			held, err := tenantChainHeld(ctx, q, id)
			splitCheck(t, err)
			if held || c.Available() || !a.splitCells[1].Available() {
				t.Fatal("expected only a local hold after rollback")
			}
			if mode == "still failing" {
				if a.Close() == nil {
					t.Fatal("shutdown hid failed hold persistence")
				}
				return
			}
			_, err = q.Exec(`DROP TRIGGER block_hold`)
			splitCheck(t, err)
			if mode == "commit unknown" || mode == "released" {
				// Model a committed write whose caller saw an error, with or
				// without an intervening operator release before the next pass.
				splitCheck(t, p.Audit.RaiseAlert(ctx, q, "tenant", id, ConditionTenantAuditChain, "fixture"))
				if mode == "released" {
					splitCheck(t, a.ReleaseTenantChain(ctx, "fixture-operator", id))
				}
			}
			if mode != "stop" {
				var wg sync.WaitGroup
				for range 4 {
					wg.Add(1)
					go func() { defer wg.Done(); c.anchorPass(ctx) }()
				}
				wg.Wait()
				held, err = tenantChainHeld(ctx, q, id)
				splitCheck(t, err)
				if held != (mode != "released") || c.Available() {
					t.Error("anchor failed to reconcile hold or changed local admission")
				}
			}
			splitCheck(t, a.Close())
			if c.Audit.Walks() != walks {
				t.Error("retry walked the stopped cell")
			}
			a, err = New(ctx, s.cfg, opt)
			splitCheck(t, err)
			defer a.Close()
			if (a.API.SessionCell(ctx, id) != nil) != (mode == "released") || a.API.SessionCell(ctx, "cell-001") == nil {
				t.Error("restart with healthy files did not respect hold/release")
			}
			var n int
			splitCheck(t, a.Platform.DB.SQL().QueryRow(`SELECT coalesce(sum(occurrences),0) FROM alerts WHERE object_type='tenant' AND object_id=? AND condition=?`, id, ConditionTenantAuditChain).Scan(&n))
			if n != 1 {
				t.Fatalf("hold occurrences = %d, want 1", n)
			}
		})
	}
}

func TestSplitReleaseTeamContext(t *testing.T) {
	t.Parallel()
	ctx := audit.WithActingTeam(t.Context(), "fixture-team")
	s, opt := splitSite(t, 1)
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	defer a.Close()
	c := a.splitCells[0]
	splitCheck(t, c.raiseChain(ctx, "fixture"))
	splitCheck(t, a.ReleaseTenantChain(ctx, "fixture-operator", string(c.ID)))
	c.anchorPass(ctx)
	var n int
	splitCheck(t, a.Platform.DB.SQL().QueryRow(`SELECT count(*) FROM audit_log WHERE object_id=? AND action IN ('audit.tenant_quarantine_released','alert.closed') AND json_type(detail,'$.actingTeamId') IS NULL`, string(c.ID)).Scan(&n))
	held, err := tenantChainHeld(ctx, a.Platform.DB.SQL(), string(c.ID))
	splitCheck(t, err)
	if n != 2 || held || c.Available() {
		t.Fatal("release must be team-neutral and final without re-enabling a running cell")
	}
}

func TestSplitAccessAudit(t *testing.T) {
	t.Parallel()
	s, opt := splitSite(t, 2)
	ctx := audit.WithActingTeam(t.Context(), "fixture-private-team")
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	defer a.Close()
	p, c, peer := a.Platform, a.splitCells[0], a.splitCells[1]
	q := p.DB.SQL()
	const root, user = "fixture-root", "fixture-user"
	for id, role := range map[string]string{root: "admin", user: "viewer"} {
		splitCheck(t, store.CreateUser(ctx, q, store.User{ID: id, Username: id, Role: role, Created: s.clk.Now()}))
	}
	splitCheck(t, store.CreateTenantMember(ctx, q, store.TenantMember{UserID: root, Target: store.PlatformTarget, Role: "admin", Created: s.clk.Now()}))
	access, err := p.Access(c.Cell)
	splitCheck(t, err)
	if access.AddMember(ctx, user, user, "viewer") == nil {
		t.Fatal("non-admin edited access")
	}
	_, err = c.DB.SQL().Exec(`CREATE TRIGGER block_member BEFORE INSERT ON audit_log WHEN NEW.action='access.member_added' BEGIN SELECT RAISE(ABORT,'fixture'); END`)
	splitCheck(t, err)
	if access.AddMember(ctx, root, user, "viewer") == nil {
		t.Fatal("tenant audit failure ignored")
	}
	members, err := store.LocalMemberships(ctx, q, user)
	splitCheck(t, err)
	if len(members) != 0 {
		t.Fatal("grant survived failed audit")
	}
	_, err = c.DB.SQL().Exec(`DROP TRIGGER block_member`)
	splitCheck(t, err)
	splitCheck(t, access.AddMember(ctx, root, user, "viewer"))
	splitCheck(t, access.RemoveMember(ctx, root, user))
	m := store.TenantRoleMapping{Target: string(c.ID), Role: "viewer", DisplayName: "fixture-private-name", DirectoryClaim: store.DirectoryClaim{Source: "ldap", Kind: "group", Value: "fixture-private-claim"}}
	splitCheck(t, access.AddMapping(ctx, root, m))
	splitCheck(t, access.RemoveMapping(ctx, root, m.DirectoryClaim))
	for _, action := range []string{"access.member_added", "access.member_removed", "access.mapping_added", "access.mapping_removed"} {
		var pair string
		for _, db := range []*store.DB{p.DB, c.DB, peer.DB} {
			var count int
			var id, outcome, detail string
			splitCheck(t, db.SQL().QueryRow(`SELECT count(*),coalesce(object_id,''),coalesce(outcome,''),coalesce(detail,'') FROM audit_log WHERE action=?`, action).Scan(&count, &id, &outcome, &detail))
			if db == peer.DB {
				if count != 0 {
					t.Fatal("peer grant event")
				}
				continue
			}
			if count != 1 || id != string(c.ID) || strings.Contains(detail, "fixture-private") || strings.Contains(detail, string(peer.ID)) {
				t.Fatal("wrong access projection")
			}
			var correlation string
			splitCheck(t, db.SQL().QueryRow(`SELECT json_extract(detail,'$.correlationId') FROM audit_log WHERE action=?`, action).Scan(&correlation))
			if db == p.DB {
				pair = correlation
				if pair == "" || outcome != "ok" {
					t.Fatal("missing grant receipt")
				}
			} else if pair != correlation || outcome != "intended" {
				t.Fatal("unpaired grant intent")
			}
		}
	}
	splitCheck(t, c.raiseChain(ctx, "fixture"))
	if access.AddMember(ctx, root, user, "viewer") == nil {
		t.Fatal("stale binding used after quarantine")
	}
}
