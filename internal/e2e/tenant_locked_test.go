package e2e_test

import (
	"context"
	"database/sql"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

// hold takes the write lock of a tenant's file, as a long write, a backup tool
// or a stuck disk does.
func (s *tenantSite) hold(tenant string) (release func()) {
	s.t.Helper()
	db, err := sql.Open("sqlite", s.a.API.SessionCell(s.ctx, tenant).Service.DB.Path())
	cellOK(s.t, err)
	conn, err := db.Conn(s.ctx)
	cellOK(s.t, err)
	_, err = conn.ExecContext(s.ctx, `BEGIN IMMEDIATE`)
	cellOK(s.t, err)
	return sync.OnceFunc(func() {
		_, err := conn.ExecContext(context.Background(), `ROLLBACK`)
		cellOK(s.t, err)
		cellOK(s.t, conn.Close())
		cellOK(s.t, db.Close())
	})
}

// took measures with the real clock: SQLite waits on it too.
func took(f func()) time.Duration {
	start := clock.Real().Now()
	f()
	return clock.Real().Now().Sub(start)
}

// One tenant's file is locked for the whole test. Signing in, switching,
// leaving, reading and changing accounts goes on for everybody else, and the
// people of the locked tenant can still leave it. What its log missed is
// written once the file is free, exactly once.
func TestTenantLockedStopsNobodyElse(t *testing.T) {
	s := newTenantSite(t)
	proof := map[string]any{"ownPassword": adminPassword}
	provider := cellLogin(t, s.a.API.Handler())
	s.person("neighbour", map[string]authz.Role{"alpha": authz.Admin}, "alpha")
	s.person("visitor", map[string]authz.Role{"alpha": authz.Viewer, "beta": authz.Viewer}, "alpha")
	leaver := s.person("leaver", map[string]authz.Role{"beta": authz.Admin}, "beta")
	both := s.person("both", map[string]authz.Role{"alpha": authz.Viewer, "beta": authz.Admin}, "beta")
	victim := s.person("victim", map[string]authz.Role{"alpha": authz.Viewer, "beta": authz.Admin}, "beta")
	victimID, platform := s.userID("victim"), s.a.Platform.DB.SQL()
	enter := func(name string) cellClient {
		t.Helper()
		c, code := s.signIn(name, adminPassword)
		if code != 200 {
			t.Fatalf("%s: sign-in %d", name, code)
		}
		return c
	}
	// A sign-in computes a password hash, which is slow by itself.
	var usual time.Duration
	for range 3 {
		usual = max(usual, took(func() { enter("neighbour") }))
	}
	beta, before := s.cell("beta"), s.count(platform, `SELECT coalesce(max(seq),0) FROM audit_log`)

	release := s.hold("beta")
	t.Cleanup(release)
	quick := func(what string, extra time.Duration, f func()) {
		t.Helper()
		// Whoever waits for the lock waits ten seconds. A busy computer needs more than the usual few milliseconds.
		if d := took(f); d > time.Second+extra {
			t.Errorf("%s took %v while another tenant's file is locked", what, d)
		}
	}
	// People of the locked tenant come and go the whole time.
	stop, busy := make(chan struct{}), sync.WaitGroup{}
	busy.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
				s.signIn("visitor", adminPassword)
				s.signIn("leaver", adminPassword)
			}
		}
	})
	quick("leaving the locked tenant", 0, func() {
		both = both.enter(t, "/api/v1/session/switch", map[string]string{"tenantId": "alpha"})
	})
	quick("signing out of the locked tenant", 0, func() { s.want(leaver, 204, "DELETE", "/api/v1/session", nil) })
	for range 3 {
		var c cellClient
		quick("a sign-in", 2*usual, func() { c = enter("neighbour") }) // two at a time
		quick("a page", 0, func() { s.want(c, 200, "GET", "/api/v1/session", nil) })
		quick("a list", 0, func() { s.want(c, 200, "GET", "/api/v1/certificates", nil) })
		quick("a sign-out", 0, func() { s.want(c, 204, "DELETE", "/api/v1/session", nil) })
	}
	quick("disabling an account that also uses the locked tenant", 2*usual, func() {
		s.want(provider, 200, "POST", tenantUsers+"/"+victimID+"/disable", proof)
	})
	close(stop)
	busy.Wait()
	// Withdrawn access is refused at once, and the tenant grants nothing until
	// it has ended it.
	s.want(victim, 401, "GET", "/api/v1/session", nil)
	if s.a.API.SessionCell(s.ctx, "beta") != nil {
		t.Error("the locked tenant serves before it has ended the access")
	}
	if s.count(platform, `SELECT count(*) FROM alerts WHERE state='open'`) != 0 {
		t.Error("a file that is locked for a moment raised an alert")
	}

	release()
	cell := s.a.API.SessionCell(s.ctx, "beta")
	if cell == nil {
		t.Fatal("the tenant did not open again")
	}
	for range 2 {
		cellOK(t, cell.Audit.ReplaySessionsSoon(s.ctx, platform, "beta"))
	}
	if s.journaled(beta, "user.access_withdrawn", victimID, "ok") != 1 {
		t.Error("the withdrawal is not in the tenant's log exactly once")
	}
	for _, way := range []struct{ direction, where string }{{"enter", "object_id='beta'"}, {"exit", "json_extract(detail,'$.from')='beta'"}} {
		rows, err := platform.QueryContext(s.ctx, `SELECT json_extract(detail,'$.correlationId') FROM audit_log WHERE seq>? AND action IN ('session.tenant_entered','session.tenant_switched') AND `+way.where, before)
		cellOK(t, err)
		var pairs []string
		for rows.Next() {
			var pair string
			cellOK(t, rows.Scan(&pair))
			pairs = append(pairs, pair)
		}
		cellOK(t, rows.Err())
		if len(pairs) == 0 {
			t.Errorf("no %s was made", way.direction)
		}
		for _, pair := range pairs {
			if n := s.count(beta, `SELECT count(*) FROM audit_log WHERE json_extract(detail,'$.correlationId')=? AND json_extract(detail,'$.direction')=?`, pair, way.direction); n != 1 {
				t.Errorf("an %s is %d times in the tenant's log", way.direction, n)
			}
		}
	}
}
