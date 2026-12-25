package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/mcp"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

var shownCode = regexp.MustCompile(`Recovery code: ([A-Z2-7]{4}(?:-[A-Z2-7]{4}){7})\n`)

type recoveryCheck struct {
	app      *App
	cfg      Config
	clk      *clock.Fake
	username string
	password string
}

func (r *recoveryCheck) issue(t *testing.T) string {
	t.Helper()
	var out bytes.Buffer
	splitCheck(t, IssueAdminRecovery(r.cfg, r.clk, "cli:operator-as-root", &out))
	m := shownCode.FindStringSubmatch(out.String())
	if m == nil {
		t.Fatal("no code shown")
	}
	raw, err := os.ReadFile(recoveryPath(r.cfg))
	splitCheck(t, err)
	if bytes.Contains(raw, []byte(m[1])) || bytes.Contains(raw, []byte(strings.ReplaceAll(m[1], "-", ""))) {
		t.Fatal("the order contains the code")
	}
	return m[1]
}

func (r *recoveryCheck) redeem(t *testing.T, code, username, password string) (int, string) {
	t.Helper()
	body, err := json.Marshal(map[string]string{"code": code, "username": username, "password": password})
	splitCheck(t, err)
	host := r.app.Config.AllowedHosts[0]
	req := httptest.NewRequest(http.MethodPost, "https://"+host+"/api/v1/session/recover", bytes.NewReader(body)).WithContext(t.Context())
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://"+host)
	// Each attempt has its own allowance; the limit has tests of its own.
	r.clk.Advance(10 * time.Second)
	res := httptest.NewRecorder()
	r.app.API.Handler().ServeHTTP(res, req)
	return res.Code, res.Body.String()
}

func (r *recoveryCheck) login(t *testing.T, password string) (authn.Session, error) {
	t.Helper()
	return r.app.Auth.Login(t.Context(), r.username, vault.SecretString(password), "recovery-test")
}

func (r *recoveryCheck) run(t *testing.T) {
	t.Helper()
	db := r.app.Auth.DB.SQL()
	before, err := r.login(t, r.password)
	splitCheck(t, err)
	next := store.NewID("test")
	if status, _ := r.redeem(t, "AAAA-BBBB", r.username, next); status != http.StatusForbidden {
		t.Fatalf("recovery without an order: %d", status)
	}
	replaced := r.issue(t)
	code := r.issue(t)
	if status, _ := r.redeem(t, replaced, r.username, next); status != http.StatusForbidden {
		t.Fatalf("replaced code: %d", status)
	}
	// Mistakes do not cost the code, and only its holder learns the names.
	if status, body := r.redeem(t, code, "nobody", next); status != http.StatusBadRequest || !strings.Contains(body, r.username) {
		t.Fatalf("unknown account: %d %s", status, body)
	}
	if status, body := r.redeem(t, "AAAA", "nobody", next); status != http.StatusForbidden || strings.Contains(body, r.username) {
		t.Fatalf("names shown without a code: %d %s", status, body)
	}
	if status, _ := r.redeem(t, code, r.username, "short"); status != http.StatusBadRequest {
		t.Fatalf("weak password: %d", status)
	}
	if _, err := r.app.Auth.Authenticate(t.Context(), before.Token); err != nil {
		t.Fatal("a refused attempt ended the session")
	}
	// Two people with the same code: one succeeds.
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			err := r.app.API.RecoverAdmin(t.Context(), vault.SecretString(strings.ToLower(code)), r.username, vault.SecretString(next))
			if err == nil {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("the code worked %d times", wins.Load())
	}
	if _, err := r.app.Auth.Authenticate(t.Context(), before.Token); err == nil {
		t.Fatal("the old session survived")
	}
	if _, err := r.login(t, r.password); err == nil {
		t.Fatal("the old password still works")
	}
	if _, err := r.login(t, next); err != nil {
		t.Fatal(err)
	}
	if status, _ := r.redeem(t, code, r.username, next); status != http.StatusForbidden {
		t.Fatalf("second use: %d", status)
	}
	var actor, detail string
	splitCheck(t, db.QueryRowContext(t.Context(), `SELECT actor,detail FROM audit_log WHERE action='user.recover'`).Scan(&actor, &detail))
	if actor != "cli:operator-as-root" || detail != `{"username":"`+r.username+`"}` {
		t.Fatalf("audit event %s %s", actor, detail)
	}

	code = r.issue(t)
	raw, err := os.ReadFile(recoveryPath(r.cfg))
	splitCheck(t, err)
	forged := bytes.Replace(raw, []byte("cli:operator"), []byte("cli:somebody"), 1)
	splitCheck(t, os.WriteFile(recoveryPath(r.cfg), forged, 0600))
	if status, _ := r.redeem(t, code, r.username, next); status != http.StatusForbidden {
		t.Fatalf("changed order: %d", status)
	}
	splitCheck(t, os.WriteFile(recoveryPath(r.cfg), raw, 0600))
	r.clk.Advance(recoveryLifetime)
	if status, _ := r.redeem(t, code, r.username, next); status != http.StatusForbidden {
		t.Fatalf("expired code: %d", status)
	}
	if _, err := os.Lstat(recoveryPath(r.cfg)); !os.IsNotExist(err) {
		t.Fatal("expired order kept")
	}
	// Leave the password that the caller knows.
	if status, body := r.redeem(t, r.issue(t), r.username, r.password); status != http.StatusOK {
		t.Fatalf("recovery: %d %s", status, body)
	}
}

func TestAdminRecovery(t *testing.T) {
	t.Parallel()
	password := store.NewID("test")
	s := prepareRegisterSite(t, password).copySite(t)
	a := s.open()
	r := &recoveryCheck{app: a, cfg: s.cfg, clk: s.clk, username: "admin", password: password}
	r.run(t)
	// An operator is a local account but no administrator.
	admin, err := store.GetUserByName(t.Context(), a.DB.SQL(), "admin")
	splitCheck(t, err)
	_, err = a.Auth.CreateUser(t.Context(), admin.ID, "operator", vault.SecretString(password), "operator")
	splitCheck(t, err)
	if status, body := r.redeem(t, r.issue(t), "operator", password); status != http.StatusBadRequest || !strings.HasSuffix(strings.TrimSpace(body), `administrators: admin"}`) {
		t.Fatalf("recovered an operator: %d %s", status, body)
	}
	splitCheck(t, a.Close())
}

// liveTokens counts the administrator's MCP tokens in the first and the added tenant.
func (r *recoveryCheck) liveTokens(t *testing.T) (live [2]int) {
	t.Helper()
	for i, cell := range r.app.splitCells {
		splitCheck(t, cell.DB.SQL().QueryRowContext(t.Context(), `SELECT count(*) FROM mcp_tokens WHERE revoked_ms IS NULL`).Scan(&live[i]))
	}
	return live
}

// endsTokens recovers the administrator while both tenants are open, while one
// of them fails and while one is not open. The last one keeps a token that only
// its next start can end.
func (r *recoveryCheck) endsTokens(t *testing.T) {
	t.Helper()
	ctx := t.Context()
	admin, err := store.GetUserByName(ctx, r.app.Platform.DB.SQL(), r.username)
	splitCheck(t, err)
	var tokens [2]string
	create := func(i int) {
		t.Helper()
		cell := r.app.splitCells[i]
		var err error
		_, tokens[i], err = mcp.Credentials{DB: cell.DB, Audit: cell.Audit, Clock: r.clk, Addresses: cell.Service.Addresses, Scopes: []string{"certificates:read"}}.Create(ctx, admin,
			mcp.TokenRequest{Name: "assistant", Scopes: []string{"certificates:read"}})
		splitCheck(t, err)
	}
	mint := func() {
		t.Helper()
		for _, cell := range r.app.splitCells {
			splitCheck(t, cell.DB.Tx(ctx, func(tx *sql.Tx) error { return store.PutTenantUser(ctx, tx, admin, "admin") }))
		}
		for i := range tokens {
			create(i)
		}
	}
	// refused tells for both tenants whether their token is turned away.
	refused := func(when string, want [2]bool) {
		t.Helper()
		for i, cell := range r.app.splitCells {
			identity, err := store.ActiveMCPToken(ctx, cell.DB.SQL(), sha256.Sum256([]byte(tokens[i])), r.clk.Now())
			if err == nil {
				err = r.app.Platform.Auth.RestrictMCPRead(ctx, string(cell.ID), cell.DB.SQL(), &identity)
			}
			if (err != nil) != want[i] {
				t.Fatalf("%s: tenant %d answered %v", when, i, err)
			}
		}
	}
	recovered := func(when string, want [2]int) {
		t.Helper()
		if status, body := r.redeem(t, r.issue(t), r.username, r.password); status != http.StatusOK {
			t.Fatalf("%s: %d %s", when, status, body)
		}
		if live := r.liveTokens(t); live != want {
			t.Fatalf("%s: live tokens %v, want %v", when, live, want)
		}
	}
	mint()
	refused("before the recovery", [2]bool{})
	recovered("both tenants are open", [2]int{})

	mint()
	first := r.app.splitCells[0].DB.SQL()
	_, err = first.ExecContext(ctx, `CREATE TRIGGER stop_here BEFORE UPDATE OF revoked_ms ON mcp_tokens BEGIN SELECT RAISE(ABORT,'stopped'); END`)
	splitCheck(t, err)
	r.clk.Advance(-time.Hour) // the order of the events counts, not the clock
	recovered("the first tenant fails", [2]int{1, 0})
	refused("the first tenant fails", [2]bool{true, true})
	mint()
	refused("created after the recovery", [2]bool{})
	_, err = first.ExecContext(ctx, `DROP TRIGGER stop_here`)
	splitCheck(t, err)
	recovered("the first tenant works again", [2]int{})

	// Another administrator creates a token after the recovery has committed and
	// before it reaches the tenants.
	mint()
	platform := r.app.Platform.DB
	recoveries := func() (n int) {
		splitCheck(t, platform.SQL().QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE action='user.recover'`).Scan(&n))
		return n
	}
	known, created := recoveries(), false
	platform.AfterCommit(func(ctx context.Context) {
		r.app.anchorFirstRow(ctx)
		if !created && recoveries() > known {
			created = true
			create(0)
		}
	})
	recovered("a new token meanwhile", [2]int{1, 0})
	platform.AfterCommit(r.app.anchorFirstRow)
	refused("a new token meanwhile", [2]bool{false, true})
	recovered("after the new token", [2]int{})

	mint()
	gate := &r.app.splitCells[1].admission
	if !gate.closeIdle() {
		t.Fatal("the added tenant is busy")
	}
	r.clk.Advance(-time.Hour)
	recovered("the added tenant is not open", [2]int{0, 1})
	gate.reopen()
	refused("the added tenant opens again", [2]bool{true, true})
	create(0)
	refused("one new token", [2]bool{false, true})
	r.clk.Advance(3 * time.Hour)
}

// The tenant service keeps its exact stop after a recovery: the command never
// touched a database, so nothing differs from the supervisor's record.
func TestAdminRecoveryTenants(t *testing.T) {
	t.Parallel()
	c := newCrashSite(t)
	a, err := c.open(t)
	splitCheck(t, err)
	r := &recoveryCheck{app: a, cfg: c.cfg, clk: c.site.clk, username: "admin", password: c.password}
	r.run(t)
	r.endsTokens(t)
	session, err := r.login(t, c.password)
	splitCheck(t, err)
	if !session.PlatformAdmin || len(session.TenantIDs) != 2 {
		t.Fatal("the recovered administrator lost access")
	}
	stop, err := c.storage().stop(t.Context(), a)
	splitCheck(t, err)
	c.launch.Previous = stop.digest()
	// An order that was not used before a stop does not disturb the start.
	code := r.issue(t)
	splitCheck(t, c.launch.CheckRestart(t.Context(), c.cfg, c.opt.Clock))
	r.app, err = c.open(t)
	splitCheck(t, err)
	defer r.app.release()
	if live := r.liveTokens(t); live != [2]int{1, 0} {
		t.Fatalf("tokens from before the recovery after a restart: %v", live)
	}
	if status, body := r.redeem(t, code, "admin", store.NewID("test")); status != http.StatusOK {
		t.Fatalf("recovery after a restart: %d %s", status, body)
	}
}
