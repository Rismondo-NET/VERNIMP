package app

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const ctlID = "cell-001"

// ctlSite is a running installation with two tenants whose changes a test
// drives step by step, without the background passes.
type ctlSite struct {
	t   *testing.T
	s   *site
	opt Options
	a   *App
}

func newCtlSite(t *testing.T) *ctlSite {
	t.Helper()
	s, opt := splitSite(t, 2)
	c := &ctlSite{t: t, s: s, opt: opt}
	c.start()
	t.Cleanup(func() { splitCheck(t, c.a.Close()) })
	return c
}

func (c *ctlSite) start() {
	c.t.Helper()
	a, err := New(c.t.Context(), c.s.cfg, c.opt)
	splitCheck(c.t, err)
	c.a = a
}

func (c *ctlSite) restart() {
	c.t.Helper()
	splitCheck(c.t, c.a.Close())
	c.start()
}

// change commits a platform change like the sign-in service does.
func (c *ctlSite) change(fn func(tx *sql.Tx) error) func() error {
	return func() error { return c.a.Platform.DB.Tx(c.t.Context(), fn) }
}

func (c *ctlSite) suspend() {
	c.t.Helper()
	splitCheck(c.t, c.a.suspendTenant(c.t.Context(), ctlID, c.change(func(tx *sql.Tx) error {
		return store.BeginTenantTransition(c.t.Context(), tx, store.TenantTransition{TenantID: ctlID, Kind: store.TenantSuspending, Actor: "user_1", Started: c.a.now()})
	})))
}

func (c *ctlSite) undo() error {
	return c.a.resumeTenant(c.t.Context(), ctlID, c.change(func(tx *sql.Tx) error {
		return store.EndTenantTransition(c.t.Context(), tx, ctlID, store.TenantSuspending)
	}))
}

func (c *ctlSite) reactivate() {
	c.t.Helper()
	restart, err := c.a.tenantTransition(c.t.Context(), ctlID, "suspended", "active", stateCommit(c.t.Context(), c.a, ctlID, "suspended", "active"))
	splitCheck(c.t, err)
	if restart {
		c.t.Fatal("a reactivation asks for a restart")
	}
}

// delete asks for the deletion, due after wait.
func (c *ctlSite) delete(wait time.Duration) {
	c.t.Helper()
	splitCheck(c.t, c.change(func(tx *sql.Tx) error {
		return errors.Join(store.ChangeTenantState(c.t.Context(), tx, ctlID, "suspended", "deleting", c.a.now()),
			store.BeginTenantTransition(c.t.Context(), tx, store.TenantTransition{TenantID: ctlID, Kind: store.TenantDeleting, Actor: "user_1", Started: c.a.now(), Due: c.a.now().Add(wait)}))
	})())
}

func (c *ctlSite) pass(n int) {
	for range n {
		c.a.TenantsPass(c.t.Context())
	}
}

// wait lets time pass as in a running service: evenly, with passes in between.
func (c *ctlSite) wait(d time.Duration) {
	for c.pass(1); d > 0; c.pass(1) {
		step := min(d, clockDoubt)
		c.s.clk.Advance(step)
		d -= step
	}
}

func (c *ctlSite) child() *App { return c.a.child(withID(ctlID)) }

func (c *ctlSite) row() store.Tenant {
	c.t.Helper()
	row, err := store.GetTenant(c.t.Context(), c.a.Platform.DB.SQL(), ctlID)
	splitCheck(c.t, err)
	return row
}

func (c *ctlSite) want(state string, open bool) {
	c.t.Helper()
	row, child := c.row(), c.child()
	serving := child != nil && child.Available() && c.a.API.SessionCell(c.t.Context(), ctlID) != nil
	if row.State != state || serving != open {
		c.t.Fatalf("the tenant is %s, open %t; want %s, open %t", row.State, serving, state, open)
	}
	if c.a.API.SessionCell(c.t.Context(), "cell-000") == nil {
		c.t.Fatal("the other tenant was affected")
	}
}

func (c *ctlSite) folder() string {
	return filepath.Join(filepath.Dir(c.a.splitBase), "tenants", ctlID)
}

func (c *ctlSite) alert(condition string) string {
	c.t.Helper()
	alerts, err := store.ListAlertsByState(c.t.Context(), c.a.Platform.DB.SQL(), "open")
	splitCheck(c.t, err)
	for _, v := range alerts {
		if v.ObjectID == ctlID && v.Condition == condition {
			return v.Message
		}
	}
	return ""
}

func (c *ctlSite) event(action string) (n int) {
	c.t.Helper()
	splitCheck(c.t, c.a.Platform.DB.SQL().QueryRowContext(c.t.Context(), `SELECT count(*) FROM audit_log WHERE action=? AND object_id=?`, action, ctlID).Scan(&n))
	return n
}

// The whole way without a restart: suspended, closed, in service again.
func TestTenantSuspendsAndReturnsWithoutARestart(t *testing.T) {
	t.Parallel()
	c := newCtlSite(t)
	before := c.child()
	c.suspend()
	c.want("active", false) // refused from the first moment on
	if before.enterBackground(t.Context()) {
		t.Fatal("a tenant that is being suspended started background work")
	}
	c.pass(2)
	c.want("suspended", false)
	if c.child() != nil || before.DB.SQL().Ping() == nil {
		t.Fatal("the database of a suspended tenant is still open")
	}
	if _, ok := before.useDB(); ok {
		t.Fatal("a closed database was handed out")
	}
	c.reactivate()
	c.want("active", false)
	c.pass(1)
	c.want("active", true)
	if c.child() == before {
		t.Fatal("the closed tenant came back as it was")
	}
	if c.event("tenant.suspended") != 1 {
		t.Fatal("the suspension is not in the platform history")
	}
	// The tenant's own history repeats both ends once it is open.
	c.suspend()
	c.pass(2)
	c.want("suspended", false)
}

func TestTenantSuspensionUndo(t *testing.T) {
	t.Parallel()
	c := newCtlSite(t)
	b := c.child()
	c.suspend()
	splitCheck(t, c.undo())
	c.want("active", true)
	c.pass(2)
	if c.child() != b {
		t.Fatal("an undone suspension closed the tenant")
	}
	if err := c.undo(); err == nil {
		t.Fatal("took back a suspension that does not exist")
	}
	c.suspend()
	c.pass(1)
	if err := c.undo(); err == nil {
		t.Fatal("took back a suspension that was over")
	}
	c.want("suspended", false)
}

// remoteJob asks another system for something and does not hear the answer.
type remoteJob struct {
	started     chan struct{}
	sent, asked *int
}

func (j remoteJob) Steps(engine.Job) []engine.Step {
	return []engine.Step{{Name: "write", Do: func(ctx context.Context, _ engine.Job) error {
		*j.sent++
		close(j.started)
		<-ctx.Done()
		return ctx.Err()
	}, Reconcile: func(context.Context, engine.Job) (bool, error) {
		*j.asked++
		return true, nil
	}}}
}

func (remoteJob) Gate(context.Context, engine.Job, string) error                    { return nil }
func (remoteJob) Rejected(context.Context, engine.Job, string, *remote.Error) error { return nil }
func (remoteJob) Finished(context.Context, engine.Job, string, error) error         { return nil }
func (remoteJob) Retrying(context.Context, *sql.Tx, engine.Job) ([]string, error)   { return nil, nil }

// Running work gets its time. Then it ends, and what it asked for stays
// unknown until the tenant is back: it is read back, not repeated.
func TestTenantSuspensionEndsRunningWork(t *testing.T) {
	t.Parallel()
	c := newCtlSite(t)
	b := c.child()
	sent, asked := 0, 0
	job := remoteJob{started: make(chan struct{}), sent: &sent, asked: &asked}
	b.Engine.Register("remote", job)
	_, _, err := b.Engine.Submit(t.Context(), engine.JobSpec{Kind: "remote", IdempotencyKey: "one"})
	splitCheck(t, err)
	work, end := context.WithCancel(t.Context())
	defer end()
	b.endWork.Store(&end)
	n, err := b.Engine.Tick(work)
	splitCheck(t, err)
	if n != 1 {
		t.Fatal("fixture: the job did not start")
	}
	<-job.started
	c.suspend()
	c.pass(3)
	c.want("active", false)
	status, err := c.a.tenantOverview(t.Context())
	splitCheck(t, err)
	if v := status[ctlID]; v.Jobs != 1 || v.Change.Kind != store.TenantSuspending || !v.WorkEnds.Equal(v.Change.Started.Add(suspendLimit)) {
		t.Fatalf("the progress does not name the running job: %+v", v)
	}
	c.s.clk.Advance(suspendLimit)
	c.pass(1)
	eventually(t, "the end of the job", func() bool { return b.Engine.Running() == 0 })
	c.pass(2)
	c.want("suspended", false)
	contents, err := c.a.tenantContents(t.Context(), ctlID)
	splitCheck(t, err)
	if contents.Work.Unconfirmed != 1 || contents.Work.Waiting != 0 {
		t.Fatalf("the unknown outcome was lost: %+v", contents.Work)
	}
	c.reactivate()
	c.pass(1)
	c.want("active", true)
	b = c.child()
	b.Engine.Register("remote", remoteJob{started: make(chan struct{}), sent: &sent, asked: &asked})
	c.s.clk.Advance(time.Hour)
	eventually(t, "the read-back", func() bool {
		_, err := b.Engine.Tick(t.Context())
		splitCheck(t, err)
		b.Engine.Wait()
		var state string
		splitCheck(t, b.DB.SQL().QueryRowContext(t.Context(), `SELECT state FROM jobs WHERE kind='remote'`).Scan(&state))
		c.s.clk.Advance(time.Hour)
		return state == "succeeded"
	})
	if sent != 1 || asked == 0 {
		t.Fatalf("sent %d times, read back %d times", sent, asked)
	}
}

// A suspension taken back after its work was ended opens the tenant anew.
func TestTenantSuspensionUndoAfterCut(t *testing.T) {
	t.Parallel()
	c := newCtlSite(t)
	b := c.child()
	entered, release := make(chan struct{}), make(chan struct{})
	served := make(chan struct{})
	h := c.a.splitRequest(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if c.a.API.SessionCell(r.Context(), ctlID) == nil {
			t.Error("fixture: the request found no tenant")
		}
		close(entered)
		<-r.Context().Done() // ended by the suspension
		<-release
	}))
	go func() {
		defer close(served)
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil).WithContext(t.Context()))
	}()
	<-entered
	c.suspend()
	c.s.clk.Advance(suspendLimit)
	c.pass(1)
	if !b.retired.Load() {
		t.Fatal("the running request was not ended")
	}
	splitCheck(t, c.undo())
	c.want("active", false)
	close(release)
	<-served
	c.pass(2)
	c.want("active", true)
	if c.child() == b {
		t.Fatal("a tenant whose work was ended went on as before")
	}
}

// A stop at any point of a suspension or deletion goes on after the start.
func TestTenantChangesContinueAfterAStart(t *testing.T) {
	t.Parallel()
	c := newCtlSite(t)
	c.suspend()
	c.restart()
	if c.child() != nil {
		t.Fatal("a tenant that is being suspended was opened by a start")
	}
	c.pass(1)
	c.want("suspended", false)
	c.restart()
	c.want("suspended", false)
	c.delete(time.Hour)
	c.restart()
	c.pass(1)
	c.want("deleting", false)
	if _, err := os.Stat(c.folder()); err != nil {
		t.Fatal("the files went before the wait was over")
	}
	// The registry entry is gone, the files are not.
	c.s.clk.Advance(time.Hour)
	splitCheck(t, c.a.Auth.FinishTenantDeletion(t.Context(), ctlID))
	c.restart()
	c.pass(1)
	if _, err := os.Stat(c.folder()); !errors.Is(err, os.ErrNotExist) || c.row().State != "deleted" || c.event("tenant.deleted") != 1 {
		t.Fatal("the deletion did not go on after the start")
	}
	c.restart()
	c.pass(1)
	if c.event("tenant.deleted") != 1 || c.alert(cause.TenantFilesRemain) != "" {
		t.Fatal("a finished deletion was repeated")
	}
}

func TestTenantDeletionWaits(t *testing.T) {
	t.Parallel()
	c := newCtlSite(t)
	ctx, q := t.Context(), c.a.Platform.DB.SQL()
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := c.a.Platform.DB.SQL().ExecContext(ctx, query, args...)
		splitCheck(t, err)
	}
	exec(`INSERT INTO tenant_networks(tenant_id,environment,purpose,prefix,created_ms) VALUES(?,'lab','device','192.0.2.0/24',1)`, ctlID)
	exec(`INSERT INTO device_claims(identity_mac,tenant_id,created_ms) VALUES(randomblob(32),?,1)`, ctlID)
	c.suspend()
	c.pass(2)
	c.delete(24 * time.Hour)
	c.wait(24*time.Hour - time.Second)
	c.want("deleting", false)
	// Taken back in the last second.
	splitCheck(t, c.change(func(tx *sql.Tx) error {
		return errors.Join(store.EndTenantTransition(ctx, tx, ctlID, store.TenantDeleting), store.ChangeTenantState(ctx, tx, ctlID, "deleting", "suspended", c.a.now()))
	})())
	c.s.clk.Advance(48 * time.Hour)
	c.pass(2)
	c.reactivate()
	c.pass(1)
	c.want("active", true)

	c.suspend()
	c.pass(2)
	c.delete(24 * time.Hour)
	neighbour := filepath.Join(filepath.Dir(c.folder()), "cell-002")
	splitCheck(t, os.MkdirAll(neighbour, 0700))
	c.wait(24 * time.Hour)
	if c.row().State != "deleted" {
		t.Fatal("the deletion did not run when it was due")
	}
	if _, err := os.Stat(c.folder()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the files of a deleted tenant are still there")
	}
	if _, err := os.Stat(neighbour); err != nil {
		t.Fatal("the deletion reached a neighbour")
	}
	var keys, networks, claims int
	splitCheck(t, q.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM tenant_keys WHERE tenant_id=?1),(SELECT count(*) FROM tenant_networks WHERE tenant_id=?1),
		(SELECT count(*) FROM device_claims WHERE tenant_id=?1)`, ctlID).Scan(&keys, &networks, &claims))
	if keys != 0 || networks != 0 || claims != 1 {
		t.Fatalf("%d keys, %d networks, %d device claims", keys, networks, claims)
	}
}

func makeLink(t *testing.T, target, link string) {
	t.Helper()
	if runtime.GOOS != "windows" {
		splitCheck(t, os.Symlink(target, link))
		return
	}
	// A junction needs no privilege.
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("cannot create a junction: %s", out)
	}
}

// Nothing outside the tenant's own folder is ever deleted. A link in it stops
// the whole removal, a person is told, and it goes on once the link is gone.
func TestTenantFilesRefuseLinks(t *testing.T) {
	t.Parallel()
	c := newCtlSite(t)
	outside := t.TempDir()
	kept := filepath.Join(outside, "kept.txt")
	splitCheck(t, os.WriteFile(kept, []byte("x"), 0600))
	c.suspend()
	c.pass(2)
	c.delete(time.Hour)
	c.s.clk.Advance(time.Hour)
	link := filepath.Join(c.folder(), "elsewhere")
	makeLink(t, outside, link)
	c.pass(1)
	if c.row().State != "deleted" {
		t.Fatal("the key was not erased")
	}
	if c.alert(cause.TenantFilesRemain) == "" {
		t.Fatal("nobody is told that files remain")
	}
	if _, err := os.Stat(filepath.Join(c.folder(), "1", "cell.db")); err != nil {
		t.Fatal("a refused removal deleted a part")
	}
	splitCheck(t, os.Remove(link))
	c.pass(1) // waits for its next try
	if c.alert(cause.TenantFilesRemain) == "" {
		t.Fatal("tried again at once")
	}
	c.s.clk.Advance(tenantRetryEvery)
	c.pass(1)
	if _, err := os.Stat(c.folder()); !errors.Is(err, os.ErrNotExist) || c.alert(cause.TenantFilesRemain) != "" {
		t.Fatal("the removal did not go on")
	}
	if _, err := os.Stat(kept); err != nil {
		t.Fatal("a file outside the tenant's folder was deleted")
	}

	for _, id := range []string{"", ".", "..", "../x", "a/b", `a\b`} {
		if err := removeTenantFolder(outside, id); !errors.Is(err, tenancy.ErrUnavailable) {
			t.Fatalf("accepted the ID %q", id)
		}
	}
	// The folder itself, or its parent, is a link.
	data := t.TempDir()
	splitCheck(t, os.Mkdir(filepath.Join(data, "tenants"), 0700))
	makeLink(t, outside, filepath.Join(data, "tenants", ctlID))
	if err := removeTenantFolder(data, ctlID); !errors.Is(err, errForeignEntry) {
		t.Fatalf("a linked folder: %v", err)
	}
	parent := t.TempDir()
	makeLink(t, outside, filepath.Join(parent, "tenants"))
	if err := removeTenantFolder(parent, ctlID); err == nil {
		t.Fatal("a linked parent was accepted")
	}
	if _, err := os.Stat(kept); err != nil {
		t.Fatal("a file outside the tenant's folder was deleted")
	}
}

// An entry that becomes a link between the look and the removal does not lead
// to the files of a neighbour.
func TestTenantFilesSwappedForANeighbour(t *testing.T) {
	t.Parallel()
	data := t.TempDir()
	tenants := filepath.Join(data, "tenants")
	for _, id := range []string{"gone", "neighbour"} {
		splitCheck(t, os.MkdirAll(filepath.Join(tenants, id, "1"), 0700))
		splitCheck(t, os.WriteFile(filepath.Join(tenants, id, "1", "cell.db"), []byte(id), 0600))
	}
	folder, err := inspectTenantFolder(data, "gone")
	splitCheck(t, err)
	defer folder.tenants.Close()
	entry := filepath.Join(tenants, "gone", "1")
	splitCheck(t, os.RemoveAll(entry))
	if err := os.Symlink(filepath.Join("..", "neighbour", "1"), entry); err != nil {
		makeLink(t, filepath.Join(tenants, "neighbour", "1"), entry) // Windows without the right to make symbolic links
	}
	removed := folder.remove()
	if raw, err := os.ReadFile(filepath.Join(tenants, "neighbour", "1", "cell.db")); err != nil || string(raw) != "neighbour" {
		t.Fatal("a file of another tenant was deleted")
	}
	if removed == nil {
		t.Fatal("the swapped entry was not noticed")
	}
}

// The list counts in an open tenant and in the files of a closed one, so a
// reactivation can say what has expired meanwhile. What cannot be read is
// unknown, not zero.
func TestTenantOverviewOfClosedTenant(t *testing.T) {
	t.Parallel()
	c := newCtlSite(t)
	ctx := t.Context()
	look := func() httpapi.TenantStatus {
		t.Helper()
		status, err := c.a.tenantOverview(ctx)
		splitCheck(t, err)
		return status[ctlID]
	}
	now := c.a.now()
	_, err := c.child().DB.SQL().ExecContext(ctx, `INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms) VALUES('ca','ca','https://ca.example.test','lab',?1);
		INSERT INTO certificates(id,name,names,ca_profile_id,key_policy,environment,created_ms) VALUES('crt_1','one','["one.example.test"]','ca','{}','lab',?1);
		INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms) VALUES('ver_1','crt_1','ord','','','','',?1,?2,'',?1)`, store.Ms(now), store.Ms(now.Add(48*time.Hour)))
	splitCheck(t, err)
	if v := look(); !v.Open || v.Database <= 0 || v.Certificates == nil || v.Certificates.Count != 1 || v.Certificates.Expired != 0 {
		t.Fatalf("open: %+v", v)
	}
	c.suspend()
	c.pass(2)
	c.s.clk.Advance(72 * time.Hour)
	if v := look(); v.Open || v.Database <= 0 || v.Certificates == nil || v.Certificates.Count != 1 || v.Certificates.Expired != 1 {
		t.Fatalf("closed: %+v", v)
	}
	path, err := c.a.tenantPath(c.row())
	splitCheck(t, err)
	splitCheck(t, os.WriteFile(path+"-wal", []byte("x"), 0600)) // files that are still in use
	if v := look(); v.Certificates != nil {
		t.Fatalf("unreadable: %+v", v.Certificates)
	}
	splitCheck(t, os.Remove(path+"-wal"))
}

// Where the service keeps a record of every database for a clean stop, a
// tenant still comes and goes at runtime, and each kind of stop still works.
func TestSupervisedTenantComesAndGoes(t *testing.T) {
	ctx := t.Context()
	c := newCrashSite(t)
	var cookie authn.Session
	begin := func(a *App) {
		t.Helper()
		secret := vault.SecretString(c.password)
		defer secret.Zero()
		session, err := a.Auth.Login(ctx, "admin", secret, splitLoginSource)
		splitCheck(t, err)
		if session.ActiveTenantID != c.original {
			session, err = a.Auth.SwitchTenant(ctx, session.Token, c.added, c.original)
			splitCheck(t, err)
		}
		cookie = session
	}
	state := func(a *App) string {
		t.Helper()
		row, err := store.GetTenant(ctx, a.Platform.DB.SQL(), c.added)
		splitCheck(t, err)
		return row.State
	}
	suspend := func(a *App) {
		t.Helper()
		splitCheck(t, a.Auth.BeginTenantSuspension(ctx, cookie.Token, c.original, c.added, a.suspendTenant))
	}
	resume := func(a *App) {
		t.Helper()
		restart, err := a.Auth.ReactivateTenant(ctx, cookie.Token, c.original, c.added, a.tenantTransition)
		splitCheck(t, err)
		if restart {
			t.Fatal("a reactivation asks for a restart")
		}
	}
	stop := func(a *App) {
		t.Helper()
		splitCheck(t, a.Auth.Logout(ctx, cookie.Token, cookie.User.ID))
		splitCheck(t, a.Audit.Flush(ctx, true))
		at, err := c.storage().stop(ctx, a)
		splitCheck(t, err)
		c.launch.First, c.launch.Previous = "", at.digest()
	}

	// Closed and opened again in one run, then a clean stop.
	a, err := c.open(t)
	splitCheck(t, err)
	begin(a)
	suspend(a)
	a.TenantsPass(ctx)
	a.TenantsPass(ctx)
	c.running(t, a, c.original)
	resume(a)
	a.TenantsPass(ctx)
	c.running(t, a, c.original, c.added)
	stop(a)

	// Stopped cleanly while suspended.
	a, err = c.open(t)
	splitCheck(t, err)
	c.running(t, a, c.original, c.added)
	begin(a)
	suspend(a)
	a.TenantsPass(ctx)
	a.TenantsPass(ctx)
	stop(a)
	a, err = c.open(t)
	splitCheck(t, err)
	c.running(t, a, c.original)
	begin(a)
	resume(a)
	a.TenantsPass(ctx)
	c.running(t, a, c.original, c.added)
	stop(a)

	// Ended by a crash at every point of a suspension, a reactivation and a
	// deletion. The recovery opens what the registry says and the change
	// goes on.
	saved, launch := c.save(t), c.launch
	for _, at := range []string{"fenced", "suspended", "closed", "reactivated", "reopened", "deleting", "erased", "gone"} {
		t.Run(at, func(t *testing.T) {
			c.launch = launch
			c.restore(t, saved)
			steps := func(a *App) {
				begin(a)
				suspend(a)
				if at == "fenced" {
					return
				}
				a.TenantsPass(ctx)
				if at == "suspended" {
					return
				}
				a.TenantsPass(ctx)
				if at == "closed" {
					return
				}
				if at == "reactivated" || at == "reopened" {
					resume(a)
					if at == "reopened" {
						a.TenantsPass(ctx)
						c.running(t, a, c.original, c.added)
					}
					return
				}
				now := a.now()
				splitCheck(t, a.Platform.DB.Tx(ctx, func(tx *sql.Tx) error {
					return errors.Join(store.ChangeTenantState(ctx, tx, c.added, "suspended", "deleting", now),
						store.BeginTenantTransition(ctx, tx, store.TenantTransition{TenantID: c.added, Kind: store.TenantDeleting, Actor: cookie.User.ID, Started: now, Due: now.Add(time.Hour)}))
				}))
				if at == "deleting" {
					return
				}
				c.site.clk.Advance(time.Hour)
				if at == "erased" {
					splitCheck(t, a.Auth.FinishTenantDeletion(ctx, c.added))
					return
				}
				a.TenantsPass(ctx)
			}
			c.interrupt(t, steps)
			_, err := c.recover(t)
			splitCheck(t, err)
			a, err := c.open(t)
			splitCheck(t, err)
			defer func() { splitCheck(t, a.release()) }()
			a.TenantsPass(ctx)
			a.TenantsPass(ctx)
			folder := filepath.Join(filepath.Dir(a.splitBase), "tenants", c.added)
			_, err = os.Stat(folder)
			got, want := state(a), "suspended"
			switch at {
			case "reactivated", "reopened":
				want = "active"
			case "deleting":
				want = "deleting"
			case "erased", "gone":
				want = "deleted"
			}
			if got != want || (want == "deleted") != errors.Is(err, os.ErrNotExist) {
				t.Fatalf("the tenant is %s, want %s; its folder: %v", got, want, err)
			}
			if want == "active" {
				c.running(t, a, c.original, c.added)
			} else {
				c.running(t, a, c.original)
			}
		})
	}
}

// A new tenant opens while the service runs, and the next clean stop knows it.
func TestSupervisedNewTenantOpens(t *testing.T) {
	ctx := t.Context()
	c := convertCrashSite(t)
	a, err := c.open(t)
	splitCheck(t, err)
	c.original = string(a.cells()[0].ID)
	c.added = checkMigratedAdmin(t, a, c.password, c.original)
	c.running(t, a, c.original)
	// The first try fails after the tenant's lock was taken.
	open := a.tenants.open
	a.tenants.open = func(context.Context, store.Tenant) (*App, error) { return nil, errors.New("test failure") }
	a.TenantsPass(ctx)
	c.running(t, a, c.original)
	a.tenants.open = open
	c.site.clk.Advance(tenantRetryEvery)
	a.TenantsPass(ctx)
	c.running(t, a, c.original, c.added)
	appendEvent(t, a.child(withID(c.added)))
	stop, err := c.storage().stop(ctx, a)
	splitCheck(t, err)
	c.launch.First, c.launch.Previous = "", stop.digest()
	a, err = c.open(t)
	splitCheck(t, err)
	c.running(t, a, c.original, c.added)
	splitCheck(t, a.release())
}
