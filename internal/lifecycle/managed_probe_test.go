package lifecycle

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/tlsprobe"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// quietSystem counts who connects and presents no certificate. While held is
// set it does not end a connection.
type quietSystem struct {
	mu        sync.Mutex
	held      chan struct{}
	accepted  chan struct{}
	open      int
	most, all int
	endpoint  store.Endpoint
}

func newQuietSystem(t *testing.T, held chan struct{}) *quietSystem {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	q := &quietSystem{held: held, accepted: make(chan struct{}, 1000), endpoint: store.Endpoint{Host: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port, SNI: initDC}}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			q.mu.Lock()
			q.all++
			q.open++
			q.most = max(q.most, q.open)
			q.mu.Unlock()
			q.accepted <- struct{}{}
			go func() {
				if q.held != nil {
					<-q.held
				}
				q.mu.Lock()
				q.open--
				q.mu.Unlock()
				conn.Close()
			}()
		}
	}()
	return q
}

func (q *quietSystem) counts() (all, most int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.all, q.most
}

var loopbackList = netguard.AddressList{Prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}

// probeFixture has a deployer that really connects, and a first delivery of the
// binding that failed.
func probeFixture(t *testing.T, endpoint store.Endpoint, planned bool) *initFixture {
	t.Helper()
	f := newInitFixture(t)
	f.s.Adapters = adapters.NewRegistry(expiryAdapter{})
	f.s.Environments = authz.Environments{LoopbackForTests: true, LabDevices: loopbackList}
	f.s.Deployer = &deploy.Deployer{DB: f.db, Clock: f.clk, Audit: f.s.Audit, Adapters: f.s.Adapters, Guard: f.s.Guard,
		Environments: f.s.Environments, Prober: &tlsprobe.Prober{Now: f.clk.Now, Timeout: 30 * time.Second}}
	f.must(store.SetBindingEndpoints(t.Context(), f.db.SQL(), "bind", []store.Endpoint{endpoint}))
	expiryDeployment(f, "failed", "ver_new", deploy.StateFailed)
	if planned {
		expiryPlan(f, "failed", []store.Endpoint{endpoint})
	}
	return f
}

func observationCount(f *initFixture) (n int) {
	f.t.Helper()
	f.must(f.db.SQL().QueryRowContext(f.t.Context(), "SELECT count(*) FROM observations").Scan(&n))
	return n
}

func TestFiveHundredBindingsAreNotCheckedAtOnce(t *testing.T) {
	system := newQuietSystem(t, nil)
	f := probeFixture(t, system.endpoint, true)
	ctx, q := t.Context(), f.db.SQL()
	for i := 1; i < 500; i++ {
		id := fmt.Sprintf("%03d", i)
		f.must(store.CreateConnectionProfile(ctx, q, store.ConnectionProfile{ID: "conn" + id, Name: "device " + id, Adapter: "inittest",
			Host: "device" + id + ".example.test", Port: 443, Environment: store.EnvLab, Created: f.clk.Now()}))
		f.must(store.CreateConsumer(ctx, q, store.Consumer{ID: "cons" + id, Name: "Device " + id, Adapter: "inittest", ConnectionProfileID: "conn" + id, Environment: store.EnvLab, Created: f.clk.Now()}))
		f.must(store.CreateBinding(ctx, q, store.Binding{ID: "bind" + id, ConsumerID: "cons" + id, ConnectionProfileID: "conn" + id, CertificateID: "cert", Kind: "ldaps",
			Endpoints: []store.Endpoint{system.endpoint}, Created: f.clk.Now()}))
		f.must(store.CreateDeployment(ctx, q, store.Deployment{ID: "dep" + id, VersionID: "ver_new", ConsumerID: "cons" + id, CertificateID: "cert",
			State: []string{deploy.StateFailed, deploy.StateSucceeded, deploy.StateRolledBack}[i%3], Created: f.clk.Now(), Updated: f.clk.Now()}))
	}
	// The server was down for a week, so everything is due.
	f.clk.Advance(7 * 24 * time.Hour)
	f.must(f.s.scheduleManagedProbes(ctx))
	if n := observationCount(f); n != managedBatch {
		t.Fatalf("%d checks in the first pass", n)
	}
	f.must(f.s.scheduleManagedProbes(ctx))
	if n := observationCount(f); n != managedBatch {
		t.Fatalf("%d checks in the same minute", n)
	}
	for range 500/managedBatch - 1 {
		f.clk.Advance(time.Minute)
		f.must(f.s.scheduleManagedProbes(ctx))
	}
	var bindings int
	f.must(q.QueryRowContext(ctx, "SELECT count(DISTINCT binding_id) FROM observations").Scan(&bindings))
	if bindings != 500 {
		t.Fatalf("%d of 500 bindings were checked in %d minutes", bindings, 500/managedBatch)
	}
	if all, most := system.counts(); all != 500 || most > managedBatch {
		t.Fatalf("%d connections, %d at the same time", all, most)
	}
}

func TestASlowSystemOfOneTenantDoesNotDelayAnother(t *testing.T) {
	held := make(chan struct{})
	slow, quick := newQuietSystem(t, held), newQuietSystem(t, nil)
	alpha, beta := probeFixture(t, slow.endpoint, true), probeFixture(t, quick.endpoint, true)
	alpha.clk.Advance(time.Hour)
	beta.clk.Advance(time.Hour)
	done := make(chan error, 1)
	go func() { done <- alpha.s.scheduleManagedProbes(t.Context()) }()
	select {
	case <-slow.accepted:
	case err := <-done:
		t.Fatalf("the slow system was not asked: %v", err)
	}
	beta.must(beta.s.scheduleManagedProbes(t.Context()))
	if n := observationCount(beta); n != 1 {
		t.Fatalf("%d checks while the other tenant waits", n)
	}
	select {
	case <-done:
		t.Fatal("the slow check had ended already")
	default:
	}
	if n := observationCount(alpha); n != 0 {
		t.Fatalf("%d results of a check that has not ended", n)
	}
	close(held)
	alpha.must(<-done)
	if n := observationCount(alpha); n != 1 {
		t.Fatalf("%d results of the slow check", n)
	}
}

func TestAnEmptyNetworkListMeansNoChecks(t *testing.T) {
	system := newQuietSystem(t, nil)
	f := probeFixture(t, system.endpoint, true)
	f.s.Deployer.Environments.LabDevices = netguard.AddressList{}
	f.clk.Advance(48 * time.Hour)
	f.must(f.s.scheduleManagedProbes(t.Context()))
	if all, _ := system.counts(); all != 0 || observationCount(f) != 0 {
		t.Fatal("checked without an allowed network")
	}
	f.s.Deployer.Environments.LabDevices = loopbackList
	f.clk.Advance(time.Minute)
	f.must(f.s.scheduleManagedProbes(t.Context()))
	if all, _ := system.counts(); all != 1 || observationCount(f) != 1 {
		seen, _ := store.ListObservations(t.Context(), f.db.SQL(), "failed")
		t.Fatalf("not checked after the network was allowed again: %+v", seen)
	}
}

func TestADeliveryWithoutAPlanIsCheckedToo(t *testing.T) {
	system := newQuietSystem(t, nil)
	f := probeFixture(t, system.endpoint, false)
	before, err := store.GetDeployment(t.Context(), f.db.SQL(), "failed")
	f.must(err)
	f.clk.Advance(10 * time.Minute)
	f.must(f.s.scheduleManagedProbes(t.Context()))
	seen, err := store.ListObservations(t.Context(), f.db.SQL(), "failed")
	f.must(err)
	if len(seen) != 1 || seen[0].Error == "" || seen[0].BindingID != "bind" {
		t.Fatalf("checks: %+v", seen)
	}
	places, err := store.ListDeploymentBindings(t.Context(), f.db.SQL(), "failed")
	f.must(err)
	after, err := store.GetDeployment(t.Context(), f.db.SQL(), "failed")
	f.must(err)
	if len(places) != 0 || after.State != before.State || after.Stage != before.Stage || !after.Updated.Equal(before.Updated) {
		t.Fatalf("the check changed the delivery: %+v %+v", after, places)
	}
	// A check that did answer makes the address current, although no plan names it.
	f.must(f.s.localExpiry(t.Context(), false))
	expiryAlert(f, liveStale+"bind", true)
	f.clk.Advance(time.Minute)
	expirySeen(f, "failed", "answer", system.endpoint, f.clk.Now().Add(40*24*time.Hour))
	f.must(f.s.localExpiry(t.Context(), false))
	expiryAlert(f, liveStale+"bind", false)
}

// An agent that does not answer keeps a job waiting for as long as it is gone.
func TestAWaitingJobDefersChecksButDoesNotEndThem(t *testing.T) {
	system := newQuietSystem(t, nil)
	f := probeFixture(t, system.endpoint, true)
	conn, err := store.GetConnectionProfile(t.Context(), f.db.SQL(), "conn")
	f.must(err)
	// However long the check is overdue, a job that has just come goes first.
	f.clk.Advance(48 * time.Hour)
	f.exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,lock_key,state,params,next_run_ms,created_ms,updated_ms)
		VALUES('waiting','deploy','waiting','deployment','failed',?,'queued','{}',0,?,0)`, deploy.LockKey(conn), store.Ms(f.clk.Now()))
	f.exec("UPDATE deployments SET state='running'")
	f.clk.Advance(time.Hour)
	f.must(f.s.scheduleManagedProbes(t.Context()))
	if n := observationCount(f); n != 0 {
		t.Fatal("the check went ahead of the job")
	}
	f.clk.Advance(6 * time.Hour)
	f.must(f.s.scheduleManagedProbes(t.Context()))
	if n := observationCount(f); n != 1 {
		t.Fatal("a job that waits for hours ended the checks")
	}
	release, ok := f.s.Engine.TryReadLock(deploy.LockKey(conn))
	if !ok {
		t.Fatal("the device lock was kept")
	}
	defer release()
	f.clk.Advance(24 * time.Hour)
	f.must(f.s.scheduleManagedProbes(t.Context()))
	if n := observationCount(f); n != 1 {
		t.Fatal("checked while a job runs on the device")
	}
}

func TestUnprovedChecksWaitLongerEachTime(t *testing.T) {
	changed := time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)
	var checked time.Time
	wait := time.Duration(0)
	for i := range 20 {
		due := unprovedDue("bind", changed, checked)
		next := due.Sub(later(changed, checked))
		if next < managedFirst || next < wait || next >= managedHealthy {
			t.Fatalf("wait %d is %s after %s", i, next, wait)
		}
		checked, wait = due, next
	}
	if wait < managedLongest {
		t.Fatalf("the longest wait is %s", wait)
	}
	if unprovedDue("bind", changed, time.Time{}).Equal(unprovedDue("other", changed, time.Time{})) {
		t.Fatal("two bindings of one failure are due at the same time")
	}
	if again := unprovedDue("bind", checked.Add(time.Hour), checked); again.Sub(checked.Add(time.Hour)) >= 2*managedFirst {
		t.Fatal("a new failure waits as long as the old one")
	}
}

// Checks that fail before they record anything are due again in every pass.
func TestABrokenConnectionDoesNotStopTheChecksOfOthers(t *testing.T) {
	system := newQuietSystem(t, nil)
	f := probeFixture(t, system.endpoint, true)
	ctx, q := t.Context(), f.db.SQL()
	f.clk.Advance(time.Hour)
	for i := range managedBatch + 2 {
		id := fmt.Sprint(i)
		f.must(store.CreateConnectionProfile(ctx, q, store.ConnectionProfile{ID: "conn" + id, Name: "device " + id, Adapter: "inittest",
			Host: "device" + id + ".example.test", Port: 443, Environment: store.EnvLab, Created: f.clk.Now()}))
		f.must(store.CreateConsumer(ctx, q, store.Consumer{ID: "cons" + id, Name: "Device " + id, Adapter: "inittest", ConnectionProfileID: "conn" + id, Environment: store.EnvLab, Created: f.clk.Now()}))
		f.must(store.CreateBinding(ctx, q, store.Binding{ID: "bind" + id, ConsumerID: "cons" + id, ConnectionProfileID: "conn" + id, CertificateID: "cert", Kind: "ldaps",
			Endpoints: []store.Endpoint{system.endpoint}, Created: f.clk.Now()}))
		f.must(store.CreateDeployment(ctx, q, store.Deployment{ID: "dep" + id, VersionID: "ver_new", ConsumerID: "cons" + id, CertificateID: "cert",
			State: deploy.StateFailed, Created: f.clk.Now(), Updated: f.clk.Now()}))
	}
	breaks := func(where string) {
		f.exec("UPDATE connection_profiles SET port=CASE WHEN " + where + " THEN 'broken' ELSE 443 END")
	}

	// One that is due first and fails takes one place of its pass.
	breaks("id='conn'")
	f.clk.Advance(time.Hour)
	if err := f.s.scheduleManagedProbes(ctx); err == nil || !strings.Contains(err.Error(), "binding bind:") {
		t.Fatalf("the failure is not told: %v", err)
	}
	if n := observationCount(f); n != managedBatch-1 {
		t.Fatalf("%d checks beside a broken connection", n)
	}

	// More of them than one pass has places: the others still get their turn.
	breaks("id NOT IN ('conn0','conn1')")
	f.exec("DELETE FROM observations")
	f.s.approvalSchedule.probed = nil
	// Due after all the broken ones, whatever the jitter adds.
	f.exec("UPDATE deployments SET updated_ms=updated_ms+? WHERE id IN ('dep0','dep1')", (30 * time.Minute).Milliseconds())
	healthy := func() (n int) {
		f.must(q.QueryRowContext(ctx, "SELECT count(DISTINCT binding_id) FROM observations WHERE binding_id IN ('bind0','bind1')").Scan(&n))
		return n
	}
	for range 3 {
		f.clk.Advance(10 * time.Minute)
		if err := f.s.scheduleManagedProbes(ctx); err == nil {
			t.Fatal("the broken connections are not told")
		}
	}
	if n := healthy(); n != 2 || observationCount(f) < 2 {
		t.Fatalf("%d of 2 bindings were checked beside %d broken connections", n, managedBatch+1)
	}
}
