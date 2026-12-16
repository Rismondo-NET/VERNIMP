package lifecycle

import (
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func init() {
	registerActionRoles(map[string]authz.Action{"DeviceDestinations": authz.Action("device_request"), "RequestFromDevice": authz.Action("device_request"), "DeviceRequests": authz.Manage, "DecideDeviceRequest": authz.Manage})
}

func TestDeviceRequestCodeLifetimeAndAtomicConsumption(t *testing.T) {
	t.Parallel()
	var cache deviceCodeCache
	now := time.Unix(1000, 0)
	code := cache.issue(now, "test", workerchan.Peer{})
	defer code.Zero()
	if _, ok := cache.lookup(now.Add(9*time.Minute), code, false); !ok {
		t.Fatal("lookup consumed or expired a valid code")
	}
	if _, ok := cache.lookup(now.Add(10*time.Minute), code, false); ok {
		t.Fatal("accepted at expiry")
	}
	fresh := cache.issue(now.Add(11*time.Minute), "test", workerchan.Peer{})
	defer fresh.Zero()
	var accepted atomic.Int32
	var wg sync.WaitGroup
	for range 24 {
		wg.Go(func() {
			if _, ok := cache.lookup(now.Add(12*time.Minute), fresh, true); ok {
				accepted.Add(1)
			}
		})
	}
	wg.Wait()
	if accepted.Load() != 1 {
		t.Fatalf("%d successful submissions for a single code", accepted.Load())
	}
}

// guest is a console with one enrolled host and a code issued to it. The host
// is resolved by a synthetic resolver: a real worker identity needs the
// internal CA, which the worker channel's own tests cover.
type guest struct {
	t    *testing.T
	s    *Service
	db   *store.DB
	clk  *clock.Fake
	code vault.Secret
	held bool
}

const guestHost = "device.lab.example.test"

func newGuest(t *testing.T) *guest {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "guest.db")
	dbfixture.Seed(t, dbPath)
	db, err := store.Open(t.Context(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	clk := clock.NewFake(time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC))
	g := &guest{t: t, db: db, clk: clk}
	g.s = &Service{DB: db, Clock: clk, Audit: audit.New(db, clk), Workers: &workerchan.Channel{DB: db, Clock: clk},
		UpdateHold: func() (bool, error) { return g.held, nil }}
	g.exec(`INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr)
		VALUES('wh_guest',?,'192.0.2.20','lab',?,'active',0,x'00')`, guestHost, strings.Repeat("ef", 32))
	g.code = g.s.deviceCodes.issue(clk.Now(), "wh_guest", workerchan.Peer{})
	t.Cleanup(g.code.Zero)
	return g
}

func (g *guest) exec(query string, args ...any) {
	g.t.Helper()
	if _, err := g.db.SQL().ExecContext(g.t.Context(), query, args...); err != nil {
		g.t.Fatal(err)
	}
}

func (g *guest) count(query string) int {
	g.t.Helper()
	var n int
	if err := g.db.SQL().QueryRowContext(g.t.Context(), query).Scan(&n); err != nil {
		g.t.Fatal(err)
	}
	return n
}

func (g *guest) valid() bool {
	_, ok := g.s.deviceCodes.lookup(g.clk.Now(), g.code, false)
	return ok
}

// request submits through the guest path with the host resolved to the
// enrolled one, as the worker channel resolves a matching identity.
func (g *guest) request(hostname, destination string) error {
	use := &deviceCodeUse{cache: &g.s.deviceCodes, code: g.code, peer: workerchan.Peer{}, now: g.clk.Now}
	return g.s.recordDeviceRequest(g.t.Context(), func(store.Querier) (workerchan.Host, error) {
		return workerchan.Host{ID: "wh_guest", Hostname: guestHost, Environment: store.EnvLab}, nil
	}, hostname, destination, "192.0.2.20", use, "", nil)
}

func (g *guest) stored() int { return g.count(`SELECT count(*) FROM device_requests`) }

// A caller without a valid code learns nothing, not even that an update or a
// restore holds the console; the holder of a valid code for the host does.
func TestABadGuestCodeDoesNotRevealAHoldOrARestore(t *testing.T) {
	t.Parallel()
	for _, hold := range []string{"update", "restore"} {
		t.Run(hold, func(t *testing.T) {
			g := newGuest(t)
			if hold == "update" {
				g.held = true
			} else if err := g.s.Audit.RaiseAlert(t.Context(), g.db.SQL(), "system", "restore", backup.ConditionRestored, "restored"); err != nil {
				t.Fatal(err)
			}
			who := g.s.As(DeviceRequestActor())
			bad := vault.NewSecret([]byte("ABCDEFGHJK"))
			if _, err := who.DeviceDestinations(t.Context(), guestHost, bad); !errors.Is(err, authz.ErrRole) || errors.Is(err, ErrConflict) {
				t.Fatalf("options with a bad code: %v", err)
			}
			if err := who.RequestFromDevice(t.Context(), guestHost, bad, "auto", "192.0.2.20"); !errors.Is(err, authz.ErrRole) || errors.Is(err, ErrConflict) {
				t.Fatalf("request with a bad code: %v", err)
			}
			if err := who.RequestFromDevice(t.Context(), guestHost, vault.NewSecret([]byte("short")), "auto", "192.0.2.20"); !errors.Is(err, authz.ErrRole) {
				t.Fatalf("request with a malformed code: %v", err)
			}
			if !g.valid() {
				t.Fatal("a bad code spent the host's code")
			}
			// The holder of the host's code is told, and keeps the code.
			if err := g.request(guestHost, "auto"); !errors.Is(err, ErrConflict) {
				t.Fatalf("request with the valid code under a hold: %v", err)
			}
			if !g.valid() || g.stored() != 0 {
				t.Fatal("a held request spent the code or was stored")
			}
		})
	}
}

// A valid code whose identity is not the named host is spent at once, even
// though nothing is stored, and says nothing about a hold either.
func TestAGuestCodeTriedForAnotherHostIsSpent(t *testing.T) {
	t.Parallel()
	g := newGuest(t)
	g.held = true
	if err := g.request("other.lab.example.test", "auto"); !errors.Is(err, authz.ErrRole) {
		t.Fatalf("another host: %v", err)
	}
	if g.valid() || g.stored() != 0 {
		t.Fatal("a code tried for another host stays valid, or a request was stored")
	}
	// Through the entry point: the identity the code was issued to (the zero
	// peer here) is no enrolled host, which is the same refusal.
	g = newGuest(t)
	g.held = true
	if err := g.s.As(DeviceRequestActor()).RequestFromDevice(t.Context(), guestHost, g.code, "auto", "192.0.2.20"); !errors.Is(err, authz.ErrRole) {
		t.Fatalf("unresolved identity: %v", err)
	}
	if g.valid() {
		t.Fatal("a code whose identity is no host stays valid")
	}
}

// A destination that is unknown or not offered leaves the code valid.
func TestADestinationRefusalKeepsTheGuestCode(t *testing.T) {
	t.Parallel()
	g := newGuest(t)
	if err := g.request(guestHost, "bogus"); !errors.Is(err, workerchan.ErrInvalid) {
		t.Fatalf("unknown destination: %v", err)
	}
	if err := g.request(guestHost, "files"); !errors.Is(err, errDestinationUnavailable) {
		t.Fatalf("destination not offered: %v", err)
	}
	if !g.valid() || g.stored() != 0 {
		t.Fatal("a refused destination spent the code or stored a request")
	}
	if err := g.request(guestHost, "auto"); err != nil {
		t.Fatal(err)
	}
	if g.valid() || g.stored() != 1 {
		t.Fatal("the request was not stored once with the code spent")
	}
}

// A request whose write is rolled back, in the request table or the audit
// log, leaves the code valid; the next attempt stores it and spends the code.
func TestARolledBackGuestRequestKeepsTheCode(t *testing.T) {
	t.Parallel()
	for _, table := range []string{"device_requests", "audit_log"} {
		t.Run(table, func(t *testing.T) {
			g := newGuest(t)
			g.exec(`CREATE TEMP TRIGGER refuse_write BEFORE INSERT ON ` + table + ` BEGIN SELECT RAISE(ABORT, 'synthetic write failure'); END`)
			if err := g.request(guestHost, "auto"); err == nil || !strings.Contains(err.Error(), "synthetic write failure") {
				t.Fatalf("want the write failure, got %v", err)
			}
			if !g.valid() {
				t.Fatal("a rolled-back request spent the code")
			}
			if g.stored() != 0 || g.count(`SELECT count(*) FROM audit_log WHERE action='device_request.submitted'`) != 0 {
				t.Fatal("a rolled-back request left a row")
			}
			g.exec(`DROP TRIGGER temp.refuse_write`)
			if err := g.request(guestHost, "auto"); err != nil {
				t.Fatal(err)
			}
			if g.valid() || g.stored() != 1 || g.count(`SELECT count(*) FROM audit_log WHERE action='device_request.submitted'`) != 1 {
				t.Fatal("the retried request was not stored once with the code spent")
			}
			if err := g.request(guestHost, "auto"); !errors.Is(err, authz.ErrRole) {
				t.Fatalf("a spent code was taken again: %v", err)
			}
		})
	}
}

// Concurrent attempts with one code store one request; the others are
// refused, and the code is spent.
func TestConcurrentGuestRequestsWithOneCodeStoreOne(t *testing.T) {
	t.Parallel()
	g := newGuest(t)
	var accepted atomic.Int32
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			if err := g.request(guestHost, "auto"); err == nil {
				accepted.Add(1)
			} else if !errors.Is(err, authz.ErrRole) {
				t.Errorf("unexpected refusal: %v", err)
			}
		})
	}
	wg.Wait()
	if accepted.Load() != 1 || g.stored() != 1 || g.valid() {
		t.Fatalf("%d accepted, %d stored, code valid %v", accepted.Load(), g.stored(), g.valid())
	}
}

// While one request with a code is being written, a replay is refused; a
// rollback frees the code again and a commit spends it.
func TestAReservedGuestCodeRefusesAReplay(t *testing.T) {
	t.Parallel()
	var cache deviceCodeCache
	now := time.Unix(1000, 0)
	code := cache.issue(now, "host", workerchan.Peer{})
	defer code.Zero()
	if !cache.reserve(now, code, workerchan.Peer{}) {
		t.Fatal("first reservation refused")
	}
	if cache.reserve(now, code, workerchan.Peer{}) {
		t.Fatal("a replay reserved a code in use")
	}
	cache.settle(code, workerchan.Peer{}, false)
	if _, ok := cache.lookup(now, code, false); !ok {
		t.Fatal("a rollback lost the code")
	}
	if !cache.reserve(now, code, workerchan.Peer{}) {
		t.Fatal("the code was not free after the rollback")
	}
	cache.settle(code, workerchan.Peer{}, true)
	if _, ok := cache.lookup(now, code, false); ok || cache.reserve(now, code, workerchan.Peer{}) {
		t.Fatal("a committed code is still valid")
	}
	expired := cache.issue(now, "late", workerchan.Peer{})
	defer expired.Zero()
	if cache.reserve(now.Add(10*time.Minute), expired, workerchan.Peer{}) {
		t.Fatal("an expired code was reserved")
	}
}
