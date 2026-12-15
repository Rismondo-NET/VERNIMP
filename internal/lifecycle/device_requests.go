package lifecycle

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

// WorkerPoll keeps the short-lived handoff out of operation and job records.
type WorkerPoll struct {
	workerchan.Lease
	RequestCode         vault.Secret `json:"-"`
	RequestDestinations []string     `json:"-"`
	RequestStatus       string       `json:"-"`
}

// Only the enrolled identity from a successful poll supplies hostID. One
// pending request is allowed per host, and another can only be inserted after
// it is decided. Insertion order also distinguishes equal clock readings.
// Failure to read this optional hint must never lose a committed lease.
func latestDeviceRequestStatus(ctx context.Context, q store.Querier, hostID string) string {
	var decision sql.NullString
	err := q.QueryRowContext(ctx, `SELECT decision FROM device_requests WHERE host_id=? ORDER BY rowid DESC LIMIT 1`, hostID).Scan(&decision)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return "none"
	case err != nil:
		return ""
	case !decision.Valid:
		return "pending"
	case decision.String == "approve":
		return "approved"
	case decision.String == "decline":
		return "declined"
	default:
		return ""
	}
}

const requestAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

type deviceCode struct {
	code    vault.Secret
	peer    workerchan.Peer
	expires time.Time
	// reserved is set while a request made with the code is being written.
	// Another attempt with it is refused until that write commits, which
	// spends the code, or rolls back, which leaves it valid.
	reserved bool
}

// A restart invalidates all codes. Never back them up, log them or create a
// console session with one. Only the authenticated worker sees its code.
type deviceCodeCache struct {
	mu     sync.Mutex
	byHost map[string]deviceCode
	sweep  time.Time
}

func (c *deviceCodeCache) issue(now time.Time, id string, peer workerchan.Peer) vault.Secret {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.byHost == nil {
		c.byHost = make(map[string]deviceCode)
	}
	if !now.Before(c.sweep) {
		for k, v := range c.byHost {
			if !now.Before(v.expires) {
				v.code.Zero()
				delete(c.byHost, k)
			}
		}
		c.sweep = now.Add(time.Minute)
	}
	if old, ok := c.byHost[id]; ok {
		if old.peer == peer && now.Before(old.expires) {
			return vault.NewSecret(old.code.Reveal())
		}
		old.code.Zero()
		delete(c.byHost, id)
	}
	var buf [10]byte
	defer clear(buf[:])
	for {
		rand.Read(buf[:])
		for i, b := range buf {
			buf[i] = requestAlphabet[b&31]
		}
		collision := false
		for _, v := range c.byHost {
			if subtle.ConstantTimeCompare(v.code.Reveal(), buf[:]) == 1 {
				collision = true
				break
			}
		}
		if !collision {
			break
		}
	}
	c.byHost[id] = deviceCode{code: vault.NewSecret(buf[:]), peer: peer, expires: now.Add(10 * time.Minute)}
	return vault.NewSecret(buf[:])
}

func (c *deviceCodeCache) lookup(now time.Time, code vault.Secret, consume bool) (workerchan.Peer, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	id, v, found := c.find(code)
	if !found {
		return workerchan.Peer{}, false
	}
	if consume {
		delete(c.byHost, id)
		v.code.Zero()
	}
	return v.peer, now.Before(v.expires)
}

// find returns the entry holding code. The caller holds mu.
func (c *deviceCodeCache) find(code vault.Secret) (string, deviceCode, bool) {
	if code.Len() != 10 {
		return "", deviceCode{}, false
	}
	for id, v := range c.byHost {
		if subtle.ConstantTimeCompare(v.code.Reveal(), code.Reveal()) == 1 {
			return id, v, true
		}
	}
	return "", deviceCode{}, false
}

// reserve marks code as in use by one request for peer. It fails for a code
// that is unknown, expired, issued to another identity, or already reserved:
// of two attempts with one code at most one writes.
func (c *deviceCodeCache) reserve(now time.Time, code vault.Secret, peer workerchan.Peer) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	id, v, found := c.find(code)
	if !found || v.reserved || v.peer != peer || !now.Before(v.expires) {
		return false
	}
	v.reserved = true
	c.byHost[id] = v
	return true
}

// settle ends a reservation: a committed request spends the code, a request
// that was not stored leaves it valid as it was.
func (c *deviceCodeCache) settle(code vault.Secret, peer workerchan.Peer, committed bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	id, v, found := c.find(code)
	if !found || !v.reserved || v.peer != peer {
		return
	}
	if committed {
		delete(c.byHost, id)
		v.code.Zero()
		return
	}
	v.reserved = false
	c.byHost[id] = v
}

// deviceCodeUse is one guest attempt to make a request with a code.
type deviceCodeUse struct {
	cache    *deviceCodeCache
	code     vault.Secret
	peer     workerchan.Peer
	now      func() time.Time
	reserved bool
}

// spendNow spends the code at once, whatever the transaction does: a code
// tried for another host is spent so that it cannot be used to find out which
// host names exist.
func (u *deviceCodeUse) spendNow() {
	u.cache.lookup(u.now(), u.code, true)
}

// reserve holds the code for this attempt until settle.
func (u *deviceCodeUse) reserve() bool {
	if !u.reserved {
		u.reserved = u.cache.reserve(u.now(), u.code, u.peer)
	}
	return u.reserved
}

// settle spends a reserved code once the request was committed and frees it
// otherwise. It is safe on a nil use and on a use that reserved nothing.
func (u *deviceCodeUse) settle(committed bool) {
	if u == nil || !u.reserved {
		return
	}
	u.cache.settle(u.code, u.peer, committed)
	u.reserved = false
}

const deviceRequestRole authz.Role = "device_request"

// DeviceRequestActor is the unauthenticated handoff, with no console rights.
// Both entry points require the proof received on the worker channel.
func DeviceRequestActor() Actor { return Actor{Role: deviceRequestRole} }

// DeviceDestinations returns only coarse choices to someone holding a valid
// local code. A hostname alone cannot reveal an agent or its service list.
func (a Acting) DeviceDestinations(ctx context.Context, hostname string, code vault.Secret) ([]string, error) {
	if a.who.Role != deviceRequestRole {
		return nil, authz.ErrRole
	}
	s := a.s
	if s.Workers == nil || s.RequestPolicy.Disabled || hostname == "" || len(hostname) > 253 {
		return nil, authz.ErrRole
	}
	// Nothing about the console, not even an update hold or a restore
	// quarantine, is told to a caller without a valid code for this host.
	peer, ok := s.deviceCodes.lookup(s.Clock.Now(), code, false)
	if !ok {
		return nil, authz.ErrRole
	}
	h, err := s.Workers.RequestHost(ctx, s.DB.SQL(), peer)
	if err != nil || !strings.EqualFold(h.Hostname, hostname) {
		return nil, authz.ErrRole
	}
	if err := s.checkRestore(ctx); err != nil {
		return nil, err
	}
	policy, err := s.effectiveRequestPolicy(ctx, s.DB.SQL())
	if err != nil {
		return nil, err
	}
	if policy.Disabled {
		return nil, authz.ErrRole
	}
	return requestDestinations(ctx, s.DB.SQL(), h, false)
}

// Device request refusals the person at the host can act on. They name no
// host and repeat no code, and the code stays valid after them.
var (
	errRequestPending = fmt.Errorf("%w: a certificate request for this host is already waiting for review; "+
		"ask again once an administrator has decided it", ErrConflict)
	errDestinationUnavailable = fmt.Errorf("%w: this destination is not offered for this host now; "+
		"choose one of the destinations listed for it", ErrConflict)
)

// A Windows browser code identifies the host but cannot attest to local
// administrator membership. Only the authenticated agent may suggest a
// Windows destination. Linux keeps its local-scope checks on both routes.
func requestDestinations(ctx context.Context, q store.Querier, h workerchan.Host, agent bool) ([]string, error) {
	switch h.BindingPlatform() {
	case "windows":
		if agent {
			return workerchan.WindowsRequestDestinations(ctx, q, h.ID)
		}
	case "linux":
		offered := []string{"auto", "files", "nginx", "tomcat", "openclaw"}
		return slices.DeleteFunc(offered, func(d string) bool { return !linuxScopeServes(h.Linux, d) }), nil
	}
	return []string{"auto"}, nil
}

// linuxScopeServes says whether the scope the host administrator granted
// locally can serve a Linux destination. Profile-specific unit lists are
// disjoint subsets of the units; an absent list grants none.
func linuxScopeServes(scope *linuxbinding.HostScope, destination string) bool {
	if destination == "auto" {
		return true
	}
	if scope == nil || len(scope.Paths) == 0 {
		return false
	}
	switch destination {
	case "files":
		return true
	case "tomcat":
		return len(scope.PKCS12Units) > 0
	case "openclaw":
		return len(scope.OpenClawUnits) > 0
	case "nginx":
		return slices.ContainsFunc(scope.Units, func(u string) bool {
			return !slices.Contains(scope.PKCS12Units, u) && !slices.Contains(scope.OpenClawUnits, u)
		})
	}
	return false
}

// RequestFromDevice accepts a single request for the enrolled host. A stale
// identity, mismatched name or invalid proof has the same external response.
func (a Acting) RequestFromDevice(ctx context.Context, hostname string, code vault.Secret, destination, address string) error {
	if a.who.Role != deviceRequestRole {
		return authz.ErrRole
	}
	s := a.s
	if s.Workers == nil || s.RequestPolicy.Disabled || hostname == "" || len(hostname) > 253 {
		return authz.ErrRole
	}
	// The code is looked at here and spent only once the request is stored or
	// the code was tried for another host: a hold, a destination that does not
	// fit, a request already waiting or a write that fails leaves it valid.
	peer, ok := s.deviceCodes.lookup(s.Clock.Now(), code, false)
	if !ok {
		return authz.ErrRole
	}
	use := &deviceCodeUse{cache: &s.deviceCodes, code: code, peer: peer, now: s.Clock.Now}
	return s.submitDeviceRequest(ctx, peer, hostname, destination, address, use)
}

// submitDeviceRequest records a request for the host of peer. use is nil on
// the agent's own channel; on the guest route it is the code, which one
// stored request spends, so that one code makes at most one request.
func (s *Service) submitDeviceRequest(ctx context.Context, peer workerchan.Peer, hostname, destination, address string, use *deviceCodeUse) error {
	return s.recordDeviceRequest(ctx, func(q store.Querier) (workerchan.Host, error) { return s.Workers.RequestHost(ctx, q, peer) },
		hostname, destination, address, use)
}

// recordDeviceRequest is submitDeviceRequest with the host resolved by
// resolve inside the transaction.
func (s *Service) recordDeviceRequest(ctx context.Context, resolve func(store.Querier) (workerchan.Host, error), hostname, destination, address string, use *deviceCodeUse) error {
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		policy, err := s.effectiveRequestPolicy(ctx, tx)
		if err != nil {
			return err
		}
		if policy.Disabled {
			return authz.ErrRole
		}
		h, err := resolve(tx)
		method := "agent"
		if use != nil {
			method = "local_code"
			if err != nil || !strings.EqualFold(h.Hostname, hostname) {
				use.spendNow()
				return authz.ErrRole
			}
			// Only the holder of a valid code for this very host learns of an
			// update hold or a restore quarantine.
			if err := s.checkRestoreIn(ctx, tx); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
		if !knownRequestDestination(destination) {
			return workerchan.ErrInvalid
		}
		offered, err := requestDestinations(ctx, tx, h, use == nil)
		if err != nil {
			return err
		}
		if !slices.Contains(offered, destination) {
			return errDestinationUnavailable
		}
		var pending string
		err = tx.QueryRowContext(ctx, "SELECT destination FROM device_requests WHERE host_id=? AND decision IS NULL", h.ID).Scan(&pending)
		if err == nil {
			if pending != destination {
				return errRequestPending
			}
			// The same request again: taken, and the code is spent with it.
			if use != nil && !use.reserve() {
				return authz.ErrRole
			}
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if use != nil && !use.reserve() {
			return authz.ErrRole
		}
		id := store.NewID("drq")
		if _, err = tx.ExecContext(ctx, "INSERT INTO device_requests (id,host_id,destination,created_ms) VALUES (?,?,?,?)", id, h.ID, destination, store.Ms(s.Clock.Now())); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: h.ID, Action: "device_request.submitted", ObjectType: "device_request", ObjectID: id, Detail: map[string]any{"host_id": h.ID, "destination": destination, "method": method, "source": address}})
	})
	// DB.Tx returns nil only after the commit.
	use.settle(err == nil)
	return err
}

type DeviceRequest struct {
	ID          string    `json:"id"`
	HostID      string    `json:"hostId"`
	Hostname    string    `json:"hostname"`
	Environment string    `json:"environment"`
	Destination string    `json:"destination"`
	Created     time.Time `json:"createdAt"`
}

func (a Acting) DeviceRequests(ctx context.Context) ([]DeviceRequest, error) {
	if err := a.allow(authz.Manage); err != nil {
		return nil, err
	}
	rows, err := a.s.DB.SQL().QueryContext(ctx, `SELECT r.id,h.id,h.hostname,h.environment,r.destination,r.created_ms
 FROM device_requests r JOIN worker_hosts h ON h.id=r.host_id WHERE r.decision IS NULL ORDER BY r.created_ms,r.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []DeviceRequest{}
	for rows.Next() {
		var d DeviceRequest
		var ms int64
		if err = rows.Scan(&d.ID, &d.HostID, &d.Hostname, &d.Environment, &d.Destination, &ms); err != nil {
			return nil, err
		}
		d.Created = time.UnixMilli(ms).UTC()
		items = append(items, d)
	}
	return items, rows.Err()
}

func (a Acting) DecideDeviceRequest(ctx context.Context, id, decision string) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	if decision != "approve" && decision != "decline" {
		return invalid("choose whether to approve or decline this request")
	}
	return a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		var host, dest, state string
		err := tx.QueryRowContext(ctx, `SELECT h.id,r.destination,h.state FROM device_requests r JOIN worker_hosts h ON h.id=r.host_id WHERE r.id=? AND r.decision IS NULL`, id).Scan(&host, &dest, &state)
		if errors.Is(err, sql.ErrNoRows) {
			return conflictf("This request is no longer waiting for review.")
		}
		if err != nil {
			return err
		}
		if decision == "approve" {
			policy, err := a.s.effectiveRequestPolicy(ctx, tx)
			if err != nil {
				return err
			}
			if policy.Disabled {
				return conflictf("Certificate requests are paused. You can still decline this request.")
			}
			if state != "active" {
				return conflictf("This host is inactive. Check its status in Hosts before approving, or decline the request.")
			}
		}
		if _, err = tx.ExecContext(ctx, "UPDATE device_requests SET decision=?,decided_ms=?,decided_by=? WHERE id=?", decision, store.Ms(a.s.Clock.Now()), a.who.ID, id); err != nil {
			return err
		}
		return a.s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "device_request." + decision, ObjectType: "device_request", ObjectID: id, Detail: map[string]any{"host_id": host, "destination": dest}})
	})
}

// knownRequestDestination says whether destination is a name any platform
// offers. A known name that does not fit this host now is a conflict the
// person can resolve by choosing again; an unknown name is invalid.
func knownRequestDestination(destination string) bool {
	return workerchan.ValidRequestDestination("windows", destination) || workerchan.ValidRequestDestination("linux", destination)
}
