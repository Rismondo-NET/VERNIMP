package workerchan

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// AgentIndex belongs only to the split edge. It returns a routing hint, never
// a principal. Neither the registry nor another cell is reachable from here.
type AgentIndex struct {
	ca        *internalca.Authority
	deviceKey [32]byte
	pending   sync.Mutex // serialize client-chosen receipt registration across cells
	// AdoptionTenant names the only tenant whose networks hold the source
	// address of a request without a code, or "". Equal ranges in two
	// tenants give no answer: such a host needs a code.
	AdoptionTenant func(ctx context.Context, address string) string
	// Roots are the tenants' agent roots, or nil.
	Roots *AgentRoots
}

// Adoption is Bootstrap for a request without a code.
func (i *AgentIndex) Adoption(ctx context.Context, address string) string {
	if i.AdoptionTenant == nil {
		return ""
	}
	return i.AdoptionTenant(ctx, address)
}

// Device handoffs, including the purpose-specific MAC key, die on restart.
func NewAgentIndex(ctx context.Context, ca *internalca.Authority) (*AgentIndex, error) {
	i := &AgentIndex{ca: ca}
	if _, err := rand.Read(i.deviceKey[:]); err != nil {
		return nil, ErrUnavailable
	}
	if _, err := ca.DB.SQL().ExecContext(ctx, `DELETE FROM tenant_routes WHERE kind='device_code'`); err != nil {
		return nil, ErrUnavailable
	}
	return i, nil
}

type routeKey struct {
	kind   string
	digest [32]byte
}

func key(kind, value string) routeKey {
	r := routeKey{kind: kind}
	if kind == "agent_host" {
		r.digest = sha256.Sum256([]byte(value))
	} else if len(value) != 64 {
		return routeKey{}
	} else if n, err := hex.Decode(r.digest[:], []byte(value)); err != nil || n != len(r.digest) {
		return routeKey{}
	}
	return r
}

func (i *AgentIndex) deviceKeyFor(code vault.Secret) routeKey {
	mac := hmac.New(sha256.New, i.deviceKey[:])
	mac.Write(code.Reveal())
	r := routeKey{kind: "device_code"}
	mac.Sum(r.digest[:0])
	return r
}

func (i *AgentIndex) lookup(ctx context.Context, r routeKey) string {
	id, err := store.LookupTenantRoute(ctx, i.ca.DB.SQL(), r.kind, r.digest)
	if err != nil {
		return ""
	}
	return id
}

// Host is the tenant of an agent's identity. root is the tenant whose agent root
// the connection was opened with, or "".
func (i *AgentIndex) Host(ctx context.Context, cert *x509.Certificate, root string, renewal bool) string {
	own := i.Roots.root(root)
	if root != "" && own == nil || verifyWorker(ctx, i.ca, own, cert, i.ca.Clock.Now(), renewal) != nil {
		return ""
	}
	return i.lookup(ctx, key("agent_host", cert.Subject.CommonName))
}

func (i *AgentIndex) Bootstrap(ctx context.Context, code vault.Secret, claim bool) string {
	d, ok := digest(code)
	if !ok {
		return ""
	}
	if claim {
		return i.lookup(ctx, key("enrollment_receipt", d))
	}
	return i.enrollmentOwner(ctx, d)
}

func (i *AgentIndex) enrollmentOwner(ctx context.Context, d string) string {
	// The unique partial index spans both code kinds.
	if id := i.lookup(ctx, key("enrollment_code", d)); id != "" {
		return id
	}
	return i.lookup(ctx, key("bulk_code", d))
}

func (i *AgentIndex) Device(ctx context.Context, code vault.Secret) string {
	if code.Len() != 10 {
		return ""
	}
	return i.lookup(ctx, i.deviceKeyFor(code))
}

// Only the tenant-bound capability is installed on a channel. Combined
// channels have none, including after an upgrade from a pre-tenancy release.
type cellRoutes struct {
	index     *AgentIndex
	id        string
	available func() bool
}

func (r *cellRoutes) owns(ctx context.Context, k routeKey) bool {
	return r == nil || (r.available() && r.index.lookup(ctx, k) == r.id)
}

// Read before writing, including on recovery after an unknown commit. Never
// move an existing mapping, even when the other owner has been suspended.
func (r *cellRoutes) ensure(ctx context.Context, tx *sql.Tx, k routeKey) error {
	id, err := store.LookupTenantRoute(ctx, tx, k.kind, k.digest)
	if err == nil && id == r.id {
		return nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return ErrAuth
	}
	return store.CreateTenantRoute(ctx, tx, store.TenantRoute{Kind: k.kind, Digest: k.digest, TenantID: r.id, Created: r.index.ca.Clock.Now()})
}

func (r *cellRoutes) publish(ctx context.Context, keys ...routeKey) error {
	if r == nil {
		return nil
	}
	if !r.available() {
		return ErrAuth
	}
	err := r.index.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		for _, k := range keys {
			if err := r.ensure(ctx, tx, k); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

// Device codes are optional poll metadata. Never suppress a committed lease
// if the index is down. A collision keeps the second code off the wire.
func (c *Channel) PublishDevice(ctx context.Context, code vault.Secret) bool {
	r := c.routes
	if r == nil {
		return true
	}
	k := r.index.deviceKeyFor(code)
	if r.owns(ctx, k) {
		return true
	}
	if !r.available() {
		return false
	}
	return r.index.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM tenant_routes WHERE kind='device_code' AND created_ms<=?`, store.Ms(c.Clock.Now().Add(-10*time.Minute))); err != nil {
			return err
		}
		return r.ensure(ctx, tx, k)
	}) == nil
}

// Bind before admitting traffic. The authoritative intent is the committed
// row in the cell. Recover a lost publication (including pre-split identities)
// and discard stale hints only for this checked, live generation. No lookup
// ever scans other cells, even on an index miss.
func (i *AgentIndex) Bind(ctx context.Context, c *Channel, id string, available func() bool) error {
	if id == "" || !available() {
		return ErrUnavailable
	}
	r := &cellRoutes{i, id, available}
	now := c.Clock.Now()
	rows, err := c.DB.SQL().QueryContext(ctx, `SELECT 'agent_host',id FROM worker_hosts WHERE state IN ('active','pending')
		UNION ALL SELECT 'enrollment_receipt',receipt_digest FROM worker_hosts WHERE receipt_digest IS NOT NULL AND state IN ('active','pending') AND created_ms>?
		UNION ALL SELECT 'enrollment_code',digest FROM worker_enrolments WHERE expires_ms>?
		UNION ALL SELECT 'bulk_code',digest FROM worker_bulk_codes WHERE digest IS NOT NULL AND revoked_ms IS NULL AND (expires_ms IS NULL OR expires_ms>?)`, store.Ms(now.Add(-ClaimValidity)), store.Ms(now), store.Ms(now))
	if err != nil {
		return ErrUnavailable
	}
	defer rows.Close()
	want := make(map[routeKey]bool)
	for rows.Next() {
		var kind, value string
		if rows.Scan(&kind, &value) != nil {
			return ErrUnavailable
		}
		want[key(kind, value)] = true
	}
	if rows.Err() != nil {
		return ErrUnavailable
	}
	err = i.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		current, err := store.ListTenantRoutes(ctx, tx, id)
		if err != nil {
			return err
		}
		for _, old := range current {
			switch old.Kind {
			case "agent_host", "enrollment_receipt", "enrollment_code", "bulk_code":
				if !want[routeKey{old.Kind, old.Digest}] {
					if err := store.DeleteTenantRoute(ctx, tx, id, old.Kind, old.Digest); err != nil {
						return err
					}
				}
			}
		}
		for k := range want {
			if err := r.ensure(ctx, tx, k); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return ErrUnavailable
	}
	c.routes = r
	return nil
}
