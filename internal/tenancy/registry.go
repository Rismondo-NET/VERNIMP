// Package tenancy holds the installation and the components bound to a single
// customer. Only construction and the edge need to know about the registry.
package tenancy

import (
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Platform owns the database. In combined mode the cell borrows the same
// handle, keys and audit writer (including its notification observer).
type Platform struct {
	DB         *store.DB
	Vault      *vault.Vault
	Keys       *keystore.Keystore
	Audit      *audit.Writer
	Auth       *authn.Service
	InternalCA *internalca.Authority
}

type TenantID string

// Combined is internal to construction, never read from a request.
const Combined TenantID = "combined"

type Cell struct {
	ID         TenantID
	Default    bool
	Generation int
	Available  func() bool // split only: live registry state and audit quarantine
	DB         *store.DB
	Keys       *keystore.Keystore
	Audit      *audit.Writer
	Engine     *engine.Engine
	Service    *lifecycle.Service
	// Keep the server, not a prebuilt mux: the daemon finishes configuring
	// enrollment before the edge calls Handler, as on every reload.
	API *httpapi.Server
}

var ErrUnavailable = errors.New("tenancy: cell unavailable")

// Registry is immutable after construction. Only fully wired cells are
// published. There is no default lookup, even with exactly one cell.
type Registry struct {
	platform *Platform
	cells    map[TenantID]*Cell
}

func NewRegistry(p *Platform, c *Cell) (*Registry, error) {
	if !wired(p, c) || c.ID != Combined {
		return nil, ErrUnavailable
	}
	return &Registry{platform: p, cells: map[TenantID]*Cell{c.ID: c}}, nil
}

// NewSplitRegistry publishes one immutable generation. Even a completely
// quarantined installation can serve platform session operations.
func NewSplitRegistry(p *Platform, cells ...*Cell) (*Registry, error) {
	if !platformWired(p) || !p.Auth.PlatformOnly() {
		return nil, ErrUnavailable
	}
	r := &Registry{platform: p, cells: make(map[TenantID]*Cell)}
	for _, c := range cells {
		if !wired(p, c) || c.ID == Combined || r.cells[c.ID] != nil {
			return nil, ErrUnavailable
		}
		for _, peer := range r.cells {
			if peer.DB == c.DB || peer.DB.Path() == c.DB.Path() || peer.Keys.Vault == c.Keys.Vault || peer.Audit == c.Audit {
				return nil, ErrUnavailable
			}
		}
		r.cells[c.ID] = c
	}
	return r, nil
}

func platformWired(p *Platform) bool {
	return p != nil && p.DB != nil && p.Vault != nil && p.Keys != nil && p.Keys.Vault == p.Vault && p.Audit != nil &&
		p.Auth != nil && p.Auth.DB == p.DB && p.Auth.Audit == p.Audit &&
		p.InternalCA != nil && p.InternalCA.DB == p.DB && p.InternalCA.Keys == p.Keys && p.InternalCA.Audit == p.Audit
}

func wired(p *Platform, c *Cell) bool {
	if !platformWired(p) || c == nil || c.ID == "" || c.DB == nil || c.Engine == nil || c.Engine.DB != c.DB ||
		c.Service == nil || c.Service.DB != c.DB || c.Service.Engine != c.Engine || c.API == nil || c.API.Service != c.Service || c.API.Auth != p.Auth {
		return false
	}
	if c.ID == Combined {
		return p.Auth.CombinedWith(p.DB) && c.DB == p.DB && c.Keys == p.Keys && c.Audit == p.Audit
	}
	scope := c.Service.Environments.TenantNetworks
	return p.Auth.PlatformOnly() && c.DB != p.DB && c.DB.Path() != p.DB.Path() && c.Generation > 0 && c.Available != nil &&
		c.Keys != nil && c.Keys.Vault != nil && c.Keys.Vault != p.Vault && c.Service.Keys == c.Keys &&
		c.Audit != nil && c.Audit != p.Audit && c.Service.Audit == c.Audit && c.API.Audit == c.Audit &&
		c.API.CellID == string(c.ID) && c.API.SessionCell == nil && scope != nil && scope.Networks().Unrestricted() == c.Default
}

func (r *Registry) Resolve(id TenantID) (*Cell, error) {
	if r == nil || id == "" {
		return nil, ErrUnavailable
	}
	c := r.cells[id]
	if !wired(r.platform, c) || c.ID != id || (id != Combined && !c.Available()) {
		return nil, ErrUnavailable
	}
	return c, nil
}
