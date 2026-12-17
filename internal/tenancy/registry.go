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
	ID      TenantID
	DB      *store.DB
	Keys    *keystore.Keystore
	Audit   *audit.Writer
	Engine  *engine.Engine
	Service *lifecycle.Service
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
	if !wired(p, c) {
		return nil, ErrUnavailable
	}
	return &Registry{platform: p, cells: map[TenantID]*Cell{c.ID: c}}, nil
}

func wired(p *Platform, c *Cell) bool {
	return p != nil && p.DB != nil && p.Vault != nil && p.Keys != nil && p.Keys.Vault == p.Vault && p.Audit != nil &&
		p.Auth != nil && p.Auth.CombinedWith(p.DB) && p.Auth.Audit == p.Audit &&
		p.InternalCA != nil && p.InternalCA.DB == p.DB && p.InternalCA.Keys == p.Keys && p.InternalCA.Audit == p.Audit &&
		c != nil && c.ID == Combined && c.DB == p.DB && c.Keys == p.Keys && c.Audit == p.Audit &&
		c.Engine != nil && c.Engine.DB == c.DB && c.Service != nil && c.Service.DB == c.DB &&
		c.Service.Engine == c.Engine && c.API != nil && c.API.Service == c.Service && c.API.Auth == p.Auth
}

func (r *Registry) Resolve(id TenantID) (*Cell, error) {
	if r == nil || id == "" {
		return nil, ErrUnavailable
	}
	c := r.cells[id]
	if !wired(r.platform, c) || c.ID != id {
		return nil, ErrUnavailable
	}
	return c, nil
}
