package tenancy

import (
	"errors"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestResolveRequiresExactRegisteredID(t *testing.T) {
	db := &store.DB{}
	p := &Platform{DB: db, Vault: &vault.Vault{}, Audit: &audit.Writer{}}
	p.Keys = &keystore.Keystore{Vault: p.Vault}
	p.Auth = authn.New(db, clock.Real(), p.Audit)
	p.InternalCA = &internalca.Authority{DB: db, Keys: p.Keys, Audit: p.Audit}
	c := &Cell{ID: Combined, DB: db, Keys: p.Keys, Audit: p.Audit, Engine: &engine.Engine{DB: db}}
	c.Service = &lifecycle.Service{DB: db, Engine: c.Engine}
	c.API = &httpapi.Server{Service: c.Service, Auth: p.Auth}
	r, err := NewRegistry(p, c)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := r.Resolve(Combined); got != c || err != nil {
		t.Fatalf("registered cell not returned: %v", err)
	}
	for _, x := range []struct {
		r  *Registry
		id TenantID
	}{{nil, Combined}, {&Registry{}, Combined}, {r, ""}, {r, "other"}, {r, "Combined"}, {r, " combined"}} {
		if got, err := x.r.Resolve(x.id); got != nil || !errors.Is(err, ErrUnavailable) {
			t.Errorf("lookup of %q did not fail closed: %v", x.id, err)
		}
	}
	for _, change := range []func(*Cell){
		func(c *Cell) { c.ID = "" }, func(c *Cell) { c.ID = "other" },
		func(c *Cell) { c.DB = &store.DB{} }, func(c *Cell) { c.API = nil },
		func(c *Cell) { c.Engine = nil }, func(c *Cell) { c.Service = &lifecycle.Service{} },
	} {
		bad := *c
		change(&bad)
		if got, err := NewRegistry(p, &bad); got != nil || !errors.Is(err, ErrUnavailable) {
			t.Errorf("published an invalid cell: %v", err)
		}
	}
	p.Auth = authn.NewForCell(db, &store.DB{}, clock.Real(), p.Audit)
	c.API.Auth = p.Auth
	if got, err := r.Resolve(Combined); got != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("resolved a cell after its grant binding changed: %v", err)
	}
}
