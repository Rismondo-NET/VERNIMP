package authn

import (
	"context"
	"database/sql"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// AssignTenantNetworks replaces the networks of an added tenant. The caller has
// compared them with the other tenants and puts them into force afterwards.
func (s *Service) AssignTenantNetworks(ctx context.Context, token, active, target string, next store.TenantAssignment) error {
	return s.registryChange(ctx, token, active, func(tx *sql.Tx, actor string) error {
		return s.assignNetworks(ctx, tx, actor, target, next)
	})
}

func (s *Service) assignNetworks(ctx context.Context, tx *sql.Tx, actor, target string, next store.TenantAssignment) error {
	before, err := store.GetTenantAssignment(ctx, tx, target)
	damaged := errors.Is(err, store.ErrDamagedNetworks)
	if err != nil && !damaged {
		return err
	}
	if err := store.SetTenantAssignment(ctx, tx, target, next, s.Clock.Now()); err != nil {
		return err
	}
	e := networksChanged(actor, target, before, next)
	if damaged {
		e.Detail["before"] = []string{"damaged"}
	}
	return s.Audit.AppendTx(ctx, tx, e)
}

func networksChanged(actor, target string, before, next store.TenantAssignment) audit.Event {
	return audit.Event{Actor: actor, Action: audit.TenantNetworksChanged, ObjectType: "tenant", ObjectID: target,
		Detail: map[string]any{"correlationId": store.NewID("pair"), "before": describeNetworks(before), "after": describeNetworks(next)}}
}

func describeNetworks(a store.TenantAssignment) []string {
	out := []string{}
	for _, n := range a.Networks {
		use := "agents"
		if n.Connections {
			use = "agents and connections"
		}
		out = append(out, netguard.FormatEntry(n.Prefix)+" "+n.Environment+" "+use)
	}
	for _, r := range a.Resolvers {
		out = append(out, r.String()+" DNS server")
	}
	return out
}
