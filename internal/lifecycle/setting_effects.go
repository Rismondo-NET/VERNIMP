package lifecycle

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// SettingEffects says what stops working here when the installation uses the
// environments in next. For a tenant only its name and numbers are given: the
// names of its objects are none of the installation's business.
func (s *Service) SettingEffects(ctx context.Context, next authz.Environments, tenant string) ([]string, error) {
	q := s.DB.SQL()
	var lines []string
	add := func(names []string, one, many, consequence string) {
		if len(names) == 0 {
			return
		}
		what := one
		if len(names) != 1 {
			what = many
		}
		text := fmt.Sprintf("%d %s %s", len(names), what, consequence)
		if tenant != "" {
			text = "Tenant " + tenant + ": " + text
		} else {
			shown := names[:min(len(names), 5)]
			text += " " + strings.Join(shown, ", ")
			if more := len(names) - len(shown); more > 0 {
				text += fmt.Sprintf(" and %d more", more)
			}
		}
		lines = append(lines, text+".")
	}

	state, err := s.deviceState(ctx, q, false)
	if err != nil {
		return nil, err
	}
	kept, paused := map[string][]netip.Prefix{}, []string{}
	now := &Service{Environments: next}
	for _, value := range state.order {
		if entry := state.entries[value]; entry.state == "allowed" {
			if now.deviceOwners(state, entry.env, entry.env, entry.network).reason != "" {
				paused = append(paused, value)
			} else {
				kept[entry.env] = append(kept[entry.env], entry.network)
			}
		}
	}
	add(paused, "address added under Device networks is paused, because the new lists contain it:", "addresses added under Device networks are paused, because the new lists contain them:", "")

	connections, err := store.ListConnectionProfiles(ctx, q)
	if err != nil {
		return nil, err
	}
	var unreachable []string
	for _, p := range connections {
		addr, err := netip.ParseAddr(p.Host)
		if err != nil || !s.Environments.Devices(p.Environment).Allows(p.Host, addr) {
			continue // a name is resolved and checked at every connection
		}
		allowed := *next.InstalledDevices(p.Environment)
		allowed.Direct = append(slices.Clone(allowed.Direct), kept[p.Environment]...)
		if !allowed.Allows(p.Host, addr) {
			unreachable = append(unreachable, p.Name)
		}
	}
	add(unreachable, "connection", "connections", "can no longer be reached, because no network contains the address:")

	cas, err := store.ListCAProfiles(ctx, q)
	if err != nil {
		return nil, err
	}
	usable := func(envs authz.Environments, ca store.CAProfile) bool {
		if ca.PrivateDirectory {
			if _, listed := envs.PrivateACMEPolicy(ca.DirectoryURL); !listed {
				return false
			}
		}
		return envs.CheckStaging(ca.Environment, ca.DirectoryURL) == nil && envs.CheckCAProfile(ctx, q, ca) == nil
	}
	var refused []string
	for _, ca := range cas {
		if usable(s.Environments, ca) && !usable(next, ca) {
			refused = append(refused, ca.Name)
		}
	}
	add(refused, "certificate authority", "certificate authorities", "can no longer issue, because the settings no longer list the directory or trust anchor:")

	zones, err := store.ListDNSProfiles(ctx, q)
	if err != nil {
		return nil, err
	}
	var changed []string
	for _, p := range zones {
		d, err := s.DNS.Lookup(p.Provider)
		if err == nil && s.Environments.CheckDNS(p.Environment, d.LabOnly, p.Zones) == nil && next.CheckDNS(p.Environment, d.LabOnly, p.Zones) != nil {
			changed = append(changed, p.Name)
		}
	}
	add(changed, "DNS connection", "DNS connections", "can no longer be used, because the environment no longer matches the zones:")
	return lines, nil
}

// heldByChange are the addresses added in the console that no longer fit after
// a reviewed change of the installation's lists. The others stay allowed.
func (s *Service) heldByChange(ctx context.Context, q store.Querier) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT address,environment,state FROM device_addresses ORDER BY address`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	state := deviceState{entries: map[string]deviceEntry{}}
	for rows.Next() {
		var value string
		var entry deviceEntry
		if err := rows.Scan(&value, &entry.env, &entry.state); err != nil {
			return nil, err
		}
		if entry.network, err = netguard.ParsePrivateNetwork(value); err != nil {
			return nil, err
		}
		state.entries[value], state.order = entry, append(state.order, value)
	}
	var held []string
	for _, value := range state.order {
		if e := state.entries[value]; e.state == "allowed" && s.deviceOwners(state, e.env, e.env, e.network).reason != "" {
			held = append(held, value)
		}
	}
	return held, rows.Err()
}
