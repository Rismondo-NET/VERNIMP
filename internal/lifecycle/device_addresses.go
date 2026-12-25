package lifecycle

import (
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Both limits count entries, not addresses: a network is one entry.
const (
	deviceAddressLimit = 256
	deviceChangeLimit  = 32
)

// deviceOrder is the order of the lists in the console.
var deviceOrder = []string{store.EnvProduction, store.EnvStaging, store.EnvLab}

var deviceEnvironments = map[string]string{store.EnvProduction: "Production", store.EnvStaging: "Staging", store.EnvLab: "Lab"}

type DeviceAddressView struct {
	Revision     string                         `json:"revision"`
	Environments map[string]*DeviceAddressGroup `json:"environments"`
	Limit        int                            `json:"limit"`
	// Entries is every address and network of the installation and the console
	// in one list, with the saved objects that use an address inside it.
	Entries []DeviceAddressEntry `json:"entries"`
	// Other is every saved object that this server cannot reach: its name has no
	// address, or it leads to one that is not listed in its environment.
	Other []DeviceAddressUse `json:"other"`
}

type DeviceAddressEntry struct {
	Address     string `json:"address"`
	Environment string `json:"environment"`
	Source      string `json:"source"` // installation, assigned to the tenant, or console
	State       string `json:"state"`  // allowed, held or removed
	// AgentsOnly: hosts with an agent may report from here, but this server
	// does not connect to it for the tenant.
	AgentsOnly bool               `json:"agentsOnly,omitempty"`
	Uses       []DeviceAddressUse `json:"uses"`
}

type DeviceAddressGroup struct {
	Installed []string           `json:"installed"`
	Allowed   []string           `json:"allowed"`
	Held      []string           `json:"held"`
	Uses      []DeviceAddressUse `json:"uses"`
}

type DeviceAddressUse struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	Host string `json:"host"`
	// Environment is empty for an agent that is not assigned yet.
	Environment string `json:"environment"`
	// Problem is no_address, not_listed, agents_only or loopback for an object
	// in Other. Address is the one that is refused.
	Problem string `json:"problem,omitempty"`
	Address string `json:"address,omitempty"`
	// allowLoopback is the choice saved in the connection.
	allowLoopback bool
}

type DeviceAddressChange struct {
	FromEnvironment string   `json:"fromEnvironment,omitempty"`
	Revision        string   `json:"revision"`
	Environment     string   `json:"environment"`
	Action          string   `json:"action"`
	Addresses       []string `json:"addresses"`
}

type DeviceAddressQuery struct {
	Environment   string `json:"environment"`
	Host          string `json:"host"`
	AllowLoopback bool   `json:"allowLoopback"`
}

type DeviceAddressAnswer struct {
	MoveFrom string `json:"moveFrom,omitempty"`
	Address  string `json:"address"`
	Status   string `json:"status"`
	Reason   string `json:"reason,omitempty"`
}

type DeviceAddressCheck struct {
	DeviceAddressView
	Answers []DeviceAddressAnswer `json:"answers"`
}

type deviceEntry struct {
	env, state string
	network    netip.Prefix
}

type deviceState struct {
	view    DeviceAddressView
	lists   authz.DeviceLists
	entries map[string]deviceEntry
	order   []string                // keys of entries in address order
	names   map[string][]netip.Addr // where saved DNS names lead now; nil if not looked up
	last    string
}

func deviceDigest(value any) string {
	data, _ := json.Marshal(value) // only strings, structs, slices and maps with string keys
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func defaultsDigest(envs authz.Environments) string {
	baseline := map[string][]string{}
	for _, env := range environmentOrder {
		baseline[env] = envs.InstalledDevices(env).Strings()
	}
	return deviceDigest([]any{baseline, envs.PrivateACMEDirectories})
}

// LoadDeviceAddresses runs once after audit verification and before any listeners
// or jobs start. Do not silently layer old grants on a changed installation.
// Returning the host files to an earlier state does not reactivate held grants.
//
// A change that an administrator reviewed in the server settings is the
// exception: DevicesBefore holds the lists it was compared with, and only the
// addresses that conflict with the new lists are held.
func (s *Service) LoadDeviceAddresses(ctx context.Context) error {
	digest := defaultsDigest(s.Environments)
	var current deviceState
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		var before string
		if err := tx.QueryRowContext(ctx, `SELECT defaults_digest FROM device_address_policy WHERE singleton=1`).Scan(&before); err != nil {
			return err
		}
		if before != digest {
			reason := "installation defaults changed"
			var n int64
			if s.DevicesBefore != nil && before == defaultsDigest(*s.DevicesBefore) {
				reason = "server settings changed"
				held, err := s.heldByChange(ctx, tx)
				if err != nil {
					return err
				}
				for _, address := range held {
					if _, err := tx.ExecContext(ctx, `UPDATE device_addresses SET state='defaults' WHERE address=?`, address); err != nil {
						return err
					}
				}
				n = int64(len(held))
			} else {
				res, err := tx.ExecContext(ctx, `UPDATE device_addresses SET state='defaults' WHERE state='allowed'`)
				if err != nil {
					return err
				}
				if n, err = res.RowsAffected(); err != nil {
					return err
				}
			}
			if _, err := tx.ExecContext(ctx, `UPDATE device_address_policy SET defaults_digest=?,revision=?,last_change='' WHERE singleton=1`, digest, store.NewID("net")); err != nil {
				return err
			}
			if n > 0 {
				if err := s.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "device_addresses.held", ObjectType: "device_addresses", ObjectID: "installation", Detail: map[string]any{"count": n, "reason": reason}}); err != nil {
					return err
				}
			}
		}
		var err error
		current, err = s.deviceState(ctx, tx, false)
		return err
	})
	if err == nil {
		s.Environments.LiveDevices.Publishing(current.lists)(true)
	}
	return err
}

func (s *Service) deviceState(ctx context.Context, q store.Querier, withUses bool) (deviceState, error) {
	state := deviceState{
		view:    DeviceAddressView{Limit: deviceAddressLimit, Environments: map[string]*DeviceAddressGroup{}},
		lists:   authz.DeviceLists{Addresses: map[string]*netguard.AddressList{}},
		entries: map[string]deviceEntry{},
	}
	var revision string
	if err := q.QueryRowContext(ctx, `SELECT revision,last_change FROM device_address_policy WHERE singleton=1`).Scan(&revision, &state.last); err != nil {
		return state, err
	}
	for _, env := range environmentOrder {
		list := s.Environments.InstalledDevices(env)
		state.lists.Addresses[env] = list
		state.view.Environments[env] = &DeviceAddressGroup{Installed: list.Strings(), Allowed: []string{}, Held: []string{}, Uses: []DeviceAddressUse{}}
	}
	rows, err := q.QueryContext(ctx, `SELECT address,environment,state FROM device_addresses ORDER BY address`)
	if err != nil {
		return state, err
	}
	defer rows.Close()
	for rows.Next() {
		var value string
		var entry deviceEntry
		if err := rows.Scan(&value, &entry.env, &entry.state); err != nil {
			return state, err
		}
		entry.network, err = netguard.ParsePrivateNetwork(value)
		group := state.view.Environments[entry.env]
		if err != nil || group == nil {
			return state, errors.New("invalid saved device address")
		}
		state.entries[value] = entry
		state.order = append(state.order, value)
		state.lists.Reserved.Prefixes = append(state.lists.Reserved.Prefixes, entry.network)
		switch entry.state {
		case "allowed":
			if len(group.Allowed) >= deviceAddressLimit {
				return state, errors.New("saved device addresses conflict with server settings")
			}
			group.Allowed = append(group.Allowed, value)
			list := state.lists.Addresses[entry.env]
			list.Direct = append(list.Direct, entry.network)
		case "restore", "defaults":
			group.Held = append(group.Held, value)
		case "removed":
		default:
			return state, errors.New("invalid device address state")
		}
	}
	if err := rows.Err(); err != nil {
		return state, err
	}
	// Only one environment may hold an address, whatever row came first. A row
	// does not conflict with itself, so it is checked like one that moves.
	for _, value := range state.order {
		if e := state.entries[value]; e.state == "allowed" && s.deviceOwners(state, e.env, e.env, e.network).reason != "" {
			return state, errors.New("saved device addresses conflict with server settings")
		}
	}
	slices.SortFunc(state.order, func(a, b string) int { return compareNetworks(state.entries[a].network, state.entries[b].network) })
	if withUses {
		if err := state.loadUses(ctx, q, store.Ms(s.Clock.Now()), s.serverConnects); err != nil {
			return state, err
		}
		state.view.Revision = deviceDigest([]any{revision, state.view.Environments})
		s.listDevices(&state)
	}
	return state, nil
}

func compareNetworks(a, b netip.Prefix) int {
	return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
}

// usesInside returns the uses whose saved host is an address in network. A
// use saved with a DNS name is never inside: the name can change its answer.
func usesInside(uses []DeviceAddressUse, network netip.Prefix) []DeviceAddressUse {
	out := []DeviceAddressUse{}
	for _, use := range uses {
		if addr, err := netip.ParseAddr(use.Host); err == nil && network.Contains(addr.Unmap()) {
			out = append(out, use)
		}
	}
	return out
}

// addresses is where host leads. known is false for a name nobody looked up.
func (d *deviceState) addresses(host string) (out []netip.Addr, known bool) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr}, true
	}
	out, known = d.names[host]
	return out, known
}

func (use DeviceAddressUse) isAgent() bool {
	return use.Kind == "agent" || use.Kind == "enrollment" || use.Kind == "unassigned agent"
}

// usesReaching returns the uses with an address in list, also through a name
// that leads there now. It is for display: what a change may do never depends
// on an answer of a DNS server.
func (d *deviceState) usesReaching(uses []DeviceAddressUse, list netguard.AddressList) []DeviceAddressUse {
	out := []DeviceAddressUse{}
	for _, use := range uses {
		if at, _ := d.addresses(use.Host); slices.ContainsFunc(at, func(a netip.Addr) bool { return list.Allows(use.Host, a) }) {
			out = append(out, use)
		}
	}
	return out
}

// refused is the first address of a use that its own connection would refuse
// with list in env, or no address. Every address has to be allowed.
func (s *Service) refused(d *deviceState, env string, use DeviceAddressUse, list *netguard.AddressList) (netip.Addr, error) {
	policy := s.Environments.DevicePolicy(env, use.allowLoopback)
	if use.isAgent() {
		policy = s.Environments.AgentPolicy(env)
	}
	policy.Within = list
	at, _ := d.addresses(use.Host)
	for _, a := range at {
		if err := policy.Check(use.Host, a); err != nil {
			return a, err
		}
	}
	return netip.Addr{}, nil
}

// lookUpNames finds out where the saved DNS names lead now.
func (s *Service) lookUpNames(ctx context.Context, state *deviceState) error {
	var found []NetworkUse
	for _, group := range state.view.Environments {
		for _, use := range group.Uses {
			if _, err := netip.ParseAddr(use.Host); err != nil && !slices.ContainsFunc(found, func(u NetworkUse) bool { return u.host == use.Host }) {
				found = append(found, NetworkUse{host: use.Host})
			}
		}
	}
	if err := s.resolveUses(ctx, found); err != nil {
		return err
	}
	state.names = map[string][]netip.Addr{}
	for _, u := range found {
		state.names[u.host] = nil
		if u.Unresolved || s.Environments.Restricted() && s.hiddenName(u.host, u.Addresses, nil) {
			continue
		}
		for _, a := range u.Addresses {
			state.names[u.host] = append(state.names[u.host], a)
		}
	}
	s.listDevices(state)
	return nil
}

func (s *Service) listDevices(state *deviceState) {
	state.view.Entries, state.view.Other = []DeviceAddressEntry{}, []DeviceAddressUse{}
	for _, env := range deviceOrder {
		uses := state.view.Environments[env].Uses
		installed := s.Environments.InstalledDevices(env).Networks()
		source := "installation"
		if s.Environments.Restricted() {
			source = "assigned"
		}
		slices.SortFunc(installed, compareNetworks)
		agents := slices.DeleteFunc(slices.Clone(uses), func(use DeviceAddressUse) bool { return !use.isAgent() })
		for _, network := range installed {
			entry := DeviceAddressEntry{Address: netguard.FormatEntry(network), Environment: env, Source: source, State: "allowed",
				AgentsOnly: s.agentsOnly(env, network)}
			served := uses
			if entry.AgentsOnly {
				served = agents
			}
			entry.Uses = state.usesReaching(served, netguard.AddressList{Prefixes: []netip.Prefix{network}})
			state.view.Entries = append(state.view.Entries, entry)
		}
		for _, value := range state.order {
			entry := state.entries[value]
			if entry.env != env {
				continue
			}
			shown := entry.state
			if shown == "restore" || shown == "defaults" {
				shown = "held"
			}
			state.view.Entries = append(state.view.Entries, DeviceAddressEntry{Address: value, Environment: env,
				Source: "console", State: shown, Uses: state.usesReaching(uses, netguard.AddressList{Direct: []netip.Prefix{entry.network}})})
		}
		for _, use := range uses {
			if at, known := state.addresses(use.Host); known && len(at) == 0 {
				use.Problem = "no_address"
			} else if a, err := s.refused(state, env, use, state.lists.Addresses[env]); err != nil {
				use.Problem, use.Address = "not_listed", a.Unmap().String()
				if s.Environments.AgentsOnly(env, a) {
					use.Problem = "agents_only"
				} else if errors.Is(err, netguard.ErrLoopback) {
					use.Problem = "loopback"
				}
			}
			if use.Problem != "" && !slices.Contains(state.view.Other, use) {
				state.view.Other = append(state.view.Other, use)
			}
		}
	}
	// An unassigned agent is offered to every environment: one list is enough.
	state.view.Other = slices.DeleteFunc(state.view.Other, func(use DeviceAddressUse) bool {
		return use.Environment == "" && use.Problem != "no_address" && slices.ContainsFunc(deviceOrder, func(env string) bool {
			_, err := s.refused(state, env, use, state.lists.Addresses[env])
			return err == nil
		})
	})
}

// serverConnects reports whether this server itself connects to the address of
// a connection. Those of an agent, of a cloud service or of the console have none.
func (s *Service) serverConnects(adapter string) bool {
	a, err := s.Adapters.Get(adapter)
	if err != nil {
		return false
	}
	m := a.Manifest()
	return m.Connection == nil && !m.Capabilities.InProcess && !m.Capabilities.AsyncExternalActor
}

// Show every potential user of a changed list without resolving unrelated
// names. The review version includes those users, so a new enrollment or
// changed check destination requires reviewing the current impact.
func (d *deviceState) loadUses(ctx context.Context, q store.Querier, now int64, connects func(adapter string) bool) error {
	rows, err := q.QueryContext(ctx, `
        SELECT environment,'connection',name,host,adapter,allow_loopback FROM connection_profiles WHERE host<>''
        UNION ALL SELECT p.environment,'check',c.name,json_extract(e.value,'$.host'),'',p.allow_loopback
        FROM bindings b JOIN consumers c ON c.id=b.consumer_id JOIN connection_profiles p ON p.id=b.connection_profile_id,
        json_each(b.endpoints) e WHERE json_extract(e.value,'$.host') IS NOT NULL
        UNION ALL SELECT environment,'agent',hostname,address,'',0 FROM worker_hosts WHERE environment_unassigned=0 AND state<>'revoked'
        UNION ALL SELECT environment,'enrollment',hostname,address,'',0 FROM worker_enrolments WHERE expires_ms>?
        UNION ALL SELECT '','unassigned agent',hostname,address,'',0 FROM worker_hosts WHERE environment_unassigned=1 AND state='pending'
        ORDER BY 1,2,3,4`, now)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var env, adapter string
		var use DeviceAddressUse
		if err := rows.Scan(&env, &use.Kind, &use.Name, &use.Host, &adapter, &use.allowLoopback); err != nil {
			return err
		}
		if use.Kind == "connection" && !connects(adapter) {
			continue
		}
		if env == "" && use.Kind == "unassigned agent" {
			for _, group := range d.view.Environments {
				group.Uses = append(group.Uses, use)
			}
			continue
		}
		group := d.view.Environments[env]
		if group == nil {
			return errors.New("unknown device environment")
		}
		use.Environment = env
		group.Uses = append(group.Uses, use)
	}
	return rows.Err()
}

// deviceFinding says why a network cannot belong to an environment. overlaps
// is what stands in the way, so that a review can offer the rest of the network.
// moveFrom names the environment that holds exactly this entry and can give it up.
type deviceFinding struct {
	reason   string
	overlaps []netip.Prefix
	moveFrom string
}

func (f *deviceFinding) add(network netip.Prefix, format string, args ...any) {
	if f.reason == "" {
		f.reason = fmt.Sprintf(format, args...)
	}
	f.overlaps = append(f.overlaps, network)
}

// deviceOwners checks network for env against the installation, the saved rows
// and the private certificate authorities. An overlap between environments is
// always a conflict. There is no precedence between a wide and a narrow entry:
// every row means what it says, and removing a narrow row never hands its
// addresses to another environment. The row of network in from is network itself.
func (s *Service) deviceOwners(state deviceState, env, from string, network netip.Prefix) deviceFinding {
	var f deviceFinding
	covered, taken := "The installation already lists %s in %s.", "The installation lists %s in %s."
	if s.Environments.Restricted() {
		covered = "The platform administrator already assigned %s to this tenant in %s."
		taken = "The platform administrator assigned %s to this tenant in %s."
	}
	for _, other := range deviceOrder {
		for _, installed := range s.Environments.InstalledDevices(other).Networks() {
			switch {
			case other == env && netguard.CoversNetwork(installed, network):
				f.add(network, covered, netguard.FormatEntry(installed), deviceEnvironments[env])
			case other != env && installed.Overlaps(network):
				f.add(installed, taken, netguard.FormatEntry(installed), deviceEnvironments[other])
			}
		}
	}
	for _, value := range state.order {
		entry := state.entries[value]
		if !entry.network.Overlaps(network) || (from != "" && entry.env == from && entry.network == network) {
			continue
		}
		name := deviceEnvironments[entry.env]
		switch {
		case entry.env == env:
			if entry.state == "allowed" && netguard.CoversNetwork(entry.network, network) {
				f.add(network, "%s is already allowed in %s.", value, name)
			}
		case entry.state == "removed":
			f.add(entry.network, "%s was removed from %s and stays reserved there. Release it under Reserved addresses, or move it.", value, name)
		case entry.state == "allowed":
			f.add(entry.network, "%s belongs to %s.", value, name)
		default:
			f.add(entry.network, "%s is paused in %s. Review it there first.", value, name)
		}
	}
	for _, value := range s.Environments.PrivateACMEDirectories {
		// A production network may include the CA, as the installation file
		// may. The address alone is no device, and no test network holds it.
		addr, err := netip.ParseAddr(value)
		if err == nil && network.Contains(addr) && (network.IsSingleIP() || env != store.EnvProduction) {
			f.add(netip.PrefixFrom(addr, addr.BitLen()), "%s is reserved for a private certificate authority.", addr)
		}
	}
	return f
}

// deviceConflict adds the saved uses to deviceOwners, for a change. from is set
// for a move. Then a saved use in either environment is a conflict: a machine can
// change identity when an IP is reused. Never move a saved connection,
// enrollment, agent, or check along with the address.
func (s *Service) deviceConflict(state deviceState, env, from string, network netip.Prefix) deviceFinding {
	f := s.deviceOwners(state, env, from, network)
	for _, other := range deviceOrder {
		if other == env && from == "" {
			continue
		}
		for _, use := range usesInside(state.view.Environments[other].Uses, network) {
			if from == "" && use.Environment == "" {
				continue
			}
			addr, _ := netip.ParseAddr(use.Host)
			addr = addr.Unmap()
			where := "an unassigned network"
			if use.Environment != "" {
				where = deviceEnvironments[use.Environment]
			}
			if from != "" {
				f.add(netip.PrefixFrom(addr, addr.BitLen()), "The %s %q uses %s in %s. Update it before moving the address.", use.Kind, use.Name, addr, where)
			} else {
				f.add(netip.PrefixFrom(addr, addr.BitLen()), "An existing %s uses %s in %s.", use.Kind, addr, where)
			}
		}
	}
	return f
}

// deviceRestriction is deviceConflict for a change an administrator proposes.
func (s *Service) deviceRestriction(state deviceState, env string, network netip.Prefix) deviceFinding {
	if s.outsideTenant(env, network) {
		return deviceFinding{reason: s.outsideReason(env, network)}
	}
	f := s.deviceConflict(state, env, "", network)
	if entry, ok := state.entries[netguard.FormatEntry(network)]; ok && entry.env != env && s.moveRestriction(state, entry.env, env, network) == "" {
		f.moveFrom = entry.env
	}
	return f
}

// outsideTenant tells the tenant's administrator what every connection would
// say anyway. It never names the ranges the provider assigned.
func (s *Service) outsideTenant(env string, network netip.Prefix) bool {
	scope := s.Environments.TenantNetworks
	return scope != nil && !scope.Networks().Covers(netguard.PurposeDevice, env, network)
}

// agentsOnly reports whether network is assigned to the tenant, but not for
// connections from this server. A public entry of the installation is neither.
func (s *Service) agentsOnly(env string, network netip.Prefix) bool {
	return s.Environments.Restricted() && s.outsideTenant(env, network) &&
		s.Environments.TenantNetworks.Networks().Covers(netguard.PurposeAgent, env, network)
}

func (s *Service) outsideReason(env string, network netip.Prefix) string {
	if s.agentsOnly(env, network) {
		return "This network is assigned to the tenant for computers with an agent only. The server does not connect to it."
	}
	if !s.Environments.Restricted() {
		return "This network is not available to this tenant. Ask the platform administrator."
	}
	return "This is outside the networks of this tenant."
}

func (s *Service) moveRestriction(state deviceState, from, to string, network netip.Prefix) string {
	entry, found := state.entries[netguard.FormatEntry(network)]
	if !found || entry.env != from {
		return "Only addresses added to the selected source environment in the console can move."
	}
	if entry.state != "allowed" && entry.state != "removed" {
		return "Review this paused address in Device addresses before moving it."
	}
	if s.outsideTenant(to, network) {
		return s.outsideReason(to, network)
	}
	return s.deviceConflict(state, to, from, network).reason
}

// releaseRestriction guards the end of a reservation. An agent that was once
// reviewed for one address keeps that review: without the reservation it would
// be admitted again, so it has to go first.
func (s *Service) releaseRestriction(state deviceState, env string, network netip.Prefix) string {
	if entry, ok := state.entries[netguard.FormatEntry(network)]; !ok || entry.env != env || entry.state != "removed" {
		return "Only an address that was removed in this environment can be released."
	}
	for _, other := range deviceOrder {
		for _, use := range usesInside(state.view.Environments[other].Uses, network) {
			if use.Kind == "agent" {
				return fmt.Sprintf("The agent %q uses %s in %s. Revoke the agent before releasing the address.", use.Name, use.Host, deviceEnvironments[other])
			}
		}
	}
	return ""
}

// replacedBy lists the rows of env that lie inside network. Allowing the
// network makes them redundant, whatever their state was.
func (d deviceState) replacedBy(env string, network netip.Prefix) []string {
	var out []string
	for _, value := range d.order {
		if e := d.entries[value]; e.env == env && e.network != network && netguard.CoversNetwork(network, e.network) {
			out = append(out, value)
		}
	}
	return out
}

// roomFor refuses a change that leaves env with too many active entries. Entries
// that a new network replaces make room.
func (d deviceState) roomFor(action, env string, networks []netip.Prefix) error {
	if action != "allow" && action != "move" {
		return nil
	}
	active := len(d.view.Environments[env].Allowed) + len(networks)
	for _, network := range networks {
		if action == "allow" {
			for _, inside := range d.replacedBy(env, network) {
				if d.entries[inside].state == "allowed" {
					active--
				}
			}
		}
	}
	if active > deviceAddressLimit {
		return invalid("allow at most %d addresses and networks in one environment", deviceAddressLimit)
	}
	return nil
}

func (a Acting) deviceAdmin(ctx context.Context, q store.Querier) error {
	if approval.IsMCP(ctx) {
		return authz.ErrRole
	}
	return requireGlobalAdministrator(ctx, q, a.who.ID)
}

func (a Acting) DeviceAddresses(ctx context.Context) (DeviceAddressView, error) {
	if err := a.allow(authz.Manage); err != nil {
		return DeviceAddressView{}, err
	}
	state, err := a.reviewDeviceAddresses(ctx)
	if err == nil {
		err = a.s.lookUpNames(ctx, &state)
	}
	return state.view, err
}

func (a Acting) reviewDeviceAddresses(ctx context.Context) (deviceState, error) {
	var state deviceState
	err := a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := a.deviceAdmin(ctx, tx); err != nil {
			return err
		}
		var err error
		state, err = a.s.deviceState(ctx, tx, true)
		return err
	})
	return state, err
}

// CheckDeviceAddress is the only DNS preview. Only the authenticated global
// administrator gets the answers. There is no token, dial or device request.
func (a Acting) CheckDeviceAddress(ctx context.Context, in DeviceAddressQuery) (DeviceAddressCheck, error) {
	var out DeviceAddressCheck
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return out, err
	}
	if err := errors.Join(checkEnvironment(in.Environment), checkLoopback(in.Environment, in.AllowLoopback)); err != nil {
		return out, err
	}
	if !validHostName(in.Host) || strings.Contains(in.Host, "%") {
		return out, invalid("enter a management host or IP address without a port")
	}
	s := a.s
	if err := a.deviceAdmin(ctx, s.DB.SQL()); err != nil {
		return out, err
	}
	host := normalHost(in.Host)
	event := audit.Event{Actor: a.who.ID, Action: "device_addresses.check.intended", ObjectType: "device_addresses", ObjectID: in.Environment, Detail: map[string]any{"host": host}}
	if err := s.Audit.Append(ctx, event); err != nil {
		return out, err
	}
	bounded, cancel := clock.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	answers, err := s.Guard.Resolve(bounded, host)
	hidden := s.Environments.Restricted() && s.hiddenName(host, answers, err)
	event.Action = "device_addresses.check.outcome"
	event.Outcome = audit.OutcomeOK
	if hidden || err != nil || len(answers) > deviceChangeLimit {
		event.Outcome = audit.OutcomeFailed
	}
	if auditErr := s.Audit.Append(ctx, event); auditErr != nil {
		return out, auditErr
	}
	if hidden {
		return out, invalid("this name did not resolve to an address in the networks of this tenant. Check the name, or enter the IP address")
	}
	if err != nil {
		return out, invalid("this name did not resolve on the server. Check the management host and DNS")
	}
	if len(answers) > deviceChangeLimit {
		return out, invalid("this host has too many addresses. Use a more specific name or an IP address")
	}
	state, err := a.reviewDeviceAddresses(ctx)
	if err == nil {
		err = s.lookUpNames(ctx, &state)
	}
	if err != nil {
		return out, err
	}
	out.DeviceAddressView = state.view
	policy := s.Environments.DevicePolicy(in.Environment, in.AllowLoopback)
	policy.Within = state.lists.Addresses[in.Environment]
	seen := map[string]bool{}
	for _, addr := range answers {
		ip := addr.Unmap()
		if seen[ip.String()] {
			continue
		}
		seen[ip.String()] = true
		result := DeviceAddressAnswer{Address: ip.String(), Status: "allowed"}
		if policy.Check(host, addr) != nil {
			result.Status = "blocked"
			if network, err := netguard.ParsePrivateNetwork(ip.String()); err != nil {
				result.Reason = "Only private addresses that pass the server’s safety checks can be added."
			} else if f := s.deviceRestriction(state, in.Environment, network); f.reason != "" {
				result.Reason = f.reason
				if f.moveFrom != "" && len(state.view.Environments[in.Environment].Allowed) >= deviceAddressLimit {
					result.Reason = "Remove unused addresses in the destination before moving this IP."
				} else {
					result.MoveFrom = f.moveFrom
				}
				if entry, ok := state.entries[ip.String()]; ok && f.moveFrom == "" && entry.env != in.Environment {
					result.Reason = s.moveRestriction(state, entry.env, in.Environment, network)
				}
			} else {
				result.Status = "available"
			}
		}
		out.Answers = append(out.Answers, result)
	}
	return out, nil
}

// hiddenName reports whether the answer for a DNS name must not be told apart
// from an unknown name. The server asks the DNS servers of the provider: a
// tenant may learn neither a private address outside its networks nor that such
// a name exists.
func (s *Service) hiddenName(host string, answers []netip.Addr, err error) bool {
	if _, literal := netip.ParseAddr(host); literal == nil {
		return false
	}
	networks := s.Environments.TenantNetworks.Networks()
	return err != nil || slices.ContainsFunc(answers, func(a netip.Addr) bool {
		return !slices.ContainsFunc(deviceOrder, func(env string) bool { return networks.Allows(netguard.PurposeAgent, env, a) == nil })
	})
}

func (in DeviceAddressChange) checkAction() error {
	switch in.Action {
	case "move":
		if checkEnvironment(in.FromEnvironment) != nil || in.FromEnvironment == in.Environment {
			return invalid("choose two different environments to move addresses")
		}
	case "allow", "remove", "release":
		if in.FromEnvironment != "" {
			return invalid("only a move has a source environment")
		}
	default:
		return invalid("choose Allow, Move, Remove or Release")
	}
	return nil
}

// A change is one explicit delta. It never replaces a list or interprets a
// DNS name as permission. A replay of the last identical, confirmed delta
// returns the current lists without a second write or audit entry.
func (a Acting) ChangeDeviceAddresses(ctx context.Context, in DeviceAddressChange) (DeviceAddressView, error) {
	var out DeviceAddressView
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return out, err
	}
	if err := checkEnvironment(in.Environment); err != nil {
		return out, err
	}
	if len(in.Addresses) == 0 || len(in.Addresses) > deviceChangeLimit || len(in.Revision) != 64 {
		return out, invalid("choose 1 to %d addresses or networks from a current review", deviceChangeLimit)
	}
	if err := in.checkAction(); err != nil {
		return out, err
	}
	s := a.s
	if s.Environments.LiveDevices == nil {
		return out, conflictf("device address settings are unavailable")
	}
	change := deviceDigest([]any{a.who.ID, in})
	var publish func(bool)
	var shown deviceState
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := a.deviceAdmin(ctx, tx); err != nil {
			return err
		}
		if err := s.checkRestoreIn(ctx, tx); err != nil {
			return err
		}
		if err := approval.RequireConfirmation(ctx, tx, s.Clock.Now(), "device_addresses.change"); err != nil {
			return err
		}
		state, err := s.deviceState(ctx, tx, true)
		if err != nil {
			return err
		}
		if state.last == change {
			shown = state
			return nil
		}
		if in.Revision != state.view.Revision {
			return conflictf("the device addresses or their uses changed. Review the current list and try again")
		}
		group := state.view.Environments[in.Environment]
		var addresses, reactivated, replaced []string
		var networks []netip.Prefix
		for i, value := range in.Addresses {
			network, err := netguard.ParsePrivateNetwork(value)
			if err != nil {
				return invalid("entry %d: enter a private address or network in the form a review returns. %s", i+1, netguardReason(err))
			}
			if slices.ContainsFunc(networks, network.Overlaps) {
				return invalid("entry %d repeats or overlaps an earlier entry", i+1)
			}
			networks = append(networks, network)
			addresses = append(addresses, value)
			switch in.Action {
			case "move":
				if reason := s.moveRestriction(state, in.FromEnvironment, in.Environment, network); reason != "" {
					return conflictf("%s: %s", value, reason)
				}
				if state.entries[value].state == "removed" {
					reactivated = append(reactivated, value)
				}
				res, err := tx.ExecContext(ctx, `UPDATE device_addresses SET environment=?,state='allowed'
					 WHERE address=? AND environment=? AND state IN ('allowed','removed')`, in.Environment, value, in.FromEnvironment)
				if err != nil {
					return err
				}
				if count, err := res.RowsAffected(); err != nil || count != 1 {
					return conflictf("the source address changed. Review the current list and try again")
				}
			case "allow":
				if f := s.deviceRestriction(state, in.Environment, network); f.reason != "" {
					return conflictf("entry %d: %s", i+1, f.reason)
				}
				for _, inside := range state.replacedBy(in.Environment, network) {
					if _, err := tx.ExecContext(ctx, `DELETE FROM device_addresses WHERE address=? AND environment=?`, inside, in.Environment); err != nil {
						return err
					}
					replaced = append(replaced, inside)
				}
				if _, err := tx.ExecContext(ctx, `INSERT INTO device_addresses(address,environment,state) VALUES(?,?,'allowed') ON CONFLICT(address) DO UPDATE SET state=excluded.state`, value, in.Environment); err != nil {
					return err
				}
			case "remove":
				if !slices.Contains(group.Allowed, value) && !slices.Contains(group.Held, value) {
					return conflictf("only addresses added in this environment from the console can be removed")
				}
				if _, err := tx.ExecContext(ctx, `UPDATE device_addresses SET state='removed' WHERE address=? AND environment=?`, value, in.Environment); err != nil {
					return err
				}
			case "release":
				if reason := s.releaseRestriction(state, in.Environment, network); reason != "" {
					return conflictf("%s: %s", value, reason)
				}
				if _, err := tx.ExecContext(ctx, `DELETE FROM device_addresses WHERE address=? AND environment=? AND state='removed'`, value, in.Environment); err != nil {
					return err
				}
			}
		}
		if err := state.roomFor(in.Action, in.Environment, networks); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE device_address_policy SET revision=?,last_change=? WHERE singleton=1`, store.NewID("net"), change); err != nil {
			return err
		}
		next, err := s.deviceState(ctx, tx, true)
		if err != nil {
			return err
		}
		detail := map[string]any{"addresses": addresses, "environment": in.Environment, "revision": in.Revision}
		if in.Action == "move" {
			detail["fromEnvironment"] = in.FromEnvironment
			if len(reactivated) > 0 {
				detail["previouslyRemoved"] = reactivated
			}
		}
		if len(replaced) > 0 {
			detail["replaced"] = replaced
		}
		approval.ConfirmationDetail(ctx, detail)
		if err := s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "device_addresses." + in.Action, ObjectType: "device_addresses", ObjectID: in.Environment, Detail: detail}); err != nil {
			return err
		}
		shown = next
		publish = s.Environments.LiveDevices.Publishing(next.lists)
		return nil
	})
	if publish != nil {
		publish(err == nil)
	}
	if err != nil {
		return out, err
	}
	// The change is saved. Without an answer for the names it is still the answer.
	_ = s.lookUpNames(ctx, &shown)
	return shown.view, nil
}
