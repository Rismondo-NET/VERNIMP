package lifecycle

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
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

const (
	deviceAddressLimit = 256
	deviceChangeLimit  = 32
)

type DeviceAddressView struct {
	Revision     string                         `json:"revision"`
	Environments map[string]*DeviceAddressGroup `json:"environments"`
	Limit        int                            `json:"limit"`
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
}

type DeviceAddressChange struct {
	Revision    string   `json:"revision"`
	Environment string   `json:"environment"`
	Action      string   `json:"action"`
	Addresses   []string `json:"addresses"`
}

type DeviceAddressQuery struct {
	Environment   string `json:"environment"`
	Host          string `json:"host"`
	AllowLoopback bool   `json:"allowLoopback"`
}

type DeviceAddressAnswer struct {
	Address string `json:"address"`
	Status  string `json:"status"`
	Reason  string `json:"reason,omitempty"`
}

type DeviceAddressCheck struct {
	DeviceAddressView
	Answers []DeviceAddressAnswer `json:"answers"`
}

type deviceEntry struct{ env, state string }

type deviceState struct {
	view    DeviceAddressView
	lists   authz.DeviceLists
	entries map[string]deviceEntry
	last    string
}

func deviceDigest(value any) string {
	data, _ := json.Marshal(value) // only strings, structs, slices and maps with string keys
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func privateDeviceIP(value string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(value)
	if err != nil || ip.Zone() != "" || ip.Is4In6() || !ip.IsPrivate() || (netguard.Policy{ExactIP: ip, PrivateOnly: true, Hosts: []string{value}}).Check(value, ip) != nil {
		return netip.Addr{}, invalid("enter a single private IPv4 or IPv6 address. Names, ranges, loopback and protected addresses cannot be added")
	}
	return ip, nil
}

// LoadDeviceAddresses runs once after audit verification and before any listeners
// or jobs start. Do not silently layer old grants on a changed installation.
// Returning the host files to an earlier state does not reactivate held grants.
func (s *Service) LoadDeviceAddresses(ctx context.Context) error {
	envs := s.Environments
	baseline := map[string][]string{}
	for _, env := range environmentOrder {
		baseline[env] = envs.InstalledDevices(env).Strings()
	}
	digest := deviceDigest([]any{baseline, envs.PrivateACMEDirectories})
	var current deviceState
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		var before string
		if err := tx.QueryRowContext(ctx, `SELECT defaults_digest FROM device_address_policy WHERE singleton=1`).Scan(&before); err != nil {
			return err
		}
		if before != digest {
			res, err := tx.ExecContext(ctx, `UPDATE device_addresses SET state='defaults' WHERE state='allowed'`)
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return err
			}
			if _, err = tx.ExecContext(ctx, `UPDATE device_address_policy SET defaults_digest=?,revision=?,last_change='' WHERE singleton=1`, digest, store.NewID("net")); err != nil {
				return err
			}
			if n > 0 {
				if err := s.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "device_addresses.held", ObjectType: "device_addresses", ObjectID: "installation", Detail: map[string]any{"count": n, "reason": "installation defaults changed"}}); err != nil {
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
		ip, err := privateDeviceIP(value)
		group := state.view.Environments[entry.env]
		if err != nil || ip.String() != value || group == nil {
			return state, errors.New("invalid saved device address")
		}
		state.entries[value] = entry
		state.lists.Reserved.Prefixes = append(state.lists.Reserved.Prefixes, netip.PrefixFrom(ip, ip.BitLen()))
		switch entry.state {
		case "allowed":
			if reason := s.deviceRestriction(state, entry.env, ip); reason != "" || len(group.Allowed) >= deviceAddressLimit {
				return state, errors.New("saved device addresses conflict with server settings")
			}
			group.Allowed = append(group.Allowed, value)
			list := state.lists.Addresses[entry.env]
			list.Exact = append(list.Exact, ip)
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
	if withUses {
		if err := state.loadUses(ctx, q, store.Ms(s.Clock.Now())); err != nil {
			return state, err
		}
		state.view.Revision = deviceDigest([]any{revision, state.view.Environments})
	}
	return state, nil
}

// Show every potential user of a changed list without resolving unrelated
// names. The review version includes those users, so a new enrollment or
// changed check destination requires reviewing the current impact.
func (d *deviceState) loadUses(ctx context.Context, q store.Querier, now int64) error {
	rows, err := q.QueryContext(ctx, `
        SELECT environment,'connection',name,host FROM connection_profiles WHERE host<>''
        UNION ALL SELECT p.environment,'check',c.name,json_extract(e.value,'$.host')
        FROM bindings b JOIN consumers c ON c.id=b.consumer_id JOIN connection_profiles p ON p.id=b.connection_profile_id,
        json_each(b.endpoints) e WHERE json_extract(e.value,'$.host') IS NOT NULL
        UNION ALL SELECT environment,'agent',hostname,address FROM worker_hosts WHERE environment_unassigned=0 AND state<>'revoked'
        UNION ALL SELECT environment,'enrollment',hostname,address FROM worker_enrolments WHERE expires_ms>?
        UNION ALL SELECT '','unassigned agent',hostname,address FROM worker_hosts WHERE environment_unassigned=1 AND state='pending'
        ORDER BY 1,2,3,4`, now)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var env string
		var use DeviceAddressUse
		if err := rows.Scan(&env, &use.Kind, &use.Name, &use.Host); err != nil {
			return err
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
		group.Uses = append(group.Uses, use)
	}
	return rows.Err()
}

func (s *Service) deviceRestriction(state deviceState, env string, ip netip.Addr) string {
	if entry, ok := state.entries[ip.String()]; ok && entry.env != env {
		return "This address is reserved for " + entry.env + "."
	}
	for _, other := range environmentOrder {
		if s.Environments.InstalledDevices(other).Allows("", ip) {
			return "The installation already lists this address in " + other + "."
		}
		if other != env {
			for _, use := range state.view.Environments[other].Uses {
				if addr, err := netip.ParseAddr(use.Host); err == nil && addr.Unmap() == ip && use.Kind != "unassigned agent" {
					return "An existing " + use.Kind + " uses this address in " + other + "."
				}
			}
		}
	}
	for _, value := range s.Environments.PrivateACMEDirectories {
		if addr, err := netip.ParseAddr(value); err == nil && addr == ip {
			return "This address is reserved for a private certificate authority."
		}
	}
	return ""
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
	event.Action = "device_addresses.check.outcome"
	event.Outcome = audit.OutcomeOK
	if err != nil || len(answers) > deviceChangeLimit {
		event.Outcome = audit.OutcomeFailed
	}
	if auditErr := s.Audit.Append(ctx, event); auditErr != nil {
		return out, auditErr
	}
	if err != nil {
		return out, invalid("this name did not resolve on the server. Check the management host and DNS")
	}
	if len(answers) > deviceChangeLimit {
		return out, invalid("this host has too many addresses. Use a more specific name or an IP address")
	}
	state, err := a.reviewDeviceAddresses(ctx)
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
			if _, err := privateDeviceIP(ip.String()); err != nil {
				result.Reason = "Only private addresses that pass the server’s safety checks can be added."
			} else if reason := s.deviceRestriction(state, in.Environment, ip); reason != "" {
				result.Reason = reason
			} else {
				result.Status = "available"
			}
		}
		out.Answers = append(out.Answers, result)
	}
	return out, nil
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
	if in.Action != "allow" && in.Action != "remove" || len(in.Addresses) == 0 || len(in.Addresses) > deviceChangeLimit || len(in.Revision) != 64 {
		return out, invalid("choose Allow or Remove and 1 to %d addresses from a current review", deviceChangeLimit)
	}
	s := a.s
	if s.Environments.LiveDevices == nil {
		return out, conflictf("device address settings are unavailable")
	}
	change := deviceDigest([]any{a.who.ID, in})
	var publish func(bool)
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := a.deviceAdmin(ctx, tx); err != nil {
			return err
		}
		if err := s.checkRestoreIn(ctx, tx); err != nil {
			return err
		}
		if err := approval.CheckFreshConfirmation(ctx, tx, s.Clock.Now()); err != nil {
			return err
		}
		state, err := s.deviceState(ctx, tx, true)
		if err != nil {
			return err
		}
		if state.last == change {
			out = state.view
			return nil
		}
		if in.Revision != state.view.Revision {
			return conflictf("the device addresses or their uses changed. Review the current list and try again")
		}
		group := state.view.Environments[in.Environment]
		if in.Action == "allow" && len(group.Allowed)+len(in.Addresses) > deviceAddressLimit {
			return invalid("allow at most %d individual addresses in one environment", deviceAddressLimit)
		}
		var addresses []string
		for i, value := range in.Addresses {
			ip, err := privateDeviceIP(value)
			if err != nil {
				return err
			}
			key := ip.String()
			if slices.Contains(addresses, key) {
				return invalid("address %d is repeated", i+1)
			}
			addresses = append(addresses, key)
			status := "removed"
			if in.Action == "allow" {
				if reason := s.deviceRestriction(state, in.Environment, ip); reason != "" {
					return conflictf("address %d: %s", i+1, reason)
				}
				if slices.Contains(group.Allowed, key) {
					return conflictf("address %d is already allowed", i+1)
				}
				status = "allowed"
			} else if !slices.Contains(group.Allowed, key) && !slices.Contains(group.Held, key) {
				return conflictf("only addresses added in this environment from the console can be removed")
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO device_addresses(address,environment,state) VALUES(?,?,?) ON CONFLICT(address) DO UPDATE SET state=excluded.state`, key, in.Environment, status); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE device_address_policy SET revision=?,last_change=? WHERE singleton=1`, store.NewID("net"), change); err != nil {
			return err
		}
		next, err := s.deviceState(ctx, tx, true)
		if err != nil {
			return err
		}
		detail := map[string]any{"addresses": addresses, "environment": in.Environment, "revision": in.Revision}
		approval.ConfirmationDetail(ctx, detail)
		if err := s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "device_addresses." + in.Action, ObjectType: "device_addresses", ObjectID: in.Environment, Detail: detail}); err != nil {
			return err
		}
		out = next.view
		publish = s.Environments.LiveDevices.Publishing(next.lists)
		return nil
	})
	if publish != nil {
		publish(err == nil)
	}
	if err != nil {
		return DeviceAddressView{}, err
	}
	return out, nil
}
