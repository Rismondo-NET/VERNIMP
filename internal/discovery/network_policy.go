package discovery

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// NetworkPolicy is a snapshot for one inventory operation. The installation
// defaults on Service are immutable, even when an administrator overrides them.
type NetworkPolicy struct {
	Allowed  netguard.AddressList
	Revision string
	Override bool
	Changed  bool
	version  int64
}

// Keep the existing discovery API's /32 and /128 notation for single IPs.
func (p NetworkPolicy) CIDRs() []string { return networkCIDRs(p.Allowed) }

func (s *Service) NetworkDefaults() []string { return networkCIDRs(s.limits()) }

// limits is the outer limit of every scan: the list of the installation or, in
// a tenant that has only assigned networks, those networks.
func (s *Service) limits() netguard.AddressList {
	if networks, ok := s.assigned(); ok {
		return netguard.AddressList{Prefixes: networks.Ranges(netguard.PurposeDiscovery, "")}
	}
	return s.Allowlist
}

func (s *Service) assigned() (netguard.TenantNetworks, bool) {
	if s.TenantNetworks == nil {
		return netguard.TenantNetworks{}, false
	}
	networks := s.TenantNetworks.Networks()
	return networks, !networks.Unrestricted()
}

func networkCIDRs(list netguard.AddressList) []string {
	out := make([]string, len(list.Prefixes))
	for i, p := range list.Prefixes {
		out[i] = p.String()
	}
	return out
}

func (s *Service) defaultsHash() string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(store.JSONString(s.NetworkDefaults()))))
}

// Reject inputs which ParsePrivateAddresses would silently mask or unmap.
// The web editor may only narrow a configured installation list. It cannot
// authorize an exception to the guard's blocked addresses.
func (s *Service) validateNetworks(entries []string) (netguard.AddressList, error) {
	if entries == nil || len(entries) > 128 {
		return netguard.AddressList{}, fmt.Errorf("%w: supply a list of up to 128 private addresses or networks", ErrInvalid)
	}
	list, err := netguard.ParsePrivateAddresses(entries)
	if err != nil {
		// Avoid echoing anything pasted into the editor.
		return netguard.AddressList{}, fmt.Errorf("%w: enter only private IPv4 or unique local IPv6 addresses and networks", ErrInvalid)
	}
	limits := s.limits()
	_, tenant := s.assigned()
	seen := make(map[netip.Prefix]bool, len(entries))
	for i, p := range list.Prefixes {
		raw := strings.TrimSpace(entries[i])
		if ip, err := netip.ParseAddr(raw); err == nil {
			if ip.Is4In6() {
				return netguard.AddressList{}, fmt.Errorf("%w: entry %d must use an IPv4 address directly", ErrInvalid, i+1)
			}
		} else if prefix, err := netip.ParsePrefix(raw); err != nil || prefix != p {
			return netguard.AddressList{}, fmt.Errorf("%w: enter the network address without host bits at entry %d", ErrInvalid, i+1)
		}
		if p.Addr().Is4() && p.Bits() < 16 || p.Addr().Is6() && p.Bits() < 48 {
			return netguard.AddressList{}, fmt.Errorf("%w: entry %d exceeds the maximum network size of /16 for IPv4 or /48 for IPv6", ErrInvalid, i+1)
		}
		// The guard rejects the individual metadata address at connection
		// time. Also refuse a ULA prefix that includes it in the editor.
		if p.Contains(netip.MustParseAddr("fd00:ec2::254")) {
			return netguard.AddressList{}, fmt.Errorf("%w: entry %d includes a reserved address", ErrInvalid, i+1)
		}
		if seen[p] {
			return netguard.AddressList{}, fmt.Errorf("%w: entry %d repeats an address or network", ErrInvalid, i+1)
		}
		seen[p] = true
		if (tenant || len(limits.Prefixes) > 0) && !slices.ContainsFunc(limits.Prefixes, func(limit netip.Prefix) bool { return netguard.CoversNetwork(limit, p) }) {
			if tenant {
				return netguard.AddressList{}, fmt.Errorf("%w: entry %d is outside the networks assigned to this tenant", ErrInvalid, i+1)
			}
			return netguard.AddressList{}, fmt.Errorf("%w: entry %d must fit inside one of the installation networks", ErrInvalid, i+1)
		}
	}
	return list, nil
}

func (s *Service) NetworkPolicy(ctx context.Context, q store.Querier) (NetworkPolicy, error) {
	var version int64
	var savedHash, raw string
	if err := q.QueryRowContext(ctx, `SELECT version,defaults_hash,allowlist FROM discovery_network_policy WHERE singleton=1`).
		Scan(&version, &savedHash, &raw); err != nil {
		return NetworkPolicy{}, err
	}
	currentHash := s.defaultsHash()
	state := fmt.Sprintf("%d %q %q %q", version, currentHash, savedHash, raw)
	policy := NetworkPolicy{version: version, Revision: fmt.Sprintf("%x", sha256.Sum256([]byte(state)))}
	if savedHash == "" && raw == "" {
		policy.Allowed = s.limits()
		return policy, nil
	}
	policy.Override = true
	_, tenant := s.assigned()
	if currentHash != savedHash && !tenant {
		// An installer change (including removal of all ranges) invalidates
		// the previous authorization. Block until an admin reviews it.
		policy.Changed = true
		return policy, nil
	}
	var entries []string
	if json.Unmarshal([]byte(raw), &entries) != nil {
		return NetworkPolicy{}, errors.New("invalid stored inventory network list")
	}
	list, err := s.validateNetworks(entries)
	if err != nil && tenant && currentHash != savedHash {
		// The assigned networks changed and no longer hold the whole list.
		policy.Changed = true
		return policy, nil
	}
	if err != nil {
		return NetworkPolicy{}, errors.New("invalid stored inventory network list")
	}
	policy.Allowed = list
	return policy, nil
}

// SetNetworkPolicy runs inside the caller's immediate transaction. The
// revision covers both sources of policy and detects a change followed by
// a reversal. Resetting never copies installation defaults into the database.
func (s *Service) SetNetworkPolicy(ctx context.Context, tx *sql.Tx, actor, revision string, entries []string, useDefault bool) (NetworkPolicy, error) {
	before, err := s.NetworkPolicy(ctx, tx)
	if err != nil {
		return NetworkPolicy{}, err
	}
	if revision != before.Revision {
		return NetworkPolicy{}, store.ErrConflict
	}
	if useDefault == (entries != nil) {
		return NetworkPolicy{}, fmt.Errorf("%w: supply a network list or request installation defaults", ErrInvalid)
	}
	var hash, raw string
	next := s.limits()
	if !useDefault {
		next, err = s.validateNetworks(entries)
		if err != nil {
			return NetworkPolicy{}, err
		}
		hash, raw = s.defaultsHash(), store.JSONString(networkCIDRs(next))
	}
	if !before.Changed && before.Override == !useDefault && slices.Equal(before.Allowed.Prefixes, next.Prefixes) {
		return before, nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE discovery_network_policy SET version=version+1,defaults_hash=?,allowlist=? WHERE singleton=1`, hash, raw); err != nil {
		return NetworkPolicy{}, err
	}
	after, err := s.NetworkPolicy(ctx, tx)
	if err != nil {
		return NetworkPolicy{}, err
	}
	err = s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "discovery.networks_changed",
		ObjectType: "discovery_source", ObjectID: NetworkSource, Outcome: audit.OutcomeOK,
		Detail: map[string]any{"previous": before.CIDRs(), "previousOverride": before.Override,
			"previousPolicyChanged": before.Changed, "scanAllowlist": after.CIDRs(), "networkOverride": after.Override}})
	return after, err
}
