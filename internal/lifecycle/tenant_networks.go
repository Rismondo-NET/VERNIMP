package lifecycle

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/processwork"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	tenantNetworkObject = "tenant_networks"
	networkCheckEvery   = 15 * time.Minute
	// Reading where names lead must not hold up a review or the scheduler.
	networkNameTime    = 5 * time.Second
	networkNameWorkers = 8
)

// Kinds of a NetworkUse, in the order of a review.
const (
	UseHost         = "host"
	UseCode         = "enrollment_code"
	UseConnection   = "connection"
	UseLiveCheck    = "live_check"
	UseMonitor      = "monitor"
	UseSSHInventory = "ssh_inventory"
	UseScan         = "scan"
	UseChannel      = "notification_channel"
	UseHeartbeat    = "heartbeat"
	UseACMEProfile  = "acme_profile"
	UseCAProfile    = "ca_profile"
	UseSecretStore  = "secret_store"
	UseInstallation = "installation"
)

// useNames are the kinds in the order of a review, for one and for several.
var useNames = []struct{ kind, one, many string }{
	{UseHost, "host", "hosts"}, {UseCode, "enrollment code", "enrollment codes"}, {UseConnection, "target connection", "target connections"},
	{UseLiveCheck, "check of a served certificate", "checks of served certificates"}, {UseMonitor, "monitored endpoint", "monitored endpoints"},
	{UseSSHInventory, "SSH inventory host", "SSH inventory hosts"},
	{UseScan, "network scan", "network scans"}, {UseChannel, "notification channel", "notification channels"}, {UseHeartbeat, "heartbeat", "heartbeats"},
	{UseACMEProfile, "ACME server profile", "ACME server profiles"}, {UseCAProfile, "CA profile", "CA profiles"},
	{UseSecretStore, "secret store", "secret stores"},
	{UseInstallation, "server of the installation", "servers of the installation"},
}

// CountUses names counts by kind, such as "2 hosts, 1 target connection".
func CountUses(counts map[string]int) string {
	var out []string
	for _, k := range useNames {
		switch n := counts[k.kind]; {
		case n == 1:
			out = append(out, "1 "+k.one)
		case n > 1:
			out = append(out, fmt.Sprintf("%d %s", n, k.many))
		}
	}
	return strings.Join(out, ", ")
}

// NetworkUse is one saved object that needs a private address of its tenant.
// Addresses are what it reaches. Lists are networks it may reach: whether it
// really does is not known here.
type NetworkUse struct {
	Kind, Name, Environment string
	Purpose                 netguard.Purpose
	Addresses               []netip.Addr
	Lists                   []netip.Prefix
	// Unresolved: the object uses a DNS name that gave no answer in time.
	Unresolved bool
	host       string
}

// allowed reports whether the networks let the object reach a. A secret store
// serves every environment and may be in the networks of any.
func (u NetworkUse) allowed(n netguard.TenantNetworks, a netip.Addr) bool {
	environments := []string{u.Environment}
	if u.Kind == UseSecretStore {
		environments = []string{store.EnvProduction, store.EnvStaging, store.EnvLab}
	}
	return slices.ContainsFunc(environments, func(e string) bool { return n.Allows(u.Purpose, e, a) == nil })
}

// StopsUnder reports whether a change from before to after refuses an address
// that this object reaches now.
func (u NetworkUse) StopsUnder(before, after netguard.TenantNetworks) bool {
	allowed := func(n netguard.TenantNetworks) bool {
		return !slices.ContainsFunc(u.Addresses, func(a netip.Addr) bool { return !u.allowed(n, a) })
	}
	return len(u.Addresses) > 0 && allowed(before) && !allowed(after)
}

// NarrowsUnder reports the same for a part of a configured list.
func (u NetworkUse) NarrowsUnder(before, after netguard.TenantNetworks) bool {
	return slices.ContainsFunc(u.Lists, func(p netip.Prefix) bool { return before.Loses(after, u.Purpose, u.Environment, p) })
}

func (u NetworkUse) outside(n netguard.TenantNetworks) bool {
	return slices.ContainsFunc(u.Addresses, func(a netip.Addr) bool { return !u.allowed(n, a) }) ||
		(len(u.Lists) > 0 && !slices.ContainsFunc(u.Lists, func(p netip.Prefix) bool { return n.Overlaps(u.Purpose, u.Environment, p) }))
}

func (u *NetworkUse) list(entries []string) {
	for _, value := range entries {
		if l, err := netguard.ParseAddressList([]string{strings.TrimSpace(value)}); err == nil {
			u.Lists = append(u.Lists, l.Prefixes...)
		}
	}
}

// NetworkUses reads every saved object that can need a private address, and
// where its DNS name leads now. It contacts nothing but the DNS servers.
func (s *Service) NetworkUses(ctx context.Context) ([]NetworkUse, error) {
	uses, err := s.savedNetworkUses(ctx, s.DB.SQL())
	if err != nil {
		return nil, err
	}
	return uses, s.resolveUses(ctx, uses)
}

// resolveUses fills in where the name of each object leads now.
func (s *Service) resolveUses(ctx context.Context, uses []NetworkUse) error {
	bounded, cancel := clock.WithTimeout(ctx, networkNameTime)
	defer cancel()
	slots := make(chan struct{}, networkNameWorkers)
	var wait sync.WaitGroup
	for i := range uses {
		u := &uses[i]
		if u.host == "" {
			continue
		}
		if a, err := netip.ParseAddr(u.host); err == nil {
			u.Addresses = []netip.Addr{a.Unmap()}
			continue
		}
		wait.Go(func() {
			u.Unresolved = true
			defer processwork.Contain(ctx, nil)
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			case <-bounded.Done():
				return
			}
			answers, err := s.Guard.Resolve(bounded, u.host)
			u.Addresses, u.Unresolved = answers, err != nil
		})
	}
	wait.Wait()
	return ctx.Err()
}

func readUses(ctx context.Context, q store.Querier, query string, args []any, each func(a, b, c, d string) error) error {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var a, b, c, d string
		if err := rows.Scan(&a, &b, &c, &d); err != nil {
			return err
		}
		if err := each(a, b, c, d); err != nil {
			return err
		}
	}
	return rows.Err()
}

// channelUses are the servers that notification channels send to.
func channelUses(ctx context.Context, n *notify.Service) ([]NetworkUse, error) {
	if n == nil {
		return nil, nil
	}
	receivers, err := n.Receivers(ctx)
	var out []NetworkUse
	for _, r := range receivers {
		out = append(out, NetworkUse{Kind: UseChannel, Purpose: netguard.PurposeNotification, Name: r.Channel, host: r.Host})
	}
	return out, err
}

// messageUses are the servers of notifications and of the heartbeat.
func (s *Service) messageUses(ctx context.Context) ([]NetworkUse, error) {
	out, err := channelUses(ctx, s.Notifications)
	if err != nil || s.Heartbeat == nil {
		return out, err
	}
	host, err := s.Heartbeat.Host(ctx)
	if host != "" {
		out = append(out, NetworkUse{Kind: UseHeartbeat, Purpose: netguard.PurposeHeartbeat, host: host})
	}
	return out, err
}

func (s *Service) savedNetworkUses(ctx context.Context, q store.Querier) ([]NetworkUse, error) {
	var out []NetworkUse
	add := func(kind string, purpose netguard.Purpose, name, environment, host string) *NetworkUse {
		if !slices.Contains([]netguard.Purpose{netguard.PurposeDevice, netguard.PurposeAgent}, purpose) {
			environment = ""
		}
		out = append(out, NetworkUse{Kind: kind, Purpose: purpose, Name: name, Environment: environment, host: host})
		return &out[len(out)-1]
	}
	read := func(query string, args []any, each func(a, b, c, d string) error) error {
		return readUses(ctx, q, query, args, each)
	}
	messages, messagesErr := s.messageUses(ctx)
	now := store.Ms(s.Clock.Now())
	err := errors.Join(messagesErr,
		read(`SELECT hostname,environment,address,'' FROM worker_hosts WHERE state IN ('active','suspended','pending') ORDER BY hostname,id`, nil, func(name, env, address, _ string) error {
			add(UseHost, netguard.PurposeAgent, name, env, address)
			return nil
		}),
		read(`SELECT hostname,environment,address,'' FROM worker_enrolments WHERE expires_ms>? ORDER BY hostname,address`, []any{now}, func(name, env, address, _ string) error {
			add(UseCode, netguard.PurposeAgent, name, env, address)
			return nil
		}),
		read(`SELECT name,environment,host,adapter FROM connection_profiles WHERE host<>'' ORDER BY name,id`, nil, func(name, env, host, adapter string) error {
			if s.serverConnects(adapter) {
				add(UseConnection, netguard.PurposeDevice, name, env, host)
			}
			return nil
		}),
		read(`SELECT DISTINCT c.name,p.environment,json_extract(e.value,'$.host'),p.adapter
			FROM bindings b JOIN consumers c ON c.id=b.consumer_id JOIN connection_profiles p ON p.id=b.connection_profile_id,
			json_each(b.endpoints) e WHERE json_extract(e.value,'$.host') IS NOT NULL ORDER BY 1,3`, nil, func(name, env, host, adapter string) error {
			if a, err := s.Adapters.Get(adapter); err == nil && !a.Manifest().Capabilities.InProcess {
				add(UseLiveCheck, netguard.PurposeDevice, name, env, host)
			}
			return nil
		}),
		read(`SELECT name,'',host,'' FROM monitored_endpoints WHERE paused=0 ORDER BY name,id`, nil, func(name, _, host, _ string) error {
			add(UseMonitor, netguard.PurposeDiscovery, name, "", host)
			return nil
		}),
		read(`SELECT json_extract(settings,'$.name'),'',json_extract(settings,'$.host'),'' FROM discovery_ssh_hosts
 WHERE json_extract(settings,'$.paused')=0 ORDER BY 1,id`, nil, func(name, _, host, _ string) error {
			add(UseSSHInventory, netguard.PurposeDiscovery, name, "", host)
			return nil
		}),
		read(`SELECT name,settings,'','' FROM discovery_scan_jobs WHERE paused=0 ORDER BY name,id`, nil, func(name, settings, _, _ string) error {
			var in struct {
				Targets []string `json:"targets"`
			}
			if err := json.Unmarshal([]byte(settings), &in); err != nil {
				return err
			}
			u := add(UseScan, netguard.PurposeDiscovery, name, "", "")
			u.list(in.Targets)
			return nil
		}),
		read(`SELECT name,environment,policy,'' FROM acmes_profiles ORDER BY name,id`, nil, func(name, env, policy, _ string) error {
			var in struct {
				Networks []string `json:"validationNetworks"`
			}
			if err := json.Unmarshal([]byte(policy), &in); err != nil || len(in.Networks) == 0 {
				return err
			}
			add(UseACMEProfile, netguard.PurposeDevice, name, env, "").list(in.Networks)
			return nil
		}),
		read(`SELECT name,address,'','' FROM secret_stores ORDER BY name,id`, nil, func(name, address, _, _ string) error {
			if u, err := url.Parse(address); err == nil && u.Hostname() != "" {
				add(UseSecretStore, netguard.PurposeDevice, name, "", u.Hostname())
			}
			return nil
		}),
		read(`SELECT name,environment,directory_url,'' FROM ca_profiles WHERE environment='lab' AND directory_url<>'' ORDER BY name,id`, nil, func(name, env, directory, _ string) error {
			if u, err := url.Parse(directory); err == nil && u.Hostname() != "" {
				add(UseCAProfile, netguard.PurposeDevice, name, env, u.Hostname())
			}
			return nil
		}),
	)
	if err != nil {
		return nil, fmt.Errorf("read the uses of private networks: %w", err)
	}
	out = append(out, messages...)
	// The servers of the installation itself are part of the default tenant.
	if !s.Environments.Restricted() {
		installed := func(host string) {
			if a, err := netip.ParseAddr(host); err == nil {
				add(UseInstallation, netguard.PurposeResolver, "", "", a.Unmap().String())
			}
		}
		for _, address := range s.Environments.PrivateACMEDirectories {
			installed(address)
		}
		if p := s.issuanceSettings; p != nil {
			servers := slices.Concat(p.limits().Recursive, p.limits().Validation)
			for _, zone := range p.limits().ZoneServers {
				servers = append(servers, zone...)
			}
			for _, server := range servers {
				if at, err := netip.ParseAddrPort(server); err == nil {
					installed(at.Addr().String())
				} else {
					installed(server)
				}
			}
		}
	}
	return out, nil
}

// ApplyTenantNetworks puts the networks of this tenant into force while it
// runs: every dialer, the agents, the device lists and ACME validation. The
// caller has committed them in the platform database.
func (s *Service) ApplyTenantNetworks(ctx context.Context, networks netguard.TenantNetworks) error {
	return errors.Join(s.UseTenantNetworks(ctx, networks), s.CheckTenantNetworks(ctx))
}

// UseTenantNetworks is ApplyTenantNetworks without the alert, whose check asks
// DNS servers. A tenant that opens does not wait for them.
func (s *Service) UseTenantNetworks(ctx context.Context, networks netguard.TenantNetworks) error {
	scope := s.Environments.TenantNetworks
	if scope == nil || scope.Networks().Unrestricted() != networks.Unrestricted() {
		return store.ErrConflict
	}
	scope.Set(networks)
	if networks.Unrestricted() {
		return nil
	}
	return errors.Join(s.LoadDeviceAddresses(ctx), s.setValidationServers(ctx, ValidationServers(networks)))
}

// ValidationServers are the DNS servers assigned to a tenant, as host and port.
func ValidationServers(networks netguard.TenantNetworks) []string {
	out := []string{}
	for _, p := range networks.Ranges(netguard.PurposeResolver, "") {
		out = append(out, netip.AddrPortFrom(p.Addr(), 53).String())
	}
	return out
}

// CheckTenantNetworks raises one alert while saved objects need an address
// that the tenant may not use, and closes it when none is left.
func (s *Service) CheckTenantNetworks(ctx context.Context) error {
	scope := s.Environments.TenantNetworks
	if scope == nil {
		return nil
	}
	networks := scope.Networks()
	counts := map[string]int{}
	if networks.Limited() {
		uses, err := s.NetworkUses(ctx)
		if err != nil {
			return err
		}
		for _, u := range uses {
			if u.outside(networks) {
				counts[u.Kind]++
			}
		}
	}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if len(counts) == 0 {
			return s.Audit.CloseAlert(ctx, tx, "system", tenantNetworkObject, cause.TenantNetworkMissing)
		}
		evidence := map[string]any{"uses": CountUses(counts)}
		message := cause.Sentence(cause.Cause{Code: cause.TenantNetworkMissing, Evidence: evidence}, false)
		var unchanged bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM alerts WHERE object_type='system' AND object_id=? AND condition=? AND state='open' AND message=?)`,
			tenantNetworkObject, cause.TenantNetworkMissing, message).Scan(&unchanged); err != nil || unchanged {
			return err
		}
		return s.Audit.RaiseAlertWithEvidence(ctx, tx, "system", tenantNetworkObject, cause.TenantNetworkMissing, message, evidence)
	})
}

// scheduledNetworkCheck runs under the scheduler lock. A DNS name can move out
// of the assigned networks without any change here.
func (s *Service) scheduledNetworkCheck(ctx context.Context) error {
	if scope := s.Environments.TenantNetworks; scope == nil || s.Clock.Now().Before(s.approvalSchedule.nextNetworkCheck) {
		return nil
	}
	s.approvalSchedule.nextNetworkCheck = s.Clock.Now().Add(networkCheckEvery)
	return s.CheckTenantNetworks(ctx)
}
