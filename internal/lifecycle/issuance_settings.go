package lifecycle

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/dnscheck"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Resolver destinations are trust decisions. Enrollment, public lookups
// and each pinned zone have separate installation limits.
type IssuanceSelection struct {
	Recursive        []string            `json:"recursive"`
	Validation       []string            `json:"validation"`
	ZoneServers      map[string][]string `json:"zoneServers"`
	GrantWarningDays int                 `json:"grantWarningDays"`
}

type IssuanceSettings struct {
	Revision            string                 `json:"revision"`
	Installed           IssuanceSelection      `json:"installed"`
	Current             IssuanceSelection      `json:"current"`
	InstallationChanged bool                   `json:"installationChanged"`
	StagingZones        []string               `json:"stagingZones"`
	StagingDirectories  []string               `json:"stagingDirectories"`
	PrivateDirectories  map[string]string      `json:"privateDirectories"`
	TrustAnchors        authz.IssuingCAAnchors `json:"trustAnchors"`
}

type issuancePolicy struct {
	mu sync.Mutex
	// installed is replaced as a whole when a platform administrator changes
	// the DNS servers of a tenant.
	installed, current atomic.Pointer[IssuanceSelection]
}

func (p *issuancePolicy) limits() *IssuanceSelection { return p.installed.Load() }

func (v IssuanceSelection) clone() IssuanceSelection {
	out := IssuanceSelection{
		Recursive: append([]string{}, v.Recursive...), Validation: append([]string{}, v.Validation...),
		ZoneServers: map[string][]string{}, GrantWarningDays: v.GrantWarningDays,
	}
	for z, servers := range v.ZoneServers {
		out.ZoneServers[z] = append([]string{}, servers...)
	}
	return out
}

func (p *issuancePolicy) selectServers(zone string, defaults []string) []string {
	current := p.current.Load()
	if zone == "" {
		if len(p.limits().Recursive) != 0 {
			return current.Recursive
		}
		return defaults
	}
	if servers, ok := current.ZoneServers[zone]; ok {
		return servers
	}
	return defaults
}

// ConfigureIssuance runs once before any handler or worker starts. Running
// lookups never share a mutable slice with a form or a later save.
func (s *Service) ConfigureIssuance(ctx context.Context, validation []string, days int) error {
	if days == 0 {
		days = 14
	}
	installed := IssuanceSelection{
		Recursive: s.Resolver.Recursive, ZoneServers: s.Resolver.ZoneServers,
		Validation: validation, GrantWarningDays: days,
	}.clone()
	p := &issuancePolicy{}
	p.installed.Store(&installed)
	view, err := p.load(ctx, s.DB.SQL())
	if err != nil {
		return err
	}
	p.current.Store(&view.Current)
	s.issuanceSettings = p
	s.Resolver.Selection = p.selectServers
	s.Deployer.SelectPublicDNS = func(defaults []string) []string { return p.selectServers("", defaults) }
	return nil
}

// setValidationServers replaces the DNS servers a tenant may use for ACME
// validation. A selection made in the console keeps what is still assigned.
func (s *Service) setValidationServers(ctx context.Context, servers []string) error {
	p := s.issuanceSettings
	p.mu.Lock()
	defer p.mu.Unlock()
	next := p.limits().clone()
	if slices.Equal(next.Validation, servers) {
		return nil
	}
	previous := p.limits()
	next.Validation = append([]string{}, servers...)
	p.installed.Store(&next)
	view, err := p.load(ctx, s.DB.SQL())
	if err != nil {
		p.installed.Store(previous)
		return err
	}
	p.current.Store(&view.Current)
	return nil
}

func settingsHash(value any) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(store.JSONString(value))))
}

func (p *issuancePolicy) load(ctx context.Context, q store.Querier) (IssuanceSettings, error) {
	var v IssuanceSettings
	var version int64
	var hash, raw string
	if err := q.QueryRowContext(ctx, "SELECT version,defaults_hash,selection FROM issuance_settings WHERE singleton=1").Scan(&version, &hash, &raw); err != nil {
		return v, err
	}
	v.Installed = p.limits().clone()
	host := settingsHash(*p.limits())
	v.Revision = settingsHash([]any{version, host, hash, raw})
	if raw == "" {
		v.Current = p.limits().clone()
		return v, nil
	}
	if json.Unmarshal([]byte(raw), &v.Current) != nil {
		return v, errors.New("invalid stored issuance settings")
	}
	if hash != host {
		// Older selections may carry the original spelling of a host key.
		// Match them before intersection so no deselected pin is restored.
		pins, err := dnscheck.CanonicalZoneServers(v.Current.ZoneServers)
		if err != nil {
			return v, fmt.Errorf("invalid stored issuance settings: %w", err)
		}
		// A change to one list must not reactivate a deselected resolver
		// in another. Keep the intersection separately for each purpose.
		v.InstallationChanged = true
		next := p.limits().clone()
		next.Recursive = retainedServers(next.Recursive, v.Current.Recursive)
		next.Validation = retainedServers(next.Validation, v.Current.Validation)
		for z, servers := range next.ZoneServers {
			next.ZoneServers[z] = retainedServers(servers, pins[z])
		}
		v.Current = next
	}
	if p.validate(v.Current) != nil {
		return v, errors.New("invalid stored issuance settings")
	}
	return v, nil
}

func retainedServers(installed, previous []string) []string {
	var kept []string
	for _, s := range previous {
		if slices.Contains(installed, s) {
			kept = append(kept, s)
		}
	}
	if len(kept) == 0 {
		return installed
	}
	return kept
}

func validSelection(allowed, selected []string) bool {
	if selected == nil || len(selected) > len(allowed) || (len(allowed) > 0 && len(selected) == 0) {
		return false
	}
	for i, server := range selected {
		if !slices.Contains(allowed, server) || slices.Contains(selected[:i], server) {
			return false
		}
	}
	return true
}

func (p *issuancePolicy) validate(v IssuanceSelection) error {
	if v.GrantWarningDays < 1 || v.GrantWarningDays > 90 {
		return invalid("choose 1 to 90 days for the enrollment grant warning")
	}
	if !validSelection(p.limits().Recursive, v.Recursive) {
		return invalid("choose the recursive servers from the installed list. Keep at least one if configured and use each address only once")
	}
	if !validSelection(p.limits().Validation, v.Validation) {
		return invalid("choose the ACME validation servers from their own installed list. Keep at least one if configured and use each address only once")
	}
	if v.ZoneServers == nil || len(v.ZoneServers) != len(p.limits().ZoneServers) {
		return invalid("keep every installed zone and its own server list")
	}
	for z, servers := range p.limits().ZoneServers {
		if !validSelection(servers, v.ZoneServers[z]) {
			return invalid("choose servers installed for each zone. Keep at least one per configured zone and use each address only once")
		}
	}
	return nil
}

// Fail closed rather than putting unrecognised configuration text in a
// response or a change record. Never expose a URL's credentials or query.
func (p *issuancePolicy) displayable() bool {
	check := func(servers []string, private bool) bool {
		for _, raw := range servers {
			host, port, err := net.SplitHostPort(raw)
			if err != nil || !validHostName(host) {
				return false
			}
			if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
				return false
			}
			if private {
				ip, err := netip.ParseAddr(host)
				if err != nil || !ip.IsPrivate() || ip.Zone() != "" || ip.Is4In6() {
					return false
				}
			}
		}
		return true
	}
	for z, servers := range p.limits().ZoneServers {
		if !validHostName(z) || !check(servers, false) {
			return false
		}
	}
	return check(p.limits().Recursive, false) && check(p.limits().Validation, true)
}

func (a Acting) IssuanceSettings(ctx context.Context) (IssuanceSettings, error) {
	if err := a.allow(authz.Manage); err != nil {
		return IssuanceSettings{}, err
	}
	if approval.IsMCP(ctx) {
		return IssuanceSettings{}, authz.ErrRole
	}
	p := a.s.issuanceSettings
	if p == nil || !p.displayable() {
		return IssuanceSettings{}, conflictf("check the installed DNS server addresses and ports. ACME validation needs private IP addresses")
	}
	v, err := p.load(ctx, a.s.DB.SQL())
	if err != nil {
		return IssuanceSettings{}, err
	}
	env := a.s.Environments
	v.StagingZones = append([]string{}, env.StagingZones...)
	v.StagingDirectories = []string{}
	for _, raw := range env.StagingDirectories {
		u, err := url.Parse(raw)
		if err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" {
			v.StagingDirectories = append(v.StagingDirectories, raw)
		} else {
			v.StagingDirectories = append(v.StagingDirectories, "Address hidden. Review staging_directories on the server.")
		}
	}
	v.PrivateDirectories = map[string]string{}
	maps.Copy(v.PrivateDirectories, env.PrivateACMEDirectories)
	v.TrustAnchors = authz.IssuingCAAnchors{Lab: slices.Clone(env.IssuingCAAnchors.Lab), Staging: slices.Clone(env.IssuingCAAnchors.Staging)}
	return v, nil
}

func (a Acting) SaveIssuanceSettings(ctx context.Context, revision string, selection IssuanceSelection) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	if approval.IsMCP(ctx) {
		return authz.ErrRole
	}
	s := a.s
	p := s.issuanceSettings
	if p == nil || !p.displayable() {
		return conflictf("review the installed DNS servers before saving settings")
	}
	// Serialize commits and publication so a slower request cannot replace a
	// more recent selection. Readers continue using the last committed set.
	p.mu.Lock()
	defer p.mu.Unlock()
	var next IssuanceSelection
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := requireGlobalAdministrator(ctx, tx, a.who.ID); err != nil {
			return err
		}
		if err := s.checkRestoreIn(ctx, tx); err != nil {
			return err
		}
		before, err := p.load(ctx, tx)
		if err != nil {
			return err
		}
		if before.Revision != revision {
			return conflictf("the settings changed. Reopen DNS and issuance settings to review the current values")
		}
		if err := p.validate(selection); err != nil {
			return err
		}
		next = selection.clone()
		var hash, raw string
		if settingsHash(next) != settingsHash(*p.limits()) {
			hash, raw = settingsHash(*p.limits()), store.JSONString(next)
		}
		if _, err := tx.ExecContext(ctx, "UPDATE issuance_settings SET version=version+1,defaults_hash=?,selection=? WHERE singleton=1", hash, raw); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "issuance.settings_changed", ObjectType: "issuance_settings", ObjectID: "server",
			Detail: map[string]any{"previous": before.Current, "current": next, "installationChanged": before.InstallationChanged}})
	})
	if err == nil {
		p.current.Store(&next)
	}
	return err
}
