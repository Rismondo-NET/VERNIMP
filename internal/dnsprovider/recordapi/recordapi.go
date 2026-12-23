package recordapi

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsplan"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/namepolicy"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	pageSize   = 100
	maxPages   = 10
	maxBody    = 1 << 20
	maxDeletes = 8
)

var (
	bearer    = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+=*$`)
	challenge = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,255}$`)
)

type provider struct {
	api
	base   url.URL
	client *http.Client
	token  vault.Secret
	zones  []string
	now    func() time.Time
}

func (a api) definition() dnsprovider.Definition {
	fields := []dnsprovider.Field{a.field}
	if a.account != nil {
		fields = []dnsprovider.Field{*a.account, a.field}
	}
	return dnsprovider.Definition{ID: a.id, DisplayName: a.name, Rank: a.rank, Tested: dnsprovider.SimulatedOnly, Fields: fields, New: a.newProvider}
}

func (a api) newProvider(credential vault.Secret, env dnsprovider.Env) (dnsprovider.Provider, error) {
	var fields map[string]string
	if json.Unmarshal(credential.Reveal(), &fields) != nil || len(fields) != len(a.definition().Fields) ||
		len(fields[a.field.Name]) > 4096 || !bearer.MatchString(fields[a.field.Name]) {
		return nil, errors.New("Enter a valid " + a.field.Description + " without spaces or line breaks")
	}
	if len(env.Zones) == 0 {
		return nil, errors.New(a.name + " requires at least one DNS zone")
	}
	for _, zone := range env.Zones {
		if !namepolicy.ASCII(zone) || !internalca.ValidDNSName(strings.ToLower(strings.TrimSuffix(zone, "."))) {
			return nil, errors.New(a.name + " requires a valid DNS zone")
		}
	}
	if env.Guard == nil || env.Now == nil {
		return nil, errors.New(a.name + " requires a network guard and clock")
	}
	base := url.URL{Scheme: "https", Host: a.host, Path: "/v2/domains"}
	if a.account != nil {
		account := fields[a.account.Name]
		if account == "" || numericID([]byte(account)) != account {
			return nil, errors.New("Enter the numeric account ID shown in the account URL")
		}
		base.Path = "/v2/" + account + "/zones"
	}
	policy := env.Policy
	policy.Hosts = []string{base.Hostname()}
	client := env.Guard.Client(policy, netguard.Options{
		TLS: &tls.Config{MinVersion: tls.VersionTLS12, Time: env.Now}, DisableKeepAlives: true,
	})
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &provider{api: a, base: base, client: client, token: vault.SecretString(fields[a.field.Name]),
		zones: slices.Clone(env.Zones), now: env.Now}, nil
}

func (p *provider) Hosts() []string                 { return []string{p.host} }
func (p *provider) PropagationDelay() time.Duration { return 0 }

type target struct{ zone, name, value string }

type record struct {
	ID         json.RawMessage
	Name, Type string
	Data       *string
}

type response struct {
	records []record
	record  record
	total   *int
	next    string
}

func (p *provider) target(fqdn, value string) (target, error) {
	zone := dnsplan.ZoneOf(fqdn, p.zones)
	name, ok := dnsprovider.ChallengeRelative(fqdn, zone)
	if !ok || !challenge.MatchString(value) {
		return target{}, p.failure(remote.Terminal, cause.DNSUpdateRefused, "only challenge TXT values in a configured zone are allowed")
	}
	return target{zone, name, value}, nil
}

func (p *provider) matches(t target, r record) bool {
	if r.Type != "TXT" || !dnsprovider.EqualDNSName(r.Name, t.name) || r.Data == nil {
		return false
	}
	// Vultr can return a single quoted TXT string. Never trim arbitrary
	// quotes, join strings, or fold the case of the value.
	return *r.Data == t.value || p.quotedTXT && *r.Data == strconv.Quote(t.value)
}

type match struct {
	id        string
	qualified bool
}

// list takes a complete inventory before any write, even if a match appears
// early. Inconsistent page counts or repeated IDs can hide a concurrent change.
func (p *provider) list(ctx context.Context, t target) ([]match, error) {
	invalid := func() error {
		return p.failure(remote.Retryable, cause.DNSResponseInvalid, "the record listing was incomplete or changed")
	}
	var matches []match
	seen := make(map[string]bool)
	cursors := make(map[string]bool)
	total, next := -1, ""
	for page := 1; page <= maxPages; page++ {
		res, _, err := p.request(ctx, t, operation{method: http.MethodGet, page: page, cursor: next})
		if err != nil {
			return nil, err
		}
		if res.records == nil || len(res.records) > pageSize || res.total == nil ||
			*res.total < 0 || *res.total > maxPages*pageSize || (total >= 0 && total != *res.total) {
			return nil, invalid()
		}
		total = *res.total
		for _, r := range res.records {
			id := p.recordID(r.ID)
			if id == "" || seen[id] || r.Type == "" || r.Name == "" || r.Data == nil {
				return nil, invalid()
			}
			seen[id] = true
			// Vultr's list example uses a full name. The query and the
			// individual record endpoint use relative names. A listing may
			// have ignored the filter and returned a doubled zone suffix.
			qualified := p.listMayUseFQDN && dnsprovider.EqualDNSName(strings.TrimSuffix(r.Name, "."), t.name+"."+t.zone)
			if qualified {
				r.Name = t.name
			}
			if p.matches(t, r) {
				matches = append(matches, match{id, qualified})
			}
		}
		if len(seen) == total && res.next == "" {
			return matches, nil
		}
		next = res.next
		if len(seen) >= total || len(res.records) == 0 || next == "" || len(next) > 2048 || cursors[next] {
			return nil, invalid()
		}
		cursors[next] = true
	}
	return nil, invalid()
}

func (p *provider) confirm(ctx context.Context, t target, id string) (bool, error) {
	res, status, err := p.request(ctx, t, operation{method: http.MethodGet, id: id})
	if status == http.StatusNotFound {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if p.recordID(res.record.ID) != id || !p.matches(t, res.record) {
		return false, p.failure(remote.Retryable, cause.DNSResponseInvalid, "the challenge record changed or its owner is ambiguous")
	}
	return true, nil
}

func (p *provider) present(ctx context.Context, t target) (bool, error) {
	found, err := p.list(ctx, t)
	if err != nil || len(found) == 0 {
		return false, err
	}
	for _, r := range found {
		if !r.qualified {
			return true, nil
		}
	}
	// Confirm one exact match. A vanished ID means the inventory changed,
	// not that a new write is safe.
	ok, err := p.confirm(ctx, t, found[0].id)
	if !ok && err == nil {
		err = p.failure(remote.Retryable, cause.DNSResponseInvalid, "the challenge record disappeared during confirmation")
	}
	return ok, err
}

func (p *provider) Present(ctx context.Context, fqdn, value string) error {
	t, err := p.target(fqdn, value)
	if err != nil {
		return err
	}
	exists, err := p.present(ctx, t)
	if err != nil || exists {
		return err
	}
	data := value
	if p.quotedTXT {
		data = strconv.Quote(value)
	}
	fields := map[string]any{"name": t.name, "type": "TXT", p.valueField: data, "ttl": 300}
	if len(p.createZones) > 0 {
		fields["integrated_zones"] = p.createZones
	}
	body, err := json.Marshal(fields)
	if err != nil {
		return p.failure(remote.Terminal, cause.DNSUpdateRefused, "cannot encode the TXT record")
	}
	res, status, err := p.request(ctx, t, operation{method: http.MethodPost, body: body})
	if status == http.StatusBadRequest || status == http.StatusConflict || status == http.StatusUnprocessableEntity {
		// Another writer may have created exactly this value. Never infer
		// success from the service's free-form error message.
		again, readErr := p.present(ctx, t)
		if readErr != nil || again {
			return readErr
		}
	}
	if err != nil {
		return err
	}
	if p.recordID(res.record.ID) == "" || !p.matches(t, res.record) {
		return p.failure(remote.Unknown, cause.DNSWriteUnknown, "the API did not confirm the requested TXT record")
	}
	return nil
}

func (p *provider) CleanUp(ctx context.Context, fqdn, value string) error {
	t, err := p.target(fqdn, value)
	if err != nil {
		return err
	}
	ids, err := p.list(ctx, t)
	if err != nil || len(ids) == 0 {
		return err
	}
	// Records can be edited in place. Check each ID immediately before its
	// DELETE, without relying on the list or on IDs kept across attempts.
	for _, record := range ids[:min(len(ids), maxDeletes)] {
		ok, err := p.confirm(ctx, t, record.id)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		if _, status, err := p.request(ctx, t, operation{method: http.MethodDelete, id: record.id}); err != nil && status != http.StatusNotFound {
			return err
		}
	}
	// A vanished ID alone does not establish that the value is absent.
	remaining, err := p.list(ctx, t)
	if err != nil {
		return err
	}
	if len(remaining) != 0 {
		return p.failure(remote.Retryable, cause.DNSProviderUnavailable, "the challenge value is still present")
	}
	return nil
}
