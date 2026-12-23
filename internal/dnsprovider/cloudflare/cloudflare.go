// Package cloudflare is the DNS provider for zones hosted at Cloudflare. It
// speaks the Cloudflare REST API (zones, DNS records) through the guarded HTTP
// client, with a zone-scoped API token from the sealed credential.
//
// It is not lego's Cloudflare provider, on purpose. That one looks the zone up
// with DNS queries through resolvers of its own (outside the outbound guard),
// follows CNAMEs the same way, and keeps the id of a record it created only in
// memory, so a restart between "create" and "clean up" loses it. This one is
// told the record name, finds the zone through the API, and finds a record to
// delete by listing the zone and comparing name and content, as the design
// says.
//
// The loopback double mirrors this checklist. See docs/CLOUDFLARE.md for the
// subset independently observed with an actual zone. In particular, the
// individual read before a DELETE is tested against a double.
//
//  1. GET /zones?name=<zone> matches exactly and returns the zone for a token
//     with Zone:Read on that zone only.
//  2. GET /zones/{id}/dns_records?type=TXT&name=<fqdn>: name matches exactly,
//     the type filter is honoured, and page/per_page (at most 100 for records,
//     50 for zones) with result_info.total_pages describe the pages.
//  3. TXT content comes back wrapped in quotes or not; the client accepts both.
//  4. POST dns_records with the full name without trailing dot, content
//     without quotes and ttl 120 is accepted.
//  5. Creating an identical name and content again is HTTP 400 with code 81057
//     or 81058; the client then lists again and goes on if the record is there.
//  6. A create while a CNAME exists at the name is refused, not merged.
//  7. An invalid or revoked token gives 401 or 403; if it gives 400 with one
//     of the authentication codes (6003, 6111, 9103, 10000) the client treats
//     that as a rejected credential.
//  8. A token without permission on a record gives 403.
//  9. 429 carries Retry-After.
//  10. DELETE of an unknown record id gives 404.
//  11. A 2xx answer never has success: false.
//  12. GET /zones/{id} returns the zone's name, so that a zone_id can be
//     checked against the zone of the profile; a name outside the zone given
//     by zone_id is refused.
//  13. GET /zones/{zone_id}/dns_records/{dns_record_id} returns the record's
//     current id, type, name and content with DNS Write permission.
//     https://developers.cloudflare.com/api/dns/records/methods/get/
package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsplan"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// ID is the provider id stored in DNS profiles.
const ID = "cloudflare"

// APIBase is where the production definition sends its requests. The host
// comes from here, never from the operator.
const APIBase = "https://api.cloudflare.com/client/v4"

// ttl is the lifetime of a challenge record, the lowest Cloudflare accepts for
// a record it does not proxy.
const ttl = 120

// maxBody bounds what is read of one response.
const maxBody = 4 << 20

// Identifiers are single path segments, distinct from record names.
var identifier = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,32}$`)

// Credential is the sealed JSON of a Cloudflare DNS profile.
type Credential struct {
	// APIToken is an API token with Zone:DNS:Edit on the zone (and Zone:Zone:Read
	// unless ZoneID is given).
	APIToken string `json:"api_token"`
	// ZoneID is optional: it skips the lookup of the zone and is only valid for a
	// profile with exactly one zone.
	ZoneID string `json:"zone_id"`
}

// Definition registers the provider. base is the API URL; the empty string
// means Cloudflare's. Only code chooses it (the lab double has its own), an
// operator cannot.
func Definition(base string) dnsprovider.Definition {
	if base == "" {
		base = APIBase
	}
	return dnsprovider.Definition{
		ID:          ID,
		DisplayName: "Cloudflare",
		Rank:        10,
		Help:        "Checks propagation at the zone’s name servers when available and removes only the TXT record it wrote.",
		Tested:      "Tested with the Cloudflare API for DNS-01 issuance.",
		Fields: []dnsprovider.Field{
			{Name: "api_token", Description: "An API token limited to Zone:DNS:Edit on the zone, and Zone:Zone:Read unless a zone id is given.", Secret: true, Required: true},
			{Name: "zone_id", Description: "The id of the zone. Optional; valid only for a profile with one zone."},
		},
		New: func(credential vault.Secret, env dnsprovider.Env) (dnsprovider.Provider, error) {
			return newProvider(base, credential, env)
		},
	}
}

type provider struct {
	base   *url.URL
	token  string
	zoneID string
	zones  []string
	http   *http.Client
	env    dnsprovider.Env
	// checked: the zone_id was found to be the zone of the profile.
	checked atomic.Bool
}

func newProvider(base string, credential vault.Secret, env dnsprovider.Env) (dnsprovider.Provider, error) {
	var c Credential
	if err := json.Unmarshal(credential.Reveal(), &c); err != nil {
		return nil, errors.New("cloudflare: the credential is not the expected JSON object")
	}
	if c.APIToken == "" || strings.TrimSpace(c.APIToken) != c.APIToken || strings.ContainsAny(c.APIToken, "\r\n ") {
		return nil, errors.New("cloudflare: api_token is required")
	}
	if c.ZoneID != "" && len(env.Zones) > 1 {
		return nil, errors.New("cloudflare: zone_id is for a profile with one zone; this profile has several")
	}
	if c.ZoneID != "" && !identifier.MatchString(c.ZoneID) {
		return nil, errors.New("cloudflare: invalid zone_id")
	}
	u, err := url.Parse(base)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, errors.New("cloudflare: the API URL is not valid")
	}
	client := env.Client(u.Hostname())
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &provider{base: u, token: c.APIToken, zoneID: c.ZoneID, zones: env.Zones, http: client, env: env}, nil
}

func (p *provider) PropagationDelay() time.Duration { return 0 }
func (p *provider) Hosts() []string                 { return []string{p.base.Host} }

// Page sizes asked for. UNVERIFIED (2): the largest page each listing allows.
const (
	recordsPerPage = 100
	zonesPerPage   = 50
	// maxPages bounds how many pages one listing follows.
	maxPages = 100
)

// envelope is Cloudflare's answer to every request.
type envelope struct {
	Success    bool            `json:"success"`
	Errors     []apiError      `json:"errors"`
	Result     json.RawMessage `json:"result"`
	ResultInfo *resultInfo     `json:"result_info"`
}

type apiError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// resultInfo says which page of a listing this is. UNVERIFIED (2).
type resultInfo struct {
	Page       int `json:"page"`
	PerPage    int `json:"per_page"`
	Count      int `json:"count"`
	TotalCount int `json:"total_count"`
	TotalPages int `json:"total_pages"`
}

// answer is what a call learned besides its result: the HTTP status and the
// codes of the errors in the envelope, so that callers decide by those and
// never by the text of an error.
type answer struct {
	Status int
	Codes  []int
	Info   *resultInfo
}

// authCodes are the error codes of an answer with HTTP 400 that mean the token
// was not accepted. UNVERIFIED (7).
var authCodes = []int{6003, 6111, 9103, 10000}

// existsCodes mean that a record with the same name and content exists already.
// UNVERIFIED (5).
var existsCodes = []int{81057, 81058}

func hasAny(codes, of []int) bool {
	return slices.ContainsFunc(codes, func(c int) bool { return slices.Contains(of, c) })
}

// do performs one request. The token never appears in an error. Errors are
// classified by HTTP status, and by the error codes of the envelope where the
// status alone is ambiguous, never by their text.
func (p *provider) do(ctx context.Context, method, path string, query url.Values, in, out any, what string) (answer, error) {
	var ans answer
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return ans, remote.New(remote.Terminal, "cloudflare: encode "+what, err)
		}
		body = bytes.NewReader(b)
	}
	u := p.base.JoinPath(path)
	u.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return ans, remote.New(remote.Terminal, "cloudflare: "+what, err)
	}
	req.Header.Set("Authorization", "Bearer "+p.token)
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	write := method != http.MethodGet
	resp, err := p.http.Do(req)
	if err != nil {
		kind := remote.Retryable
		if write {
			kind = remote.Unknown // the request may have been applied
		}
		if errors.Is(err, netguard.ErrRefused) {
			kind = remote.Terminal
		}
		return ans, &remote.Error{Kind: kind, Host: p.base.Host, Msg: "cloudflare: " + what, Err: err}
	}
	defer resp.Body.Close()
	ans.Status = resp.StatusCode
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	var env envelope
	parsed := len(data) <= maxBody && json.Unmarshal(data, &env) == nil
	if parsed {
		for _, e := range env.Errors {
			ans.Codes = append(ans.Codes, e.Code)
		}
		ans.Info = env.ResultInfo
	}
	// Timeouts and asynchronous acceptance do not confirm a write. Read
	// back before repeating it, with the same delay as a failed read.
	unusable := func(detail string, err error) error {
		kind := remote.Retryable
		if write {
			kind = remote.Unknown
		}
		return &remote.Error{Kind: kind, Host: p.base.Host, Msg: "cloudflare: " + what + ": " + detail,
			RetryAfter: remote.ParseRetryAfter(resp.Header.Get("Retry-After"), p.env.Now()), Err: err}
	}
	if resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode == http.StatusAccepted {
		return ans, unusable(http.StatusText(resp.StatusCode), nil)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		if resp.StatusCode == http.StatusBadRequest && hasAny(ans.Codes, authCodes) {
			// UNVERIFIED (7): a rejected credential may be answered with 400.
			return ans, &remote.Error{Kind: remote.Unauthorized, Host: p.base.Host, Msg: fmt.Sprintf("cloudflare: %s: HTTP 400 (the token was not accepted, code %d)", what, ans.Codes[0])}
		}
		return ans, remote.FromStatus(resp.StatusCode, resp.Header.Get("Retry-After"), p.env.Now(), p.base.Host, "cloudflare: "+what, write)
	}
	if readErr != nil {
		return ans, unusable("response lost", readErr)
	}
	if !parsed {
		return ans, unusable("response is not JSON", nil)
	}
	if !env.Success { // UNVERIFIED (11)
		msg := "cloudflare: " + what + ": the API reported failure"
		if len(ans.Codes) > 0 {
			msg += fmt.Sprintf(" (code %d)", ans.Codes[0])
		}
		return ans, &remote.Error{Kind: remote.Terminal, Host: p.base.Host, Msg: msg}
	}
	if out != nil {
		if err := json.Unmarshal(env.Result, out); err != nil {
			return ans, unusable("unexpected response shape", nil)
		}
	}
	return ans, nil
}

// all returns every item of a listing, following its pages. Whether there is
// another page comes from result_info; where an answer has none, a full page
// means there may be one.
func all[T any](ctx context.Context, p *provider, path string, query url.Values, perPage int, what string) ([]T, error) {
	var out []T
	var first *resultInfo
	invalid := func() error {
		return &remote.Error{Kind: remote.Retryable, Host: p.base.Host, Msg: "cloudflare: " + what + ": incomplete or changing page results"}
	}
	for page := 1; page <= maxPages; page++ {
		q := url.Values{}
		for k, v := range query {
			q[k] = v
		}
		q.Set("page", strconv.Itoa(page))
		q.Set("per_page", strconv.Itoa(perPage))
		var items []T
		ans, err := p.do(ctx, http.MethodGet, path, q, nil, &items, what)
		if err != nil {
			return nil, err
		}
		if items == nil || len(items) > perPage {
			return nil, invalid()
		}
		out = append(out, items...)
		more := len(items) >= perPage
		// This is an offset listing, never a cursor request. Conflicting
		// metadata can otherwise turn a partial result into permission to write.
		if page == 1 {
			first = ans.Info
		}
		if (first == nil) != (ans.Info == nil) {
			return nil, invalid()
		}
		if info := ans.Info; info != nil {
			if info.Page != page || info.Count != len(items) || info.PerPage < 1 || info.PerPage > perPage ||
				info.TotalCount != first.TotalCount || info.TotalPages != first.TotalPages || info.PerPage != first.PerPage ||
				info.TotalPages < 0 || info.TotalPages > maxPages || len(items) > info.PerPage {
				return nil, invalid()
			}
			more = page < info.TotalPages
			if more && (len(items) != info.PerPage || len(out) >= info.TotalCount) ||
				!more && (len(out) != info.TotalCount || info.TotalPages == 0 && len(out) != 0) {
				return nil, invalid()
			}
		}
		if !more || len(items) == 0 {
			return out, nil
		}
	}
	return nil, remote.Errorf(remote.Retryable, "cloudflare: %s: more than %d pages", what, maxPages)
}

type zoneInfo struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// zone returns the id of the zone fqdn lies in.
func (p *provider) zone(ctx context.Context, fqdn string) (string, error) {
	name := dnsplan.ZoneOf(fqdn, p.zones)
	if name == "" {
		return "", remote.Errorf(remote.Terminal, "cloudflare: %s is outside the zones of this profile", fqdn)
	}
	if p.zoneID != "" {
		return p.zoneID, p.verifyZoneID(ctx, name)
	}
	// UNVERIFIED (1): the name filter matches exactly.
	zones, err := all[zoneInfo](ctx, p, "zones", url.Values{"name": {name}}, zonesPerPage, "find the zone")
	if err != nil {
		return "", err
	}
	for _, z := range zones {
		if dnsprovider.EqualDNSName(z.Name, name) && identifier.MatchString(z.ID) {
			return z.ID, nil
		}
	}
	return "", remote.Errorf(remote.Terminal, "cloudflare: the token sees no zone %s", name)
}

// verifyZoneID checks, once for this provider, that the zone_id of the
// credential is the zone of the profile and not another zone the token can
// write to. UNVERIFIED (12): GET /zones/{id} returns the name of the zone.
func (p *provider) verifyZoneID(ctx context.Context, name string) error {
	if p.checked.Load() {
		return nil
	}
	var z zoneInfo
	if _, err := p.do(ctx, http.MethodGet, "zones/"+url.PathEscape(p.zoneID), nil, nil, &z, "check the zone id"); err != nil {
		return err
	}
	if z.ID != p.zoneID || !dnsprovider.EqualDNSName(z.Name, name) {
		return remote.Errorf(remote.Terminal, "cloudflare: the zone_id is the id of the zone %s, not of %s", z.Name, name)
	}
	p.checked.Store(true)
	return nil
}

type record struct {
	ID      string  `json:"id"`
	Type    string  `json:"type"`
	Name    string  `json:"name"`
	Content *string `json:"content"`
}

// A challenge is one TXT string, returned raw or in one pair of quotes.
func (r record) matches(fqdn, value string) bool {
	return r.Type == "TXT" && dnsprovider.EqualDNSName(r.Name, strings.TrimSuffix(fqdn, ".")) &&
		r.Content != nil && (*r.Content == value || *r.Content == strconv.Quote(value))
}

// list returns the TXT records of the zone at exactly fqdn. UNVERIFIED (2).
func (p *provider) list(ctx context.Context, zoneID, fqdn string) ([]record, error) {
	name := strings.TrimSuffix(fqdn, ".")
	out, err := all[record](ctx, p, "zones/"+url.PathEscape(zoneID)+"/dns_records", url.Values{"type": {"TXT"}, "name": {name}}, recordsPerPage, "list records")
	if err != nil {
		return nil, err
	}
	kept := out[:0]
	seen := make(map[string]bool)
	for _, r := range out {
		if !identifier.MatchString(r.ID) || seen[r.ID] || r.Name == "" || r.Type == "" || r.Content == nil {
			return nil, remote.Errorf(remote.Retryable, "cloudflare: incomplete or repeated record in listing")
		}
		seen[r.ID] = true
		if r.Type == "TXT" && dnsprovider.EqualDNSName(r.Name, name) {
			kept = append(kept, r)
		}
	}
	return kept, nil
}

func hasValue(rs []record, fqdn, value string) bool {
	return slices.ContainsFunc(rs, func(r record) bool { return r.matches(fqdn, value) })
}

// Present adds the record unless the zone already has it: it lists first, so
// a create whose answer was lost is not repeated. If the create is refused
// because the record exists (a listing that missed it), it lists again and goes
// on when name and content are there.
func (p *provider) Present(ctx context.Context, fqdn, value string) error {
	zoneID, err := p.zone(ctx, fqdn)
	if err != nil {
		return err
	}
	have, err := p.list(ctx, zoneID, fqdn)
	if err != nil {
		return err
	}
	if hasValue(have, fqdn, value) {
		return nil
	}
	// UNVERIFIED (4): the body of a create.
	var created record
	ans, err := p.do(ctx, http.MethodPost, "zones/"+url.PathEscape(zoneID)+"/dns_records", nil,
		map[string]any{"type": "TXT", "name": strings.TrimSuffix(fqdn, "."), "content": value, "ttl": ttl}, &created, "create record")
	if err == nil {
		if !identifier.MatchString(created.ID) || !created.matches(fqdn, value) {
			return &remote.Error{Kind: remote.Unknown, Host: p.base.Host, Msg: "cloudflare: create response did not confirm the requested TXT record"}
		}
		return nil
	}
	if ans.Status == http.StatusBadRequest && remote.KindOf(err) != remote.Unauthorized && hasAny(ans.Codes, existsCodes) {
		again, lerr := p.list(ctx, zoneID, fqdn)
		if lerr != nil {
			return lerr
		}
		if hasValue(again, fqdn, value) {
			return nil
		}
	}
	return err
}

// CleanUp removes exactly the records of (fqdn, value); none is not an error.
func (p *provider) CleanUp(ctx context.Context, fqdn, value string) error {
	zoneID, err := p.zone(ctx, fqdn)
	if err != nil {
		return err
	}
	have, err := p.list(ctx, zoneID, fqdn)
	if err != nil {
		return err
	}
	if !hasValue(have, fqdn, value) {
		return nil
	}
	for _, r := range have {
		if !r.matches(fqdn, value) {
			continue
		}
		// Record IDs survive edits. Recheck the exact tuple just before
		// deletion. The API does not provide an atomic compare-and-delete.
		path := "zones/" + url.PathEscape(zoneID) + "/dns_records/" + url.PathEscape(r.ID)
		var current record
		ans, err := p.do(ctx, http.MethodGet, path, nil, nil, &current, "confirm record")
		if ans.Status == http.StatusNotFound {
			continue
		}
		if err != nil {
			return err
		}
		if current.ID != r.ID || !current.matches(fqdn, value) {
			return remote.Errorf(remote.Retryable, "cloudflare: challenge record changed before cleanup")
		}
		if ans, err := p.do(ctx, http.MethodDelete, path, nil, nil, nil, "delete record"); err != nil && ans.Status != http.StatusNotFound {
			return err
		}
	}
	// Even a successful DELETE (or 404) concerns just one ID. Only a
	// complete read proves the challenge value is absent.
	remaining, err := p.list(ctx, zoneID, fqdn)
	if err != nil {
		return err
	}
	if hasValue(remaining, fqdn, value) {
		return remote.Errorf(remote.Retryable, "cloudflare: challenge TXT value still present after cleanup")
	}
	return nil
}
