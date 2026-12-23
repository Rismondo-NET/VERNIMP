// Package azuredns writes DNS-01 challenge values in one Azure public DNS zone.
package azuredns

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	ID           = "azure-dns"
	apiVersion   = "2018-05-01"
	maxBody      = 1 << 20
	challengeTTL = 60
	creatorKey   = "vernimp-challenge-creator"
)

type cloud struct {
	arm, authority string
}

// Hostnames are fixed independently of the profile's identifiers and secrets.
var clouds = map[string]cloud{
	"public":        {"management.azure.com", "login.microsoftonline.com"},
	"us-government": {"management.usgovcloudapi.net", "login.microsoftonline.us"},
	"china":         {"management.chinacloudapi.cn", "login.chinacloudapi.cn"},
}

var (
	uuid          = regexp.MustCompile(`^[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$`)
	resourceGroup = regexp.MustCompile(`^[\pL\p{Nd}_().-]{1,90}$`)
)

type credential struct {
	Subscription   string `json:"subscription_id"`
	ResourceGroup  string `json:"resource_group"`
	Cloud          string `json:"cloud"`
	Tenant         string `json:"tenant_id"`
	Client         string `json:"client_id"`
	Authentication string `json:"authentication"`
	Secret         string `json:"client_secret"`
	Certificate    string `json:"certificate_pem"`
	Key            string `json:"private_key_pkcs8"`
}

func Definition() dnsprovider.Definition { return definition("", "") }

// DefinitionForTest uses local service doubles supplied by test code.
func DefinitionForTest(arm, authority string) dnsprovider.Definition {
	return definition(arm, authority)
}

func definition(arm, authority string) dnsprovider.Definition {
	return dnsprovider.Definition{
		ID: ID, SingleZone: true, DisplayName: "Azure DNS",
		Rank: 30, Tested: dnsprovider.SimulatedOnly,
		Fields: []dnsprovider.Field{
			{Name: "subscription_id", Description: "Azure subscription ID", Required: true},
			{Name: "resource_group", Description: "Resource group", Hint: "The resource group that contains the DNS zone.", Required: true},
			{Name: "cloud", Description: "Azure cloud", Default: "public", Choices: dnsprovider.FixedChoices(
				dnsprovider.Choice{Value: "public", Label: "Azure Public"},
				dnsprovider.Choice{Value: "us-government", Label: "Azure US Government"},
				dnsprovider.Choice{Value: "china", Label: "Azure China"},
			)},
			{Name: "tenant_id", Description: "Microsoft Entra tenant ID", Required: true},
			{Name: "client_id", Description: "Application or managed identity client ID", Required: true},
			{Name: "authentication", Description: "Authentication", Default: "certificate", Choices: dnsprovider.FixedChoices(
				dnsprovider.Choice{Value: "certificate", Label: "Certificate"},
				dnsprovider.Choice{Value: "client-secret", Label: "Client secret"},
				dnsprovider.Choice{Value: "managed-identity", Label: "Managed identity"},
			),
				// The managed identity is the server's own Azure identity.
				PlatformIdentityValues: []string{"managed-identity"}},
			{Name: "certificate_pem", Description: "Public certificate", Hint: "Paste the PEM certificate registered in Microsoft Entra.", Multiline: true, ShowWhen: &dnsprovider.FieldCondition{Field: "authentication", Value: "certificate"}},
			{Name: "private_key_pkcs8", Description: "Matching private key", Hint: "Paste a PKCS#8 PEM key or base64-encoded PKCS#8 DER.", Secret: true, Multiline: true, ShowWhen: &dnsprovider.FieldCondition{Field: "authentication", Value: "certificate"}},
			{Name: "client_secret", Description: "Application client secret", Secret: true, ShowWhen: &dnsprovider.FieldCondition{Field: "authentication", Value: "client-secret"}},
		},
		New: func(secret vault.Secret, env dnsprovider.Env) (dnsprovider.Provider, error) {
			return newProvider(arm, authority, secret, env)
		},
	}
}

type provider struct {
	zone string
	path *url.URL
	http *http.Client
	auth *tokenSource
	now  func() time.Time

	outstandingChallenges func(context.Context, string, string) ([]string, error)
}

func newProvider(arm, login string, secret vault.Secret, env dnsprovider.Env) (*provider, error) {
	var c credential
	if json.Unmarshal(secret.Reveal(), &c) != nil {
		return nil, errors.New("Azure DNS needs a credential object")
	}
	if len(env.Zones) != 1 || !internalca.ValidDNSName(env.Zones[0]) {
		return nil, errors.New("Azure DNS needs exactly one DNS zone")
	}
	if !uuid.MatchString(c.Subscription) || !resourceGroup.MatchString(c.ResourceGroup) || strings.HasSuffix(c.ResourceGroup, ".") {
		return nil, errors.New("Azure DNS needs a valid subscription ID and resource group")
	}
	if !uuid.MatchString(c.Tenant) || !uuid.MatchString(c.Client) {
		return nil, errors.New("Azure DNS needs valid tenant and client IDs")
	}
	azure, ok := clouds[defaultCloud(c.Cloud)]
	if !ok {
		return nil, errors.New("Choose public, us-government, or china for the Azure cloud")
	}
	if env.Guard == nil || env.Now == nil {
		return nil, errors.New("Azure DNS requires a network guard and clock")
	}
	if arm == "" {
		arm = "https://" + azure.arm
	}
	if login == "" {
		login = "https://" + azure.authority
	}
	armURL, err := url.Parse(arm)
	if err != nil || armURL.Host == "" {
		return nil, errors.New("Azure DNS has an invalid ARM endpoint")
	}
	loginURL, err := url.Parse(login)
	if err != nil || loginURL.Host == "" {
		return nil, errors.New("Azure DNS has an invalid token endpoint")
	}
	options := netguard.Options{TLS: &tls.Config{MinVersion: tls.VersionTLS12, Time: env.Now}, DisableKeepAlives: true}
	client := func(u *url.URL) *http.Client {
		policy := env.Policy
		policy.Hosts = []string{u.Hostname()}
		h := env.Guard.Client(policy, options)
		// ARM and Entra calls have fixed paths. In particular, do not replay a
		// client credential or a conditional request to a redirect target.
		h.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		return h
	}
	auth, err := newTokenSource(c, loginURL, client(loginURL), "https://"+azure.arm+"/.default", env.Now)
	if err != nil {
		return nil, err
	}
	zone := strings.ToLower(env.Zones[0])
	path := armURL.JoinPath("subscriptions", c.Subscription, "resourceGroups", c.ResourceGroup, "providers", "Microsoft.Network", "dnsZones", zone, "TXT")
	return &provider{zone: zone, path: path, http: client(armURL), auth: auth, now: env.Now,
		outstandingChallenges: env.OutstandingChallenges}, nil
}

func defaultCloud(name string) string {
	if name == "" {
		return "public"
	}
	return name
}

func (p *provider) PropagationDelay() time.Duration { return 0 }

func (p *provider) Hosts() []string { return []string{p.path.Host, p.auth.url.Host} }

func (p *provider) Present(ctx context.Context, fqdn, value string) error {
	return p.change(ctx, fqdn, value, true)
}

func (p *provider) CleanUp(ctx context.Context, fqdn, value string) error {
	return p.change(ctx, fqdn, value, false)
}

type txtRecord struct {
	Value []string `json:"value"`
}

type properties struct {
	TTL        uint32            `json:"TTL"`
	Metadata   map[string]string `json:"metadata,omitempty"`
	TXTRecords []txtRecord       `json:"TXTRecords"`
}

type recordSet struct {
	ETag       string     `json:"etag,omitempty"`
	Properties properties `json:"properties"`
}

func (p *provider) change(ctx context.Context, fqdn, value string, present bool) error {
	name, ok := dnsprovider.ChallengeRelative(fqdn, p.zone)
	if !ok || value == "" || len(value) > 255 {
		return problem(remote.Errorf(remote.Terminal, "Azure DNS can change only challenge TXT values in the configured zone"), cause.DNSUpdateRefused)
	}
	u := p.path.JoinPath(name)
	u.RawQuery = url.Values{"api-version": {apiVersion}}.Encode()
	token, err := p.auth.token(ctx)
	if err != nil {
		return err
	}
	creator := challengeMarker(value)
	// A rejected precondition is safe to retry immediately with a refreshed
	// read. The job scheduler handles throttling and unknown outcomes with
	// bounded backoff. Each pass starts by reading and comparing the TXT set.
	for range 3 {
		set, found, err := p.read(ctx, u, token)
		if err != nil {
			return err
		}
		records := set.Properties.TXTRecords
		owns := func(r txtRecord) bool { return len(r.Value) == 1 && r.Value[0] == value }
		if slices.ContainsFunc(records, owns) == present {
			return nil
		}
		header, tag := "If-Match", set.ETag
		if !found {
			// Include ownership in the conditional create intent. ARM stores it
			// atomically with the record, so it survives a lost reply or restart.
			set.Properties.TTL = challengeTTL
			set.Properties.Metadata = map[string]string{creatorKey: creator}
			header, tag = "If-None-Match", "*"
		}
		method := http.MethodPut
		if present {
			set.Properties.TXTRecords = append(records, txtRecord{Value: []string{value}})
		} else {
			set.Properties.TXTRecords = slices.DeleteFunc(records, owns)
			if set.Properties.Metadata[creatorKey] == creator {
				if len(set.Properties.TXTRecords) == 0 && len(set.Properties.Metadata) == 1 && set.Properties.TTL == challengeTTL {
					method = http.MethodDelete
				} else {
					next, err := p.nextMarker(ctx, fqdn, value, set.Properties.TXTRecords)
					if err != nil {
						return err
					}
					if next == "" {
						delete(set.Properties.Metadata, creatorKey)
					} else {
						set.Properties.Metadata[creatorKey] = next
					}
				}
			}
		}
		set.ETag = ""
		retry, err := p.write(ctx, u, token, method, header, tag, set)
		if !retry {
			return err
		}
	}
	return problem(remote.Errorf(remote.Retryable, "The Azure DNS record set changed during each update attempt"), cause.DNSETagConflict)
}

func challengeMarker(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}

func (p *provider) nextMarker(ctx context.Context, owner, removing string, records []txtRecord) (string, error) {
	if len(records) == 0 || p.outstandingChallenges == nil {
		return "", nil
	}
	written, err := p.outstandingChallenges(ctx, owner, removing)
	if err != nil {
		return "", problem(remote.Errorf(remote.Retryable, "The outstanding DNS challenges could not be read"), cause.DNSProviderUnavailable)
	}
	for _, record := range records {
		if len(record.Value) == 1 && slices.Contains(written, record.Value[0]) {
			return challengeMarker(record.Value[0]), nil
		}
	}
	return "", nil
}

func (p *provider) read(ctx context.Context, u *url.URL, token vault.Secret) (recordSet, bool, error) {
	var set recordSet
	res, err := call(ctx, p.http, http.MethodGet, u, token, "", nil, "", "")
	if err != nil {
		return set, false, networkError(err, u.Host, false)
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotFound {
		return set, false, p.checkParent(ctx, res.Body, token)
	}
	if res.StatusCode != http.StatusOK {
		return set, false, serviceError(res, u.Host, false, false, p.now())
	}
	name := strings.TrimPrefix(u.Path, p.path.Path+"/")
	set, ok := readTXT(res.Body, name, p.zone)
	if !ok {
		return set, false, problem(remote.Errorf(remote.Retryable, "Azure DNS returned an unreadable TXT record set"), cause.DNSResponseInvalid)
	}
	set.ETag = revision(set.ETag, res.Header.Values("ETag"))
	if set.ETag == "" {
		return set, false, problem(remote.Errorf(remote.Retryable, "Azure DNS returned a TXT set without a usable ETag"), cause.DNSResponseInvalid)
	}
	return set, true, nil
}

// Never use a newer header to authorize replacing a stale body. ARM uses
// bare revision IDs in JSON, while an HTTP ETag may quote the same ID.
func revision(body string, headers []string) string {
	if len(headers) > 1 {
		return ""
	}
	tag := body
	if len(headers) == 1 {
		tag = headers[0]
		if body != "" && tag != body && tag != `"`+body+`"` {
			return ""
		}
	}
	if tag == "*" || strings.IndexFunc(tag, func(r rune) bool { return r < 33 || r > 126 || r == ',' }) >= 0 {
		return ""
	}
	return tag
}

// ARM replaces the whole set on PUT. Check its identity when supplied and
// distinguish an explicit empty set from an incomplete answer. Decode each
// string through a pointer so JSON null cannot silently become an empty string.
func readTXT(body io.Reader, name, zone string) (recordSet, bool) {
	var found struct {
		ETag       string `json:"etag"`
		Name       string `json:"name"`
		Type       string `json:"type"`
		Properties struct {
			FQDN       string             `json:"fqdn"`
			TTL        int32              `json:"TTL"`
			Metadata   map[string]*string `json:"metadata"`
			TXTRecords []struct {
				Value []*string `json:"value"`
			} `json:"TXTRecords"`
		} `json:"properties"`
	}
	props := &found.Properties
	if decode(body, &found) != nil || props.TTL < 1 || props.TXTRecords == nil ||
		found.Name != "" && !dnsprovider.EqualDNSName(found.Name, name) ||
		found.Type != "" && !strings.EqualFold(found.Type, "Microsoft.Network/dnsZones/TXT") ||
		props.FQDN != "" && !dnsprovider.EqualDNSName(strings.TrimSuffix(props.FQDN, "."), name+"."+zone) {
		return recordSet{}, false
	}
	set := recordSet{ETag: found.ETag, Properties: properties{
		TTL:        uint32(props.TTL),
		Metadata:   make(map[string]string, len(props.Metadata)),
		TXTRecords: make([]txtRecord, len(props.TXTRecords)),
	}}
	for key, value := range props.Metadata {
		if value == nil {
			return recordSet{}, false
		}
		set.Properties.Metadata[key] = *value
	}
	for i, record := range props.TXTRecords {
		if len(record.Value) == 0 {
			return recordSet{}, false
		}
		chunks := make([]string, len(record.Value))
		for j, chunk := range record.Value {
			if chunk == nil {
				return recordSet{}, false
			}
			chunks[j] = *chunk
		}
		set.Properties.TXTRecords[i].Value = chunks
	}
	return set, true
}

func (p *provider) checkParent(ctx context.Context, body io.Reader, token vault.Secret) error {
	var answer struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	missing := func() error {
		return problem(remote.Errorf(remote.Terminal, "Azure DNS could not find the configured zone or resource group"), cause.DNSUpdateRefused)
	}
	if decode(body, &answer) == nil {
		switch answer.Error.Code {
		case "ParentResourceNotFound", "ResourceGroupNotFound", "ZoneNotFound", "DnsZoneNotFound":
			return missing()
		}
	}
	zone := p.path.JoinPath("..")
	zone.RawQuery = url.Values{"api-version": {apiVersion}}.Encode()
	res, err := call(ctx, p.http, http.MethodGet, zone, token, "", nil, "", "")
	if err != nil {
		return networkError(err, zone.Host, false)
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusOK:
		return nil
	case http.StatusNotFound:
		return missing()
	default:
		return serviceError(res, zone.Host, false, false, p.now())
	}
}

func (p *provider) write(ctx context.Context, u *url.URL, token vault.Secret, method, header, tag string, set recordSet) (bool, error) {
	var body []byte
	if method == http.MethodPut {
		var err error
		body, err = json.Marshal(set)
		if err != nil {
			return false, remote.Errorf(remote.Terminal, "The Azure DNS TXT record set could not be encoded")
		}
	}
	res, err := call(ctx, p.http, method, u, token, "application/json", body, header, tag)
	if err != nil {
		return false, networkError(err, u.Host, true)
	}
	defer res.Body.Close()
	switch status := res.StatusCode; {
	case status == http.StatusPreconditionFailed:
		return true, nil
	case status == http.StatusOK,
		method == http.MethodPut && status == http.StatusCreated,
		method == http.MethodDelete && status == http.StatusNoContent:
		return false, nil
	default:
		return false, serviceError(res, u.Host, true, false, p.now())
	}
}

func call(ctx context.Context, client *http.Client, method string, u *url.URL, bearer vault.Secret, contentType string, body []byte, condition, etag string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if !bearer.IsZero() {
		req.Header.Set("Authorization", "Bearer "+string(bearer.Reveal()))
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", contentType)
	}
	if condition != "" {
		req.Header.Set(condition, etag)
	}
	return client.Do(req)
}

func decode(r io.Reader, dst any) error {
	body, err := io.ReadAll(io.LimitReader(r, maxBody+1))
	if err != nil || len(body) > maxBody {
		return errors.New("Azure DNS response could not be read")
	}
	defer clear(body)
	return json.Unmarshal(body, dst)
}

func problem(err error, code string) error { return cause.With(err, code, nil) }

func networkError(err error, host string, write bool) error {
	kind, code := remote.Retryable, cause.DNSProviderUnavailable
	switch {
	case errors.Is(err, netguard.ErrRefused):
		return problem(&remote.Error{Kind: remote.Terminal, Host: host, Msg: "The network policy refused the Azure DNS endpoint", Err: netguard.Refusal(err)}, cause.DNSUpdateRefused)
	case write:
		kind, code = remote.Unknown, cause.DNSWriteUnknown
	}
	return problem(&remote.Error{Kind: kind, Host: host, Msg: "The Azure DNS service could not be reached"}, code)
}

func serviceError(res *http.Response, host string, write, auth bool, now time.Time) error {
	msg := "Azure DNS refused the TXT record request"
	if auth {
		msg = "Microsoft Entra refused the token request"
	}
	err := remote.FromStatus(res.StatusCode, res.Header.Get("Retry-After"), now, host, msg, write)
	// A timeout or unexpected 2xx (such as 202 Accepted) does not establish
	// the result. Resume through change's GET after the service's backoff.
	if res.StatusCode == http.StatusRequestTimeout || res.StatusCode >= 200 && res.StatusCode < 300 {
		err.Kind = remote.Retryable
		if write {
			err.Kind = remote.Unknown
		}
		err.RetryAfter = remote.ParseRetryAfter(res.Header.Get("Retry-After"), now)
	}
	code := cause.DNSUpdateRefused
	switch err.Kind {
	case remote.Unknown:
		code = cause.DNSWriteUnknown
	case remote.Retryable:
		code = cause.DNSProviderUnavailable
	case remote.RateLimited:
		code = cause.DNSProviderThrottled
	case remote.Unauthorized:
		code = cause.DNSProviderAuth
	default:
		if auth && res.StatusCode == http.StatusBadRequest {
			err.Kind, code = remote.Unauthorized, cause.DNSProviderAuth
		}
	}
	return problem(err, code)
}
