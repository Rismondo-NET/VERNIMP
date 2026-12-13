// Package entraid speaks OpenID Connect to Microsoft Entra ID for the console
// sign-in: one tenant, the public cloud, the authorization code flow with PKCE,
// a certificate client assertion. The endpoints are fixed: nothing an operator
// types decides where a request goes, and no discovery document is read.
//
// Nothing here stores or logs a code, a token or an assertion.
package entraid

import (
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/Rismondo-NET/VERNIMP/internal/authn/clientassert"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	loginHost = "login.microsoftonline.com"

	// maxDocument bounds every answer that is read.
	maxDocument = 512 << 10
	maxKeys     = 50
	// keyLifetime is how long fetched signing keys are used, keyFreshness how
	// old they may be before a sign-in is started without asking again, and
	// keyInterval the least time between two fetches, whatever asked for them.
	keyLifetime  = 24 * time.Hour
	keyFreshness = time.Hour
	keyInterval  = time.Minute
	// minKeyBits is the smallest signing key that is believed.
	minKeyBits = 2048
	// requestTimeout bounds one request to the provider.
	requestTimeout = 10 * time.Second
)

// TestNetwork stands in for the public cloud in tests and in the development
// server. It is set by code only, never from configuration, and both origins
// have to be on this machine.
type TestNetwork struct {
	// Origin is where the server sends its requests: https and a loopback
	// address. BrowserOrigin is where the browser is sent; empty means Origin.
	Origin, BrowserOrigin string
	Roots                 *x509.CertPool
}

// Client talks to the directory.
type Client struct {
	Guard *netguard.Guard
	Clock clock.Clock
	Test  *TestNetwork

	mu   sync.Mutex
	keys map[string]*keySet // by tenant

	problemMu sync.Mutex
	problemAt time.Time
}

type keySet struct {
	keys      map[string]*rsa.PublicKey
	fetched   time.Time
	attempted time.Time
	failed    bool
	// inflight is closed when the request under way has been answered.
	inflight chan struct{}
}

// Unreached reports whether the latest request to the provider, within the last
// five minutes, failed to reach the provider or hit a service limit.
func (c *Client) Unreached() bool {
	c.problemMu.Lock()
	defer c.problemMu.Unlock()
	return !c.problemAt.IsZero() && c.Clock.Now().Sub(c.problemAt) < 5*time.Minute
}

func (c *Client) reached(ok bool) {
	c.problemMu.Lock()
	defer c.problemMu.Unlock()
	if ok {
		c.problemAt = time.Time{}
		return
	}
	c.problemAt = c.Clock.Now()
}

// Issuer is the issuer of a tenant's tokens.
func Issuer(tenant string) string { return "https://" + loginHost + "/" + tenant + "/v2.0" }

func (c *Client) origin(browser bool) (string, error) {
	if c.Test == nil {
		return "https://" + loginHost, nil
	}
	raw := c.Test.Origin
	if browser && c.Test.BrowserOrigin != "" {
		raw = c.Test.BrowserOrigin
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Path != "" || u.RawQuery != "" {
		return "", errors.New("entraid: the test origin is not an https origin")
	}
	ip := net.ParseIP(u.Hostname())
	if (ip == nil || !ip.IsLoopback()) && !(browser && u.Hostname() == "localhost") {
		return "", errors.New("entraid: the test origin is not on this machine")
	}
	return raw, nil
}

// Authorize is one request to the authorization endpoint.
type Authorize struct {
	Tenant, ClientID, RedirectURI string
	State, Nonce, Challenge       string
	// Fresh makes the person sign in again, whatever session the provider has.
	Fresh bool
	// Choose lets the person pick the account.
	Choose bool
}

// AuthorizeURL is where the browser is sent.
func (c *Client) AuthorizeURL(a Authorize) (string, error) {
	origin, err := c.origin(true)
	if err != nil {
		return "", err
	}
	q := url.Values{
		"client_id": {a.ClientID}, "response_type": {"code"}, "redirect_uri": {a.RedirectURI}, "response_mode": {"form_post"},
		"scope": {"openid profile"}, "state": {a.State}, "nonce": {a.Nonce}, "code_challenge": {a.Challenge}, "code_challenge_method": {"S256"},
	}
	switch {
	case a.Fresh:
		q.Set("prompt", "login")
		q.Set("max_age", "0")
	case a.Choose:
		q.Set("prompt", "select_account")
	}
	return origin + "/" + a.Tenant + "/oauth2/v2.0/authorize?" + q.Encode(), nil
}

func (c *Client) http() *http.Client {
	policy := netguard.Policy{Hosts: []string{loginHost}, PublicOnly: true}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, Time: c.Clock.Now}
	if c.Test != nil {
		loopback, err := netguard.ParseAddressList([]string{"127.0.0.0/8", "::1"})
		if err != nil {
			panic(err) // checked constants, not operator input
		}
		policy = netguard.Policy{AllowLoopback: true, Within: &loopback}
		cfg.RootCAs = c.Test.Roots
	}
	client := c.Guard.Client(policy, netguard.Options{TLS: cfg, Timeout: requestTimeout, DisableKeepAlives: true})
	// A code or an assertion is never replayed to wherever a redirect says.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return client
}

// do sends a request and returns the status and the bounded body.
func (c *Client) do(ctx context.Context, method, address string, form url.Values) (int, []byte, error) {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, address, body)
	if err != nil {
		return 0, nil, err
	}
	req.GetBody = nil
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	req.Header.Set("Accept", "application/json")
	res, err := c.http().Do(req)
	if err != nil {
		c.reached(false)
		return 0, nil, err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, maxDocument+1))
	if err != nil || len(data) > maxDocument {
		c.reached(false)
		return 0, nil, errors.New("entraid: the answer was interrupted or too large")
	}
	c.reached(res.StatusCode < 500 && res.StatusCode != http.StatusTooManyRequests)
	return res.StatusCode, data, nil
}

// Exchange is one redemption of an authorization code.
type Exchange struct {
	Tenant, ClientID, RedirectURI string
	Code, Verifier                string
	CertificatePEM                string
	Key                           vault.Secret
}

var (
	oauthError = regexp.MustCompile(`^[a-z_]{1,64}$`)
	aadsts     = regexp.MustCompile(`AADSTS([0-9]{4,9})`)
)

// Redeem exchanges the code for an ID token. The other tokens of the answer are
// not kept.
func (c *Client) Redeem(ctx context.Context, x Exchange) (string, error) {
	origin, err := c.origin(false)
	if err != nil {
		return "", err
	}
	endpoint := origin + "/" + x.Tenant + "/oauth2/v2.0/token"
	assertion, err := clientassert.Mint(x.CertificatePEM, x.Key, x.ClientID, endpoint, c.Clock.Now())
	if err != nil {
		return "", Refuse(CredentialUnusable)
	}
	status, data, err := c.do(ctx, http.MethodPost, endpoint, url.Values{
		"client_id": {x.ClientID}, "grant_type": {"authorization_code"}, "code": {x.Code}, "redirect_uri": {x.RedirectURI},
		"code_verifier": {x.Verifier}, "scope": {"openid profile"}, "client_assertion_type": {clientassert.Type}, "client_assertion": {assertion},
	})
	if err != nil || status >= 500 || status == http.StatusTooManyRequests {
		return "", &Problem{Code: Unreachable, Detail: map[string]any{"httpStatus": status}}
	}
	if status != http.StatusOK {
		var refusal struct {
			Error       string `json:"error"`
			Description string `json:"error_description"`
		}
		_ = json.Unmarshal(data, &refusal)
		detail := map[string]any{"httpStatus": status}
		if oauthError.MatchString(refusal.Error) {
			detail["error"] = refusal.Error
		}
		// Only the number of the diagnostic is kept: the description may quote
		// the request.
		if m := aadsts.FindStringSubmatch(refusal.Description); m != nil {
			detail["aadsts"] = m[1]
		}
		code := ProviderRefused
		switch {
		case refusal.Error == "invalid_client" || detail["aadsts"] == "700027":
			code = CredentialRejected
		case refusal.Error == "invalid_grant":
			code = CodeRefused
		}
		return "", &Problem{Code: code, Detail: detail}
	}
	var answer struct {
		IDToken string `json:"id_token"`
	}
	if json.Unmarshal(data, &answer) != nil || answer.IDToken == "" {
		return "", Refuse(TokenInvalid)
	}
	return answer.IDToken, nil
}

// Reach makes sure the tenant's signing keys are at hand, fetching them when
// they are old: it is asked before a browser is sent away, so that a server
// that cannot reach the provider says so instead.
func (c *Client) Reach(ctx context.Context, tenant string) error {
	c.mu.Lock()
	set := c.set(tenant)
	// Keys that are recent, or still good while somebody else is asking for new
	// ones, need no wait.
	if age := c.Clock.Now().Sub(set.fetched); len(set.keys) > 0 && (age < keyFreshness || set.inflight != nil && age < keyLifetime) {
		c.mu.Unlock()
		return nil
	}
	return c.refresh(ctx, tenant, set)
}

func (c *Client) set(tenant string) *keySet {
	if c.keys == nil {
		c.keys = map[string]*keySet{}
	}
	set := c.keys[tenant]
	if set == nil {
		set = &keySet{}
		c.keys[tenant] = set
	}
	return set
}

// last is what the latest request for a key set did.
func (s *keySet) last() error {
	if s.failed {
		return &Problem{Code: Unreachable}
	}
	return nil
}

// refresh reads the keys of a tenant, at most once per keyInterval and by one
// caller at a time; the others wait for that answer or for their own end. c.mu
// is held on entry, released on return and not held during the request.
func (c *Client) refresh(ctx context.Context, tenant string, set *keySet) error {
	if wait := set.inflight; wait != nil {
		c.mu.Unlock()
		select {
		case <-wait:
		case <-ctx.Done():
			return &Problem{Code: Unreachable}
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		return set.last()
	}
	now := c.Clock.Now()
	if !set.attempted.IsZero() && now.Sub(set.attempted) < keyInterval && !now.Before(set.attempted) {
		defer c.mu.Unlock()
		return set.last()
	}
	done := make(chan struct{})
	set.attempted, set.inflight = now, done
	c.mu.Unlock()
	// The answer is kept for every request after this one, so a caller that
	// goes away must not count as the provider being out of reach. The HTTP
	// client still bounds the wait.
	keys, err := c.readKeys(context.WithoutCancel(ctx), tenant)
	c.mu.Lock()
	defer c.mu.Unlock()
	set.inflight, set.failed = nil, err != nil
	if err == nil {
		set.keys, set.fetched = keys, now
	}
	close(done)
	return err
}

// readKeys asks the provider for the signing keys of a tenant.
func (c *Client) readKeys(ctx context.Context, tenant string) (map[string]*rsa.PublicKey, error) {
	origin, err := c.origin(false)
	if err != nil {
		return nil, err
	}
	status, data, err := c.do(ctx, http.MethodGet, origin+"/"+tenant+"/discovery/v2.0/keys", nil)
	if err != nil || status != http.StatusOK {
		return nil, &Problem{Code: Unreachable, Detail: map[string]any{"httpStatus": status}}
	}
	var document struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if json.Unmarshal(data, &document) != nil || len(document.Keys) > maxKeys {
		return nil, &Problem{Code: KeysUnavailable, Detail: map[string]any{"problem": "not a key set of at most " + strconv.Itoa(maxKeys) + " keys"}}
	}
	keys := map[string]*rsa.PublicKey{}
	for _, raw := range document.Keys {
		var k jose.JSONWebKey
		if k.UnmarshalJSON(raw) != nil || k.KeyID == "" || (k.Use != "" && k.Use != "sig") {
			continue
		}
		if public, ok := k.Key.(*rsa.PublicKey); ok && public.N.BitLen() >= minKeyBits {
			keys[k.KeyID] = public
		}
	}
	if len(keys) == 0 {
		return nil, &Problem{Code: KeysUnavailable, Detail: map[string]any{"problem": "no usable signing key"}}
	}
	return keys, nil
}

// key finds the signing key kid of a tenant, fetching the set again when it is
// old or does not have it.
func (c *Client) key(ctx context.Context, tenant, kid string) (*rsa.PublicKey, error) {
	c.mu.Lock()
	set := c.set(tenant)
	if k := set.keys[kid]; k != nil && c.Clock.Now().Sub(set.fetched) < keyLifetime {
		c.mu.Unlock()
		return k, nil
	}
	if err := c.refresh(ctx, tenant, set); err != nil {
		return nil, &Problem{Code: KeysUnavailable}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if k := set.keys[kid]; k != nil && c.Clock.Now().Sub(set.fetched) < keyLifetime {
		return k, nil
	}
	return nil, &Problem{Code: TokenSignature, Detail: map[string]any{"problem": "unknown signing key"}}
}
