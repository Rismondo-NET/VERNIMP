package entra

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/clientassert"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

var jwtBase64 = base64.RawURLEncoding

type accessToken struct {
	value, tenant, principal, client, credential string
	refreshAt                                    time.Time
}

type tokenClaims struct {
	Tenant string `json:"tid"`
	Object string `json:"oid"`
	AppID  string `json:"appid"`
	AZP    string `json:"azp"`
	Exp    int64  `json:"exp"`
}

func mintAssertion(t adapters.Target, client, audience string) (string, error) {
	signed, err := clientassert.Mint(t.PublicCertificatePEM, t.AssertionKey, client, audience, t.Now())
	switch {
	case errors.Is(err, clientassert.ErrUnusable):
		return "", problem(remote.Terminal, "connection_certificate_unusable", "The client assertion certificate or vault key is missing, expired or does not match; issue a new public certificate and register it.", nil)
	case errors.Is(err, clientassert.ErrRandom):
		return "", problem(remote.Retryable, "application_assertion_unavailable", "A client assertion could not be generated.", nil)
	case err != nil:
		return "", problem(remote.Terminal, "application_assertion_unavailable", "The vault credential could not sign a client assertion.", nil)
	}
	return signed, nil
}

func (a *Adapter) token(ctx context.Context, t adapters.Target) (accessToken, error) {
	cfg, err := a.CheckConnection(t.Config)
	if err != nil || t.Now == nil {
		return accessToken{}, problem(remote.Terminal, "application_connection_invalid", "The connection needs tenant and client IDs and a clock.", nil)
	}
	now := t.Now()
	certs, err := pki.ParseCertificatesPEM([]byte(t.PublicCertificatePEM))
	if err != nil || len(certs) != 1 || now.Before(certs[0].NotBefore) || !now.Before(certs[0].NotAfter) || t.AssertionKey.IsZero() {
		return accessToken{}, problem(remote.Terminal, "connection_certificate_unusable", "The client assertion credential is missing or expired; issue and register a new certificate.", nil)
	}
	credential := pki.Fingerprint(certs[0])
	tenant, client := cfg[tenantField], cfg[clientField]
	a.mu.Lock()
	cached := a.tokens[t.ProfileID]
	a.mu.Unlock()
	if t.ProfileID != "" && cached.credential == credential && cached.tenant == tenant && cached.client == client && now.Before(cached.refreshAt) {
		return cached, nil
	}
	path := "/" + tenant + tokenSuffix
	u, err := endpoint(t, loginHost, path, nil)
	if err != nil {
		return accessToken{}, err
	}
	var res struct {
		Token   string `json:"access_token"`
		Type    string `json:"token_type"`
		Expires int64  `json:"expires_in"`
	}
	err = retryRead(ctx, t, func() error {
		assertion, err := mintAssertion(t, client, u.String())
		if err != nil {
			return err
		}
		data := url.Values{"grant_type": {"client_credentials"}, "scope": {"https://" + graphHost + "/.default"}, "client_id": {client}, "client_assertion_type": {clientassert.Type}, "client_assertion": {assertion}}
		return exchangeAssertion(ctx, t, path, data, &res)
	})
	if err != nil {
		return accessToken{}, err
	}
	// Token claims are used only to cross-check the identity learned from the
	// authenticated token endpoint and from Graph; Graph validates the bearer.
	// No unverified JWT supplied by an operator or browser is used here.
	parts := strings.Split(res.Token, ".")
	if !strings.EqualFold(res.Type, "Bearer") || len(parts) != 3 || res.Expires <= 0 || res.Expires > 86400 {
		return accessToken{}, shape("access token envelope")
	}
	raw, err := jwtBase64.DecodeString(parts[1])
	var claims tokenClaims
	if err != nil || json.Unmarshal(raw, &claims) != nil || !isID(claims.Object) || claims.Exp <= now.Unix() {
		return accessToken{}, shape("access token identity")
	}
	if claims.Tenant != tenant || (claims.AppID == "" && claims.AZP == "") || (claims.AppID != "" && claims.AppID != client) || (claims.AZP != "" && claims.AZP != client) {
		return accessToken{}, problem(remote.Terminal, cause.DeviceIdentityChanged, "The token describes a different tenant or client; no application is contacted.", nil)
	}
	life := min(time.Duration(res.Expires)*time.Second, time.Unix(claims.Exp, 0).Sub(now))
	out := accessToken{value: res.Token, tenant: tenant, client: client, principal: claims.Object, credential: credential, refreshAt: now.Add(life - min(time.Minute, life/5))}
	if t.ProfileID != "" {
		a.mu.Lock()
		if a.tokens == nil {
			a.tokens = make(map[string]accessToken)
		}
		for id, entry := range a.tokens {
			if !now.Before(entry.refreshAt) {
				delete(a.tokens, id)
			}
		}
		a.tokens[t.ProfileID] = out
		a.mu.Unlock()
	}
	return out, nil
}

func (a *Adapter) graphRead(ctx context.Context, t adapters.Target, path string, query url.Values, out any) error {
	tok, err := a.token(ctx, t)
	if err != nil {
		return err
	}
	return a.readWithToken(ctx, t, tok, path, query, out)
}

func (a *Adapter) readWithToken(ctx context.Context, t adapters.Target, tok accessToken, path string, query url.Values, out any) error {
	err := retryRead(ctx, t, func() error { return call(ctx, t, graphHost, http.MethodGet, path, query, nil, tok.value, out) })
	a.forgetRejectedBearer(t, tok, err)
	return err
}

func (a *Adapter) forgetRejectedBearer(t adapters.Target, tok accessToken, err error) {
	if cause.Of(err).Evidence["httpStatus"] != http.StatusUnauthorized || t.ProfileID == "" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.tokens[t.ProfileID].value == tok.value {
		delete(a.tokens, t.ProfileID)
	}
}

func (a *Adapter) Identity(ctx context.Context, t adapters.Target) (string, error) {
	tok, err := a.token(ctx, t)
	if err != nil {
		return "", err
	}
	// Use the collection: OwnedBy includes listing service principals; this
	// registration need not itself be an owner of its service principal.
	var result principalLookup
	err = a.readWithToken(ctx, t, tok, servicePrincipals, appIDQuery(tok.client), &result)
	if err != nil {
		return "", err
	}
	if len(result.Value) != 1 || result.Next != "" {
		return "", shape("client service principal lookup")
	}
	sp := result.Value[0]
	if !isID(sp.ID) || !isID(sp.AppID) {
		return "", shape("service principal id and appId")
	}
	if sp.ID != tok.principal || sp.AppID != tok.client {
		return "", problem(remote.Terminal, cause.DeviceIdentityChanged, "The Graph service principal does not match the client and object IDs in the issued token.", nil)
	}
	return tok.tenant + ":" + sp.ID, nil
}

func appIDQuery(id string) url.Values {
	return url.Values{"$select": {"id,appId"}, "$filter": {"appId eq '" + id + "'"}}
}

type principalLookup struct {
	Value []principal `json:"value"`
	Next  string      `json:"@odata.nextLink"`
}
