package azurekeyvault

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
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
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type cachedToken struct {
	credential     [32]byte
	tenant, client string
	value          vault.Secret
	refresh        time.Time
}

func (a *Adapter) token(ctx context.Context, t adapters.Target) (vault.Secret, error) {
	cfg, err := a.CheckConnection(t.Config)
	if err != nil || t.Now == nil {
		return vault.Secret{}, problem(remote.Terminal, "keyvault_request_refused", "The Key Vault connection needs a valid tenant, client, vault name and clock.")
	}
	kind, err := a.Manifest().Connection.Credential(cfg)
	if err != nil {
		return vault.Secret{}, problem(remote.Terminal, "keyvault_authentication_failed", "The Key Vault credential type is invalid.")
	}
	now := t.Now()
	tenant, client := cfg[tenantField], cfg[clientField]
	material := t.Token
	if kind == adapters.CertificateAssertion {
		material = t.AssertionKey
	}
	if material.IsZero() {
		return vault.Secret{}, problem(remote.Terminal, "keyvault_authentication_failed", "The Key Vault credential is missing.")
	}
	credential := sha256.Sum256(material.Reveal())
	a.mu.Lock()
	cached := a.tokens[t.ProfileID]
	a.mu.Unlock()
	if t.ProfileID != "" && cached.credential == credential && cached.tenant == tenant && cached.client == client && now.Before(cached.refresh) {
		return cached.value, nil
	}

	path := "/" + tenant + tokenSuffix
	form := url.Values{
		"client_id": {client}, "grant_type": {"client_credentials"}, "scope": {"https://vault.azure.net/.default"},
	}
	if kind == adapters.CertificateAssertion {
		assertion, err := clientassert.Mint(t.PublicCertificatePEM, material, client, "https://"+loginHost+path, now)
		if err != nil {
			class := remote.Terminal
			if errors.Is(err, clientassert.ErrRandom) {
				class = remote.Retryable
			}
			return vault.Secret{}, problem(class, "keyvault_authentication_failed", "The Key Vault signing credential could not make a client assertion. Check its certificate and vault key.")
		}
		form.Set("client_assertion_type", clientassert.Type)
		form.Set("client_assertion", assertion)
	} else {
		form.Set("client_secret", string(material.Reveal()))
	}
	var response struct {
		Type    string `json:"token_type"`
		Access  string `json:"access_token"`
		Expires int64  `json:"expires_in"`
	}
	if _, err := exchange(ctx, t, loginHost, http.MethodPost, path, nil, []byte(form.Encode()), vault.Secret{}, &response); err != nil {
		return vault.Secret{}, err
	}
	// The vault, not VERNIMP, validates the access token. Its contents stay opaque.
	if !strings.EqualFold(response.Type, "Bearer") || response.Access == "" || strings.IndexFunc(response.Access, func(r rune) bool { return r < 33 || r > 126 }) >= 0 ||
		response.Expires <= 0 || response.Expires > 86400 {
		return vault.Secret{}, problem(remote.Retryable, "keyvault_authentication_failed", "Entra did not return a usable Key Vault access token.")
	}
	token := vault.SecretString(response.Access)
	if t.ProfileID != "" {
		life := time.Duration(response.Expires) * time.Second
		a.mu.Lock()
		for id, entry := range a.tokens {
			if !now.Before(entry.refresh) {
				delete(a.tokens, id)
			}
		}
		if a.tokens == nil {
			a.tokens = make(map[string]cachedToken)
		}
		a.tokens[t.ProfileID] = cachedToken{credential: credential, tenant: tenant, client: client, value: token, refresh: now.Add(life - min(time.Minute, life/5))}
		a.mu.Unlock()
	}
	return token, nil
}

func (a *Adapter) vaultRequest(ctx context.Context, t adapters.Target, method, path string, q url.Values, body []byte, out any) error {
	token, err := a.token(ctx, t)
	if err != nil {
		clear(body)
		return err
	}
	status, err := exchange(ctx, t, t.Config[vaultField]+vaultSuffix, method, path, q, body, token, out)
	if status == http.StatusUnauthorized && t.ProfileID != "" {
		a.mu.Lock()
		if current := a.tokens[t.ProfileID]; string(current.value.Reveal()) == string(token.Reveal()) {
			delete(a.tokens, t.ProfileID)
		}
		a.mu.Unlock()
	}
	return err
}

type importBody struct {
	Value    []byte `json:"value"`
	Password string `json:"pwd"`
	Policy   struct {
		SecretProperties struct {
			ContentType string `json:"contentType"`
		} `json:"secret_props"`
	} `json:"policy"`
}

func (a *Adapter) Upload(ctx context.Context, t adapters.Target, b adapters.Binding, change adapters.Change, r adapters.Request) error {
	fp, err := a.Stage(ctx, t, r)
	if err != nil {
		return err
	}
	if change.To != fp {
		return unsupported()
	}
	current, err := a.selected(ctx, t, b)
	if err != nil {
		return err
	}
	if current.fingerprint == fp {
		return nil
	}
	if current.fingerprint != change.From {
		return problem(remote.Conflict, "keyvault_selection_changed", "The latest Key Vault version changed after planning. Review the current certificate before retrying.")
	}
	key, err := pki.ParsePKCS8(r.Key)
	if err != nil || pki.KeyMatchesCertificate(key, r.Bundle.Leaf) != nil {
		return problem(remote.Terminal, "version_key_unavailable", "The matching private key is unavailable for Key Vault import.")
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return problem(remote.Retryable, "keyvault_pfx_unavailable", "A PFX password could not be generated.")
	}
	password := base64.RawURLEncoding.EncodeToString(nonce[:])
	clear(nonce[:])
	secret := vault.SecretString(password)
	defer secret.Zero()
	encryption := pki.PFXEncryption(b.Params[pfxOption])
	if encryption == "" {
		encryption = pki.PFXModern
	}
	pfx, err := pki.EncodePFXWithEncryption(key, r.Bundle, secret, encryption)
	if err != nil {
		return problem(remote.Terminal, "keyvault_pfx_unavailable", "The certificate and key could not be exported as a PFX.")
	}
	defer clear(pfx)
	payload := importBody{Value: pfx, Password: password}
	payload.Policy.SecretProperties.ContentType = "application/x-pkcs12"
	buf, err := json.Marshal(payload)
	if err != nil {
		return unsupported()
	}
	name := b.Params[ParamName]
	var received certificateDocument
	err = a.vaultRequest(ctx, t, http.MethodPost, certificates+"/"+name+"/import", versionQuery(), buf, &received)
	if err != nil {
		return err
	}
	seen, err := received.certificate(t, name)
	if err != nil || seen.fingerprint != fp {
		return cause.With(remote.Errorf(remote.Unknown, "Key Vault returned an import answer but its version and certificate could not be confirmed."), "keyvault_import_unconfirmed", nil)
	}
	return nil
}
