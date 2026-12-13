package azuredns

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authn/clientassert"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type tokenSource struct {
	url                              *url.URL
	http                             *http.Client
	client, scope, certificate, mode string
	material                         vault.Secret
	now                              func() time.Time

	mu      sync.Mutex
	bearer  vault.Secret
	refresh time.Time
}

func newTokenSource(c credential, authority *url.URL, httpClient *http.Client, scope string, now func() time.Time) (*tokenSource, error) {
	s := &tokenSource{
		url: authority.JoinPath(c.Tenant, "oauth2", "v2.0", "token"), http: httpClient,
		client: c.Client, scope: scope, mode: c.Authentication, now: now,
	}
	if s.mode == "" {
		s.mode = "certificate"
	}
	switch s.mode {
	case "certificate":
		if c.Secret != "" || c.Certificate == "" || strings.TrimSpace(c.Key) == "" {
			return nil, errors.New("Certificate authentication needs a public PEM certificate and a matching PKCS#8 private key")
		}
		s.certificate = c.Certificate
		key := strings.TrimSpace(c.Key)
		if strings.HasPrefix(key, "-----BEGIN PRIVATE KEY-----") {
			s.material = vault.SecretString(key)
		} else {
			// The signer consumes PKCS#8 PEM. Keep accepting base64 DER
			// credentials that were entered before the form accepted PEM.
			der, err := base64.StdEncoding.DecodeString(key)
			defer clear(der)
			if err != nil {
				return nil, errors.New("Enter a PKCS#8 private key as PEM or base64 DER")
			}
			keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
			defer clear(keyPEM)
			s.material = vault.NewSecret(keyPEM)
		}
		if _, err := clientassert.Mint(s.certificate, s.material, s.client, s.url.String(), now()); err != nil {
			s.material.Zero()
			return nil, errors.New("Azure DNS needs a valid certificate and matching RSA private key for client assertions")
		}
	case "client-secret":
		if c.Secret == "" || c.Certificate != "" || c.Key != "" {
			return nil, errors.New("Client-secret authentication needs only the application client secret")
		}
		s.material = vault.SecretString(c.Secret)
	case "managed-identity":
		if c.Secret != "" || c.Certificate != "" || c.Key != "" {
			return nil, errors.New("Managed identity uses the server's projected Azure Workload Identity token")
		}
	default:
		return nil, errors.New("Choose certificate, client-secret, or managed-identity authentication")
	}
	return s, nil
}

func (s *tokenSource) token(ctx context.Context) (vault.Secret, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if now.Before(s.refresh) {
		return s.bearer, nil
	}
	form, err := s.form(now)
	if err != nil {
		return vault.Secret{}, err
	}
	body := []byte(form.Encode())
	defer clear(body)
	res, err := call(ctx, s.http, http.MethodPost, s.url, vault.Secret{}, "application/x-www-form-urlencoded", body, "", "")
	if err != nil {
		return vault.Secret{}, networkError(err, s.url.Host, false)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return vault.Secret{}, serviceError(res, s.url.Host, false, true, now)
	}
	var answer struct {
		Type    string `json:"token_type"`
		Access  string `json:"access_token"`
		Expires int64  `json:"expires_in"`
	}
	if err := decode(res.Body, &answer); err != nil || !strings.EqualFold(answer.Type, "Bearer") || !validToken(answer.Access) ||
		answer.Expires < 1 || answer.Expires > 86400 {
		return vault.Secret{}, problem(remote.Errorf(remote.Retryable, "Microsoft Entra returned an unusable access token"), cause.DNSProviderAuth)
	}
	life := time.Duration(answer.Expires) * time.Second
	s.bearer = vault.SecretString(answer.Access)
	s.refresh = now.Add(life - min(time.Minute, life/5))
	return s.bearer, nil
}

func (s *tokenSource) form(now time.Time) (url.Values, error) {
	form := url.Values{"client_id": {s.client}, "grant_type": {"client_credentials"}, "scope": {s.scope}}
	if s.mode == "client-secret" {
		form.Set("client_secret", string(s.material.Reveal()))
		return form, nil
	}
	var assertion string
	var err error
	if s.mode == "certificate" {
		assertion, err = clientassert.Mint(s.certificate, s.material, s.client, s.url.String(), now)
		if err != nil {
			kind := remote.Terminal
			if errors.Is(err, clientassert.ErrRandom) {
				kind = remote.Retryable
			}
			return nil, problem(remote.Errorf(kind, "The Azure DNS certificate could not sign a client assertion"), cause.DNSProviderAuth)
		}
	} else {
		assertion, err = workloadAssertion()
		if err != nil {
			return nil, problem(remote.Errorf(remote.Retryable, "The Azure Workload Identity token is unavailable to the server"), cause.DNSProviderAuth)
		}
	}
	form.Set("client_assertion_type", clientassert.Type)
	form.Set("client_assertion", assertion)
	return form, nil
}

func validToken(s string) bool {
	return s != "" && strings.IndexFunc(s, func(r rune) bool { return r < 33 || r > 126 }) == -1
}

// Only the server process can set the projected file path. A DNS profile
// cannot select an identity endpoint or ask the server to read a local file.
func workloadAssertion() (string, error) {
	path := os.Getenv("AZURE_FEDERATED_TOKEN_FILE")
	unavailable := errors.New("Azure Workload Identity token unavailable")
	if !filepath.IsAbs(path) {
		return "", unavailable
	}
	f, err := os.Open(path)
	if err != nil {
		return "", unavailable
	}
	defer f.Close()
	const maxAssertion = 32 << 10
	data, err := io.ReadAll(io.LimitReader(f, maxAssertion+1))
	defer clear(data)
	if err != nil || len(data) > maxAssertion {
		return "", unavailable
	}
	token := strings.TrimSpace(string(data))
	if !validToken(token) || strings.Count(token, ".") != 2 {
		return "", unavailable
	}
	return token, nil
}
