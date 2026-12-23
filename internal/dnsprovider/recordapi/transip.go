package recordapi

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// TransIP exchanges a signed request for a short-lived token. A record has no
// ID and is deleted by its exact content.
//
// https://api.transip.nl/rest/docs.html
func TransIP() dnsprovider.Definition { return transip().definition() }

func transip() service {
	return service{
		id: "transip", name: "TransIP", hosts: []string{"api.transip.nl"},
		fields: []dnsprovider.Field{
			{Name: "login", Description: "Account name", Required: true},
			{Name: "addresses", Description: "Allowed addresses", Required: true, Default: "allowed", Hint: "Select the same setting as for the key pair in the TransIP control panel.",
				Choices: dnsprovider.FixedChoices(dnsprovider.Choice{Value: "allowed", Label: "Only addresses on the TransIP allowlist"}, dnsprovider.Choice{Value: "any", Label: "Any address"})},
			{Name: "private_key", Description: "Private key (PEM)", Secret: true, Required: true, Multiline: true,
				Hint: "Create a key pair under API in the control panel and add the public address of VERNIMP to the allowlist. The key can manage the whole account."},
		},
		help:  "VERNIMP creates one TXT record per challenge and deletes only that record.",
		reset: quotaReset{header: "X-Rate-Limit-Reset"},
		connect: func(s *session) (zoneAPI, error) {
			private, err := pki.ParsePKCS8(vault.SecretString(s.cred["private_key"]))
			key, ok := private.(*rsa.PrivateKey)
			if err != nil || !ok {
				return nil, errors.New("Enter the private key as shown by TransIP, from BEGIN PRIVATE KEY to END PRIVATE KEY")
			}
			a := &transipAPI{conn: s.open(s.service.hosts[0], "/v6"), login: s.cred["login"], global: s.cred["addresses"] == "any", key: key}
			a.authorize = a.authenticate
			return a, nil
		},
	}
}

type transipAPI struct {
	*conn
	login  string
	global bool
	key    *rsa.PrivateKey
	token  string
	// expires is before the end of the token's life, so that a request never
	// starts with a token that ends on the way.
	expires time.Time
}

const transipTokenLife = 30 * time.Minute

type transipEntry struct {
	Name    string `json:"name"`
	Expire  int    `json:"expire"`
	Type    string `json:"type"`
	Content string `json:"content"`
}

// authenticate signs the exact bytes of the token request, so the request is
// built here and sent through the same connection.
func (a *transipAPI) authenticate(ctx context.Context, req *http.Request, body []byte) error {
	if req.URL.Path == a.base.JoinPath("auth").Path {
		sum := sha512.Sum512(body)
		signature, err := rsa.SignPKCS1v15(rand.Reader, a.key, crypto.SHA512, sum[:])
		if err != nil {
			return a.fail(remote.Terminal, cause.DNSProviderAuth, "the private key cannot sign a token request")
		}
		req.Header.Set("Signature", base64.StdEncoding.EncodeToString(signature))
		return nil
	}
	if now := a.now(); a.token == "" || !now.Before(a.expires) {
		nonce := make([]byte, 16)
		if _, err := rand.Read(nonce); err != nil {
			return a.fail(remote.Retryable, cause.DNSProviderAuth, "no random data for the token request")
		}
		unique := hex.EncodeToString(nonce)
		var out struct{ Token string }
		_, err := a.do(ctx, call{method: http.MethodPost, path: []string{"auth"}, reads: true, out: &out, body: map[string]any{
			"login": a.login, "nonce": unique, "read_only": false, "expiration_time": "30 minutes", "label": "vernimp-" + unique, "global_key": a.global}})
		if err != nil {
			return err
		}
		if !printable(out.Token) {
			return a.invalid()
		}
		a.token, a.expires = out.Token, now.Add(transipTokenLife*4/5)
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	return nil
}

func (a *transipAPI) entries(ctx context.Context, zone string) ([]transipEntry, int, error) {
	var out struct {
		Entries *[]transipEntry `json:"dnsEntries"`
	}
	status, err := a.do(ctx, call{path: []string{"domains", zone, "dns"}, out: &out})
	if err != nil {
		return nil, status, err
	}
	if out.Entries == nil {
		return nil, status, a.invalid()
	}
	return *out.Entries, status, nil
}

func (a *transipAPI) find(ctx context.Context, candidates []string) (hosted, bool, error) {
	return a.probe(candidates, func(name string) (hosted, int, error) {
		_, status, err := a.entries(ctx, name)
		return hosted{name: name, id: name}, status, err
	})
}

func (a *transipAPI) list(ctx context.Context, o owner) ([]entry, error) {
	all, _, err := a.entries(ctx, o.zone.id)
	if err != nil {
		return nil, err
	}
	var entries []entry
	for _, e := range all {
		if e.Type == "TXT" && o.relative(e.Name) {
			entries = append(entries, entry{value: unquote(e.Content), raw: e.Content, ttl: e.Expire})
		}
	}
	return entries, nil
}

func (a *transipAPI) change(ctx context.Context, method string, o owner, content string, ttl int) (int, error) {
	status, err := a.do(ctx, call{method: method, path: []string{"domains", o.zone.id, "dns"},
		body: map[string]any{"dnsEntry": transipEntry{o.name, ttl, "TXT", content}}})
	switch status {
	case http.StatusConflict:
		// The entries are being saved for another change.
		err = a.fail(remote.Retryable, cause.DNSProviderUnavailable, "the zone is busy with another change")
	case http.StatusForbidden:
		// Documented for changes only, and not about the credential.
		err = a.fail(remote.Retryable, cause.DNSProviderUnavailable, "TransIP does not accept DNS changes at the moment")
	}
	return status, err
}

func (a *transipAPI) add(ctx context.Context, o owner, value string, _ []entry) error {
	_, err := a.change(ctx, http.MethodPost, o, value, 60)
	return err
}

func (a *transipAPI) remove(ctx context.Context, o owner, e entry, _ []entry) error {
	// A missing entry is a 406 here, like an entry that exists twice. The engine
	// reads the entries again after any refusal and tells the two apart.
	_, err := a.change(ctx, http.MethodDelete, o, e.raw, e.ttl)
	return err
}
