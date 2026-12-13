package acme

// External Account Binding (RFC 8555 §7.3.4): some CAs register an account only
// for someone who proves they hold a key the CA gave them. The key is used once,
// to sign the registration. It is never sent.

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"

	legoacme "github.com/go-acme/lego/v4/acme"

	"github.com/Rismondo-NET/VERNIMP/internal/cacatalogue"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// PurposeEABKey is the vault purpose of the EAB HMAC key of a CA profile.
const PurposeEABKey = "acme-eab-hmac-key"

// externalAccount is the EAB credential of one registration.
type externalAccount struct {
	kid, secretID string
	key           vault.Secret
}

// ValidEABKey says whether an HMAC key is written the way ACME clients take it:
// base64url, with or without padding.
func ValidEABKey(key vault.Secret) bool {
	text := string(key.Reveal())
	for _, encoding := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding} {
		if raw, err := encoding.DecodeString(text); err == nil && len(raw) > 0 {
			return true
		}
	}
	return false
}

// EABRejected says that the CA refused the EAB credential of the profile and it
// has no account yet. Only another credential changes the answer. A profile
// rejected for something else (a refusal that named no EAB problem) is not.
func EABRejected(ca store.CAProfile) bool {
	return ca.Status == store.StatusCredentialRejected && ca.AccountURL == "" && ca.EABRefused
}

// CACatalogue is the table of known CAs.
func (s *Issuer) CACatalogue() cacatalogue.Catalogue {
	if s.Catalogue != nil {
		return s.Catalogue
	}
	return cacatalogue.Default()
}

func eabEvidence(ca store.CAProfile) map[string]any {
	out := map[string]any{"caProfileId": ca.ID}
	if u, err := url.Parse(ca.DirectoryURL); err == nil && u.Host != "" {
		out["endpoint"] = u.Host
	}
	return out
}

// eabMissing refuses to register at a CA that is known to require EAB without
// the credential, before anything is generated or called.
func (s *Issuer) eabMissing(ca store.CAProfile) error {
	if ca.EABSecretID != "" {
		return nil
	}
	row, ok := s.CACatalogue().Requiring(ca.CatalogueID, ca.DirectoryURL)
	if !ok {
		return nil
	}
	return cause.With(remote.Errorf(remote.Terminal, "%s requires External Account Binding and the CA profile %s has no EAB credential; add the key ID and HMAC key to the profile", row.Name, ca.Name),
		cause.CAEABRequired, eabEvidence(ca))
}

// externalAccountOf opens the EAB credential of a profile, nil when it has none.
func (s *Issuer) externalAccountOf(ctx context.Context, ca store.CAProfile) (*externalAccount, error) {
	if ca.EABSecretID == "" {
		return nil, nil
	}
	key, err := s.Keys.Get(ctx, s.DB.SQL(), ca.EABSecretID, ca.ID, PurposeEABKey)
	if err != nil {
		return nil, remote.New(remote.Terminal, "open EAB key", err)
	}
	return &externalAccount{kid: ca.EABKid, secretID: ca.EABSecretID, key: key}, nil
}

// aboutTheBinding says whether a CA refused a registration because of its EAB
// credential. Only these answers do. Anything else (a gateway's own 403, a
// limit, another fault of the request or of the CA) says nothing about the
// credential, and calling it refused would stop every certificate of the profile
// and ask for a credential that may not be had twice.
func aboutTheBinding(p *legoacme.ProblemDetails) bool {
	switch p.Type {
	case errNS + "unauthorized", errNS + "malformed", errNS + "externalAccountRequired":
		return p.HTTPStatus == http.StatusBadRequest || p.HTTPStatus == http.StatusUnauthorized || p.HTTPStatus == http.StatusForbidden
	}
	return false
}

// redacted removes values from text the CA wrote. The HMAC key is never sent,
// so a CA cannot know it; but a key pasted into the key ID field would be sent,
// and may be quoted back.
func redacted(text string, values ...string) string {
	for _, v := range values {
		if v = strings.TrimRight(v, "="); len(v) >= 8 {
			text = strings.ReplaceAll(text, v, "[redacted]")
		}
	}
	if len(text) > 300 {
		text = text[:300]
	}
	return text
}

// refusedRegistration classifies a failed newAccount. A refusal that is about
// the EAB credential, given or missing, is a rejected credential: nothing is
// sent again until it changes.
func (c *client) refusedRegistration(err error, eab *externalAccount) error {
	var p *legoacme.ProblemDetails
	if !errors.As(err, &p) {
		return c.classify("register account", err, false)
	}
	if eab != nil {
		key := string(eab.key.Reveal())
		p.Detail = redacted(p.Detail, key, eab.kid)
		p.Instance = redacted(p.Instance, key, eab.kid)
		p.SubProblems = nil
	}
	out := c.classify("register account", err, false) // repeating newAccount is harmless
	e, ok := remote.As(out)
	if !ok {
		return out
	}
	evidence := map[string]any{"caProfileId": c.caProfileID, "endpoint": c.host, "problem": p.Type}
	switch {
	case eab == nil && p.Type == errNS+"externalAccountRequired":
		return cause.With(out, cause.CAEABRequired, evidence)
	case eab != nil && aboutTheBinding(p):
		e.Kind = remote.Unauthorized
		e.Msg = "register account: the CA refused the External Account Binding credential"
		e.Subject = eab.secretID
		return cause.With(e, cause.CAEABRejected, evidence)
	}
	return out
}
