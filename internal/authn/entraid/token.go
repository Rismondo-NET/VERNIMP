package entraid

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/go-jose/go-jose/v4"
)

const (
	// Skew is how far this server's clock and the provider's may differ.
	Skew = 2 * time.Minute
	// Entra can give iat and nbf the same backdated timestamp. Restrict
	// this allowance to that pair, never expiry, nonce or authentication.
	issueBackdate = 5 * time.Minute
	// authSkew is all that is granted to the age of a sign-in beyond the time the
	// flow took: a sign-in the provider still remembered from before must not
	// pass. It covers the whole seconds the claims are written in.
	authSkew = 5 * time.Second

	maxToken = 32 << 10
)

var guid = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ValidID reports whether s is a directory or application identifier: a lower
// case UUID that is not all zeros.
func ValidID(s string) bool {
	return guid.MatchString(s) && s != "00000000-0000-0000-0000-000000000000"
}

// Expect is what an ID token has to say.
type Expect struct {
	Tenant, ClientID, Nonce string
	// Started is when the browser was sent away.
	Started time.Time
	// Fresh requires auth_time, and a sign-in made after Started.
	Fresh bool
}

// Identity is who a valid ID token speaks of. The key of a person is Tenant and
// Subject (the object id), never a name or an address.
type Identity struct {
	Tenant, Subject, Name string
	Roles, Groups         []string
	GroupsOverage         bool
	AuthTime              time.Time
}

type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*a = audience{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*a = many
	return nil
}

type claims struct {
	Issuer       string                     `json:"iss"`
	Audience     audience                   `json:"aud"`
	AZP          string                     `json:"azp"`
	Tenant       string                     `json:"tid"`
	Object       string                     `json:"oid"`
	Name         string                     `json:"name"`
	Roles        []string                   `json:"roles"`
	Groups       []string                   `json:"groups"`
	ClaimNames   map[string]json.RawMessage `json:"_claim_names"`
	ClaimSources map[string]json.RawMessage `json:"_claim_sources"`
	HasGroups    json.RawMessage            `json:"hasgroups"`
	Nonce        string                     `json:"nonce"`
	Expires      *float64                   `json:"exp"`
	NotBefor     *float64                   `json:"nbf"`
	IssuedAt     *float64                   `json:"iat"`
	AuthTime     *float64                   `json:"auth_time"`
}

func instant(v float64) time.Time { return time.Unix(int64(v), 0).UTC() }

// Verify checks an ID token: its RS256 signature by a key of the tenant, and
// every claim. The token is not kept.
func (c *Client) Verify(ctx context.Context, token string, want Expect) (Identity, error) {
	var none Identity
	if len(token) > maxToken {
		return none, Refuse(TokenInvalid)
	}
	head, _, found := strings.Cut(token, ".")
	raw, err := base64.RawURLEncoding.DecodeString(head)
	var header struct {
		Algorithm string `json:"alg"`
		KeyID     string `json:"kid"`
	}
	if !found || err != nil || json.Unmarshal(raw, &header) != nil {
		return none, Refuse(TokenInvalid)
	}
	if header.Algorithm != string(jose.RS256) {
		return none, Refuse(TokenAlgorithm)
	}
	signed, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil || header.KeyID == "" {
		return none, Refuse(TokenInvalid)
	}
	key, err := c.key(ctx, want.Tenant, header.KeyID)
	if err != nil {
		return none, err
	}
	payload, err := signed.Verify(key)
	if err != nil {
		return none, Refuse(TokenSignature)
	}
	var got claims
	if json.Unmarshal(payload, &got) != nil {
		return none, Refuse(TokenInvalid)
	}
	now := c.Clock.Now()
	switch {
	case got.Tenant != want.Tenant:
		return none, Refuse(WrongTenant)
	case got.Issuer != Issuer(want.Tenant):
		return none, Refuse(TokenIssuer)
	case !slices.Equal(got.Audience, audience{want.ClientID}) || (got.AZP != "" && got.AZP != want.ClientID):
		return none, Refuse(TokenAudience)
	case got.Expires == nil || got.IssuedAt == nil:
		return none, Refuse(TokenInvalid)
	case !now.Before(instant(*got.Expires).Add(Skew)):
		return none, &Problem{Code: ClockSkew, Detail: map[string]any{"claim": "exp"}}
	case got.NotBefor != nil && instant(*got.NotBefor).After(now.Add(Skew)):
		return none, &Problem{Code: ClockSkew, Detail: map[string]any{"claim": "nbf"}}
	case instant(*got.IssuedAt).After(now.Add(Skew)):
		return none, &Problem{Code: ClockSkew, Detail: map[string]any{"claim": "iat", "problem": "in the future"}}
	case instant(*got.IssuedAt).Before(want.Started.Add(-Skew)) &&
		(got.NotBefor == nil || *got.NotBefor != *got.IssuedAt ||
			instant(*got.IssuedAt).Before(want.Started.Add(-Skew-issueBackdate))):
		return none, &Problem{Code: ClockSkew, Detail: map[string]any{"claim": "iat", "problem": "issued before this sign-in began"}}
	case got.Nonce == "" || subtle.ConstantTimeCompare([]byte(got.Nonce), []byte(want.Nonce)) != 1:
		return none, Refuse(TokenNonce)
	case !ValidID(got.Object):
		return none, Refuse(TokenIdentity)
	}
	out := Identity{Tenant: got.Tenant, Subject: got.Object, Name: displayName(got.Name), Roles: got.Roles, Groups: got.Groups,
		GroupsOverage: got.ClaimNames["groups"] != nil || got.ClaimSources["groups"] != nil || got.HasGroups != nil}
	if got.AuthTime != nil {
		out.AuthTime = instant(*got.AuthTime)
	}
	if want.Fresh {
		switch {
		case got.AuthTime == nil:
			return none, Refuse(AuthTimeMissing)
		// Compare elapsed times on each clock. If iat predates even
		// the slowest permitted provider clock, it cannot establish
		// freshness. Require a recent auth_time independently as well.
		case instant(*got.IssuedAt).Sub(out.AuthTime) > now.Sub(want.Started)+authSkew ||
			(instant(*got.IssuedAt).Before(now.Add(-Skew)) && out.AuthTime.Before(want.Started.Add(-authSkew))):
			return none, Refuse(AuthNotFresh)
		case out.AuthTime.After(now.Add(Skew)):
			return none, &Problem{Code: ClockSkew, Detail: map[string]any{"claim": "auth_time"}}
		}
	}
	return out, nil
}

// displayName keeps what can be shown: no control or direction characters, at
// most 100 characters.
func displayName(s string) string {
	out := make([]rune, 0, len(s))
	for _, r := range s {
		if unicode.IsPrint(r) {
			out = append(out, r)
		}
		if len(out) == 100 {
			break
		}
	}
	return strings.TrimSpace(string(out))
}
