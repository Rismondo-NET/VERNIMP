package acmeserver

// Protocol boundary regressions adapted from the independent review.

import (
	"context"
	"crypto/elliptic"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/go-acme/lego/v4/acme"
	jose "github.com/go-jose/go-jose/v4"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

// EAB whose MAC covers a different public key than the outer JWS.
func TestACMEReviewEABBoundToOuterKey(t *testing.T) {
	t.Parallel()
	f := setup(t, clock.Real(), nil)
	p := f.profile(t, "Probe EAB", dns01)
	id, secret := f.eab(t, p)
	hmacKey, err := encoding.DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	outer := newKey(t, elliptic.P256())
	other := newKey(t, elliptic.P256())
	url := f.server.base(p.ID) + "/new-account"
	bound, _ := json.Marshal(jose.JSONWebKey{Key: other.Public()})
	opts := (&jose.SignerOptions{}).WithHeader("kid", id.ID).WithHeader("url", url)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: hmacKey}, opts)
	if err != nil {
		t.Fatal(err)
	}
	eab, err := signer.Sign(bound)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(map[string]any{"externalAccountBinding": json.RawMessage(eab.FullSerialize())})
	nonce, err := f.server.createNonce(f.ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	wantProblem(t, sendJWS(t, f, url, signJWS(t, outer, nonce, url, "", payload)), "unauthorized")
}

// A registered account key presented as jwk on a kid-only route.
func TestACMEReviewJWKRefusedOnNewOrder(t *testing.T) {
	t.Parallel()
	f := setup(t, clock.Real(), nil)
	p := f.profile(t, "Probe JWK", dns01)
	key := newKey(t, elliptic.P256())
	c := f.core(t, p, key)
	id, secret := f.eab(t, p)
	if _, err := c.Accounts.NewEAB(acme.Account{}, id.ID, secret); err != nil {
		t.Fatal(err)
	}
	url := f.server.base(p.ID) + "/new-order"
	nonce, err := f.server.createNonce(f.ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"identifiers":[{"type":"dns","value":"node.example.test"}]}`)
	err = sendJWS(t, f, url, signJWS(t, key, nonce, url, "", payload))
	wantProblem(t, err, "malformed")
	var problem *acme.ProblemDetails
	if !errors.As(err, &problem) || problem.HTTPStatus != 400 {
		t.Fatalf("JWK on new-order must return HTTP 400, got %v", err)
	}
}

func TestACMEReviewDeactivatedAccount(t *testing.T) {
	t.Parallel()
	f := setup(t, clock.Real(), nil)
	p := f.profile(t, "Deactivated account", dns01)
	key := newKey(t, elliptic.P256())
	client := f.core(t, p, key)
	eab, secret := f.eab(t, p)
	if _, err := client.Accounts.NewEAB(acme.Account{}, eab.ID, secret); err != nil {
		t.Fatal(err)
	}
	accounts, err := f.server.Accounts(f.ctx, p.ID)
	if err != nil || len(accounts) != 1 {
		t.Fatalf("accounts = %v, %v", accounts, err)
	}
	if err := f.server.DeactivateAccount(f.ctx, "admin", p.ID, accounts[0].ID); err != nil {
		t.Fatal(err)
	}
	url := f.server.base(p.ID) + "/new-account"
	nonce, err := f.server.createNonce(f.ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	// The account lookup itself uses a JWK, including onlyReturnExisting.
	err = sendJWS(t, f, url, signJWS(t, key, nonce, url, "", []byte(`{"onlyReturnExisting":true}`)))
	wantProblem(t, err, "unauthorized")
	var problem *acme.ProblemDetails
	if !errors.As(err, &problem) || problem.HTTPStatus != 401 {
		t.Fatalf("deactivated account must return HTTP 401, got %v", err)
	}
}

func TestACMEReviewEABHeader(t *testing.T) {
	t.Parallel()
	f := setup(t, clock.Real(), nil)
	p := f.profile(t, "EAB header", dns01)
	id, encoded := f.eab(t, p)
	secret, err := encoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	key := newKey(t, elliptic.P256())
	url := f.server.base(p.ID) + "/new-account"
	bound, err := json.Marshal(jose.JSONWebKey{Key: key.Public()})
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"nonce", "jwk", "url", "kid"} {
		t.Run(field, func(t *testing.T) {
			headers := map[jose.HeaderKey]any{"kid": id.ID, "url": url}
			switch field {
			case "nonce":
				headers["nonce"] = randomToken()
			case "jwk":
				headers["jwk"] = jose.JSONWebKey{Key: key.Public()}
			case "url":
				headers["url"] = url + "-other"
			case "kid":
				delete(headers, "kid")
			}
			signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: secret}, &jose.SignerOptions{ExtraHeaders: headers})
			if err != nil {
				t.Fatal(err)
			}
			eab, err := signer.Sign(bound)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := parseJWS([]byte(eab.FullSerialize()), []jose.SignatureAlgorithm{jose.HS256})
			if err != nil {
				t.Fatal(err)
			}
			if validEABHeader(parsed.Signatures[0].Protected, url) {
				t.Fatalf("invalid EAB header %s was accepted", field)
			}
			payload, err := json.Marshal(map[string]any{"externalAccountBinding": json.RawMessage(eab.FullSerialize())})
			if err != nil {
				t.Fatal(err)
			}
			nonce, err := f.server.createNonce(f.ctx, p.ID)
			if err != nil {
				t.Fatal(err)
			}
			wantProblem(t, sendJWS(t, f, url, signJWS(t, key, nonce, url, "", payload)), "unauthorized")
		})
	}
}

func TestACMEReviewKeyAuthorization(t *testing.T) {
	t.Parallel()
	called := false
	f := setup(t, clock.Real(), func(context.Context, Profile, Proof) error {
		called = true
		return remote.Errorf(remote.Terminal, "unexpected validation")
	})
	p := f.profile(t, "Key authorization", dns01)
	c, _ := f.enroll(t, p)
	o, err := c.Orders.New([]string{"node.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	a, err := c.Authorizations.Get(o.Authorizations[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Challenges.New(a.Challenges[0].URL); err != nil {
		t.Fatal(err)
	}
	if _, err := f.server.db().Exec("UPDATE acmes_accounts SET thumbprint=?", randomToken()); err != nil {
		t.Fatal(err)
	}
	f.tick(t)
	if called {
		t.Fatal("a proof tied to an old account key reached the network validator")
	}
}

// Wildcard identifiers in a profile that also offers HTTP-01.
func TestACMEReviewWildcardOnlyDNS01(t *testing.T) {
	t.Parallel()
	f := setup(t, clock.Real(), nil)
	pr := testProfile("Probe wildcard", f.caID, dns01)
	pr.Identifiers = []string{"*.zone.example.test"}
	pr.Challenges = []string{http01, dns01, tlsALPN01}
	p, err := f.server.CreateProfile(f.ctx, "admin", pr)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := f.enroll(t, p)
	for _, name := range []string{"*.zone.example.test", "a.zone.example.test"} {
		o, err := c.Orders.New([]string{name})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		a, err := c.Authorizations.Get(o.Authorizations[0])
		if err != nil {
			t.Fatal(err)
		}
		var kinds []string
		for _, ch := range a.Challenges {
			kinds = append(kinds, ch.Type)
		}
		t.Logf("%s offers %v (wildcard=%v)", name, kinds, a.Wildcard)
		if name[0] == '*' && (len(kinds) != 1 || kinds[0] != dns01) {
			t.Fatalf("wildcard offered %v", kinds)
		}
	}
}

// An order validated in time but finalized after it expired.
func TestACMEReviewExpiredOrderNotFinalized(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	f := setup(t, clk, func(context.Context, Profile, Proof) error { return nil })
	p := f.profile(t, "Probe expiry", dns01)
	c, _ := f.enroll(t, p)
	o, err := c.Orders.New([]string{"node.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	a, err := c.Authorizations.Get(o.Authorizations[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Challenges.New(a.Challenges[0].URL); err != nil {
		t.Fatal(err)
	}
	f.tick(t)
	clk.Advance(orderLifetime + time.Minute)
	_, err = c.Orders.UpdateForCSR(o.Finalize, csrDER(t, newKey(t, elliptic.P256()), "node.example.test"))
	t.Logf("finalize after expiry: %v", err)
	wantProblem(t, err, "orderNotReady")
}
