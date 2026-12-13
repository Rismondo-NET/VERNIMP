package entraid_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
)

// Model a five-minute backdate of iat and nbf independently of auth_time.
const backdated = 5 * time.Minute

type signIn struct {
	t       *testing.T
	clk     *clock.Fake
	client  *entraid.Client
	key     *rsa.PrivateKey
	started time.Time
}

func newSignIn(t *testing.T) *signIn {
	t.Helper()
	clk := clock.NewFake(time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC))
	d := entradouble.Start(t, clk, entradouble.Options{})
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	// The double publishes this key under its first key id; the tokens of these
	// tests are written here, so that every time claim is chosen by the test.
	d.Set(entradouble.Faults{SigningKey: key})
	return &signIn{t: t, clk: clk, key: key, started: clk.Now(),
		client: &entraid.Client{Guard: &netguard.Guard{LoopbackForTests: true}, Clock: clk, Test: d.Network()}}
}

func (s *signIn) token(claims map[string]any) string {
	s.t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		s.t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: s.key}, (&jose.SignerOptions{}).WithHeader("kid", "signing-1"))
	if err != nil {
		s.t.Fatal(err)
	}
	signed, err := signer.Sign(payload)
	if err != nil {
		s.t.Fatal(err)
	}
	out, err := signed.CompactSerialize()
	if err != nil {
		s.t.Fatal(err)
	}
	return out
}

// microsoft is the token Microsoft writes at issued for a sign-in at authTime:
// iat and nbf five minutes earlier, exp an hour after iat.
func (s *signIn) microsoft(authTime, issued time.Time) string {
	iat := issued.Add(-backdated)
	return s.token(map[string]any{
		"iss": entraid.Issuer(entradouble.Tenant), "aud": entradouble.Client, "tid": entradouble.Tenant,
		"oid": entradouble.Admin.ObjectID, "name": entradouble.Admin.Name, "roles": entradouble.Admin.Roles,
		"nonce": "nonce-of-this-flow", "ver": "2.0",
		"iat": iat.Unix(), "nbf": iat.Unix(), "exp": iat.Add(time.Hour).Unix(), "auth_time": authTime.Unix(),
	})
}

func (s *signIn) verify(token string, fresh bool) (entraid.Identity, error) {
	return s.client.Verify(context.Background(), token, entraid.Expect{
		Tenant: entradouble.Tenant, ClientID: entradouble.Client, Nonce: "nonce-of-this-flow", Started: s.started, Fresh: fresh,
	})
}

func TestFreshSignInWithProviderClockBehind(t *testing.T) {
	s := newSignIn(t)
	providerNow := s.started.Add(-90 * time.Second)
	// Offset the helper's backdate so iat is the actual provider clock.
	for _, age := range []time.Duration{0, time.Minute} {
		token := s.microsoft(providerNow.Add(-age), providerNow.Add(backdated))
		_, err := s.verify(token, true)
		if (age == 0 && err != nil) || (age > 0 && code(err) != entraid.AuthNotFresh) {
			t.Fatalf("age %s: %v", age, err)
		}
	}
}

func code(err error) string {
	var p *entraid.Problem
	if errors.As(err, &p) {
		return p.Code
	}
	return ""
}

// A sign-in made during this flow is accepted although Microsoft dated iat and
// nbf five minutes before the browser was sent away, for an ordinary sign-in
// and for one that has to be fresh.
func TestABackdatedTokenOfThisSignInIsAccepted(t *testing.T) {
	for _, fresh := range []bool{false, true} {
		name := "normal"
		if fresh {
			name = "fresh"
		}
		t.Run(name, func(t *testing.T) {
			s := newSignIn(t)
			s.clk.Advance(30 * time.Second)
			authTime := s.clk.Now()
			s.clk.Advance(5 * time.Second)
			token := s.microsoft(authTime, s.clk.Now())
			s.clk.Advance(5 * time.Second)
			got, err := s.verify(token, fresh)
			if err != nil {
				t.Fatalf("refused: %v (%s)", err, code(err))
			}
			if got.Subject != entradouble.Admin.ObjectID || !got.AuthTime.Equal(authTime) {
				t.Errorf("identity: %+v", got)
			}
		})
	}
}

// A sign-in the provider remembered from before this flow does not confirm an
// action, however far back Microsoft dated iat. Three minutes is the case the
// age measured from iat alone let through.
func TestAFreshSignInRefusesAnOldAuthTimeEvenWithABackdatedIssue(t *testing.T) {
	for _, age := range []time.Duration{3 * time.Minute, 10 * time.Minute, time.Hour} {
		t.Run(age.String(), func(t *testing.T) {
			s := newSignIn(t)
			authTime := s.started.Add(-age)
			s.clk.Advance(35 * time.Second)
			token := s.microsoft(authTime, s.clk.Now())
			s.clk.Advance(5 * time.Second)
			if _, err := s.verify(token, true); code(err) != entraid.AuthNotFresh {
				t.Fatalf("got %v, want %s", err, entraid.AuthNotFresh)
			}
			// An ordinary sign-in may use the remembered session.
			if _, err := s.verify(token, false); err != nil {
				t.Errorf("an ordinary sign-in was refused: %v (%s)", err, code(err))
			}
		})
	}
}

// Allowing for Microsoft's backdating does not let through a token written long
// before this flow began, or one for another flow.
func TestABackdatedTokenStillHasToBelongToThisSignIn(t *testing.T) {
	s := newSignIn(t)
	s.clk.Advance(30 * time.Second)
	authTime := s.clk.Now()
	// Written half an hour before the browser was sent away, and still unexpired.
	stale := s.microsoft(authTime, s.started.Add(-30*time.Minute+backdated))
	if _, err := s.verify(stale, false); code(err) != entraid.ClockSkew {
		t.Errorf("a token issued before the sign-in began: %v", err)
	}
	other := s.token(map[string]any{
		"iss": entraid.Issuer(entradouble.Tenant), "aud": entradouble.Client, "tid": entradouble.Tenant,
		"oid": entradouble.Admin.ObjectID, "nonce": "another-flow",
		"iat": authTime.Add(-backdated).Unix(), "nbf": authTime.Add(-backdated).Unix(),
		"exp": authTime.Add(time.Hour).Unix(), "auth_time": authTime.Unix(),
	})
	if _, err := s.verify(other, true); code(err) != entraid.TokenNonce {
		t.Errorf("another flow's nonce: %v", err)
	}
}
