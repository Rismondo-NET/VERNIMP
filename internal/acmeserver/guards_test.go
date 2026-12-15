package acmeserver

import (
	"context"
	"crypto/elliptic"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-acme/lego/v4/acme"
	lego "github.com/go-acme/lego/v4/acme/api"
	jose "github.com/go-jose/go-jose/v4"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestACMEProfileAndNonceGuards(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	f := setup(t, clk, nil)
	p := f.profile(t, "Original", dns01)
	q := f.profile(t, "Other", dns01)
	c, _ := f.enroll(t, p)
	n, err := f.server.createNonce(f.ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := f.server.base(q.ID) + "/new-account"
	key := newKey(t, elliptic.P256())
	wantProblem(t, sendJWS(t, f, endpoint, signJWS(t, key, n, endpoint, "", []byte("{}"))), "badNonce")
	url := f.server.base(p.ID) + "/new-account"
	wantProblem(t, sendJWS(t, f, url, signJWS(t, key, n, endpoint, "", []byte("{}"))), "malformed")
	clk.Advance(nonceLifetime)
	if err := f.server.consumeNonce(f.ctx, p.ID, n); err != badNonce {
		t.Fatalf("expired nonce result %v", err)
	}
	if _, err := f.server.db().ExecContext(f.ctx, "UPDATE ca_profiles SET environment=? WHERE id=?", store.EnvProduction, f.caID); err != nil {
		t.Fatal(err)
	}
	_, err = c.Orders.New([]string{"node.example.test"})
	wantProblem(t, err, "unauthorized")
}

func TestACMEOrderAndValidationLimits(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"orders", "validations"} {
		t.Run(kind, func(t *testing.T) {
			clk := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
			f := setup(t, clk, func(context.Context, Profile, Proof) error { return remote.Errorf(remote.Retryable, "wrong proof") })
			f.eng.Policy.MaxAttempts = 1
			p := testProfile("Limited", f.caID, dns01)
			if kind == "orders" {
				p.AccountOrdersPerHour, p.ProfileOrdersPerHour = 1, 2
			} else {
				p.AccountFailuresPerHour, p.ProfileFailuresPerHour = 1, 2
			}
			p, err := f.server.CreateProfile(f.ctx, "admin", p)
			if err != nil {
				t.Fatal(err)
			}
			a, _ := f.enroll(t, p)
			b, _ := f.enroll(t, p)
			c, _ := f.enroll(t, p)
			first := func(core *lego.Core) {
				o, err := core.Orders.New([]string{"node.example.test"})
				if err != nil {
					t.Fatal(err)
				}
				if kind == "validations" {
					auth, err := core.Authorizations.Get(o.Authorizations[0])
					if err != nil {
						t.Fatal(err)
					}
					if _, err := core.Challenges.New(auth.Challenges[0].URL); err != nil {
						t.Fatal(err)
					}
					f.tick(t)
				}
			}
			first(a)
			_, err = a.Orders.New([]string{"node.example.test"})
			wantProblem(t, err, "rateLimited")
			first(b)
			_, err = c.Orders.New([]string{"node.example.test"})
			wantProblem(t, err, "rateLimited")
			clk.Advance(time.Hour)
			if _, err := c.Orders.New([]string{"node.example.test"}); err != nil {
				t.Fatalf("expired rate-window entry blocked order: %v", err)
			}
		})
	}
}

func TestACMEKeyRollover(t *testing.T) {
	t.Parallel()
	f := setup(t, clock.Real(), nil)
	p := f.profile(t, "Rollover", dns01)
	oldKey := newKey(t, elliptic.P256())
	old := f.core(t, p, oldKey)
	id, secret := f.eab(t, p)
	account, err := old.Accounts.NewEAB(acme.Account{}, id.ID, secret)
	if err != nil {
		t.Fatal(err)
	}
	order, err := old.Orders.New([]string{"node.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	newer := newKey(t, elliptic.P256())
	target := f.server.base(p.ID) + "/key-change"
	innerPayload, err := json.Marshal(map[string]any{"account": account.Location, "oldKey": jose.JSONWebKey{Key: oldKey.Public()}})
	if err != nil {
		t.Fatal(err)
	}
	send := func(inner string) error {
		nonce, err := f.server.createNonce(f.ctx, p.ID)
		if err != nil {
			t.Fatal(err)
		}
		return sendJWS(t, f, target, signJWS(t, oldKey, nonce, target, account.Location, []byte(inner)))
	}
	wantProblem(t, send(signJWS(t, newer, "invalid-inner-nonce", target, "", innerPayload)), "malformed")
	wantProblem(t, send(signJWS(t, newer, "", target+"/wrong", "", innerPayload)), "malformed")
	if err := send(signJWS(t, newer, "", target, "", innerPayload)); err != nil {
		t.Fatal(err)
	}
	_, err = old.Orders.Get(order.Location)
	wantProblem(t, err, "unauthorized")
	next, err := lego.New(f.http.Client(), "rollover-test", p.Directory, account.Location, newer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := next.Orders.Get(order.Location); err != nil {
		t.Fatalf("registered account lost its order during rollover: %v", err)
	}
}

func TestACMEProductionRevocationNeedsNamedApproval(t *testing.T) {
	t.Parallel()
	f := setup(t, clock.Real(), func(context.Context, Profile, Proof) error { return nil })
	caID := newRoot(t, f.server.ca, f.ctx, "Test production-labelled CA", store.EnvProduction)
	p, err := f.server.CreateProfile(f.ctx, "admin", testProfile("Production proof", caID, dns01))
	if err != nil {
		t.Fatal(err)
	}
	p = authorizeACMEProfile(t, f, p)
	approveACME(t, f, approval.ActionACMEEAB, p.ID)
	c, _ := f.enroll(t, p)
	order, err := c.Orders.New([]string{"node.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	a, err := c.Authorizations.Get(order.Authorizations[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Challenges.New(a.Challenges[0].URL); err != nil {
		t.Fatal(err)
	}
	f.tick(t)
	order, err = c.Orders.UpdateForCSR(order.Finalize, csrDER(t, newKey(t, elliptic.P256()), "node.example.test"))
	if err != nil {
		t.Fatal(err)
	}
	chain, _, err := c.Certificates.Get(order.Certificate, true)
	if err != nil {
		t.Fatal(err)
	}
	certs, err := pki.ParseCertificatesPEM(chain)
	if err != nil {
		t.Fatal(err)
	}
	msg := acme.RevokeCertMessage{Certificate: encoding.EncodeToString(certs[0].Raw)}
	wantProblem(t, c.Certificates.Revoke(msg), "unauthorized")
	var version string
	if err := f.server.db().QueryRow("SELECT id FROM versions WHERE fingerprint=?", pki.Fingerprint(certs[0])).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if _, err := f.server.ca.Approvals.Create(f.ctx, "admin", approval.CreateInput{
		Kind: approval.SingleUse, Action: approval.ActionCARevoke, Objects: []approval.Ref{{Type: "version", ID: version}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := c.Certificates.Revoke(msg); err != nil {
		t.Fatal(err)
	}
}

func TestACMEHTTPRedirectPolicy(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		dst       string
		hops      int
		permitted bool
	}{
		{"http://node.example.test/proof", 10, true},
		{"https://node.example.test:443/proof", 1, true},
		{"http://node.example.test/proof", 11, false},
		{"http://node.example.test:8080/proof", 1, false},
		{"ftp://node.example.test/proof", 1, false},
		{"http://127.0.0.1/proof", 1, false},
		{"https://account:password@node.example.test/proof", 1, false},
		{"http://localhost/proof", 1, false},
	} {
		req := &http.Request{URL: mustParseTestURL(t, test.dst)}
		if got := redirect(req, make([]*http.Request, test.hops)) == nil; got != test.permitted {
			t.Errorf("%s after %d hops: allowed %v", strings.ReplaceAll(test.dst, "account:password@", "[redacted]@"), test.hops, got)
		}
	}
}
func mustParseTestURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatal("invalid fixture URL")
	}
	return parsed
}
