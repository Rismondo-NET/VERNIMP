package acmeserver

import (
	"crypto/elliptic"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-acme/lego/v4/acme"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/miekg/dns"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

func TestACMESourceLimitSpansPorts(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	f := setup(t, clk, nil)
	p := f.profile(t, "Source limit", dns01)
	f.server.source.Burst = 2
	call := func(host string, port, want int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, p.Directory, nil)
		req.RemoteAddr = net.JoinHostPort(host, strconv.Itoa(port))
		rec := httptest.NewRecorder()
		f.server.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("directory response for %s: %d, want %d", req.RemoteAddr, rec.Code, want)
		}
		if want == http.StatusTooManyRequests && rec.Header().Get("Retry-After") == "" {
			t.Fatal("rate limit response did not include Retry-After")
		}
	}
	for _, host := range []string{"192.0.2.1", "2001:db8:1::1"} {
		call(host, 31000, http.StatusOK)
		call(host, 31001, http.StatusOK)
		call(host, 31002, http.StatusTooManyRequests)
	}
	call("192.0.2.2", 31002, http.StatusOK)
}

func TestACMEInvalidSignaturesDoNotEnterWriteTransaction(t *testing.T) {
	t.Parallel()
	f := setup(t, clock.Real(), nil)
	p := f.profile(t, "Signature admission", dns01)
	accountKey := newKey(t, elliptic.P256())
	eab, secret := f.eab(t, p)
	account, err := f.core(t, p, accountKey).Accounts.NewEAB(acme.Account{}, eab.ID, secret)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := f.server.db().BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()

	for _, tc := range []struct{ route, kid string }{
		{"new-account", ""},
		{"new-order", account.Location},
	} {
		t.Run(tc.route, func(t *testing.T) {
			nonce, err := f.server.createNonce(f.ctx, p.ID)
			if err != nil {
				t.Fatal(err)
			}
			target := f.server.base(p.ID) + "/" + tc.route
			signed := signJWS(t, newKey(t, elliptic.P256()), nonce, target, tc.kid, []byte(`{}`))
			if tc.kid == "" {
				var jws map[string]string
				if err := json.Unmarshal([]byte(signed), &jws); err != nil {
					t.Fatal(err)
				}
				sig, err := encoding.DecodeString(jws["signature"])
				if err != nil {
					t.Fatal(err)
				}
				sig[0] ^= 1
				jws["signature"] = encoding.EncodeToString(sig)
				payload, err := json.Marshal(jws)
				if err != nil {
					t.Fatal(err)
				}
				signed = string(payload)
			}
			ctx, cancel := clock.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(signed)).WithContext(ctx)
			req.Header.Set("Content-Type", "application/jose+json")
			rec := httptest.NewRecorder()
			f.server.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden || ctx.Err() != nil {
				t.Fatalf("invalid signature while the writer was held: %d %s", rec.Code, rec.Body.String())
			}
			if err := f.server.consumeNonce(f.ctx, p.ID, nonce); err != nil {
				t.Fatalf("invalid signature consumed the nonce: %v", err)
			}
		})
	}
}

func TestACMEMissingResolverNamesInboundSetting(t *testing.T) {
	t.Parallel()
	_, err := (proofNetwork{}).query(t.Context(), "node.example.test.", dns.TypeTXT)
	if err == nil || !strings.Contains(err.Error(), "Settings > Server settings > DNS") {
		t.Fatalf("missing inbound resolver message: %v", err)
	}
}

func TestACMESignerIsRecheckedBeforeDispatch(t *testing.T) {
	t.Parallel()
	f := setup(t, clock.Real(), nil)
	p := f.profile(t, "Signing key recheck", dns01)
	for _, change := range []string{"rollover", "deactivation"} {
		t.Run(change, func(t *testing.T) {
			key := newKey(t, elliptic.P256())
			eab, secret := f.eab(t, p)
			account, err := f.core(t, p, key).Accounts.NewEAB(acme.Account{}, eab.ID, secret)
			if err != nil {
				t.Fatal(err)
			}
			base := f.server.base(p.ID)
			j, err := parseJWS([]byte(signJWS(t, key, "", base+"/new-order", account.Location,
				[]byte(`{"identifiers":[{"type":"dns","value":"node.example.test"}]}`))), accountAlgorithms)
			if err != nil {
				t.Fatal(err)
			}
			r := signedRequest{ctx: f.ctx, profile: p, base: base, route: "new-order"}
			if err := f.server.verifyRequest(&r, j); err != nil {
				t.Fatal(err)
			}
			if change == "rollover" {
				jwk := jose.JSONWebKey{Key: &newKey(t, elliptic.P256()).PublicKey}
				hash, err := thumbprint(&jwk)
				if err != nil {
					t.Fatal(err)
				}
				raw, err := jwk.MarshalJSON()
				if err != nil {
					t.Fatal(err)
				}
				if _, err := f.server.db().ExecContext(f.ctx, "UPDATE acmes_accounts SET jwk=?,thumbprint=? WHERE id=?", raw, hash, r.account.ID); err != nil {
					t.Fatal(err)
				}
			} else if err := f.server.DeactivateAccount(f.ctx, "admin", p.ID, r.account.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := f.server.dispatchSigned(r); !errors.Is(err, unauthorized) {
				t.Fatalf("dispatch after %s: %v", change, err)
			}
		})
	}
}
