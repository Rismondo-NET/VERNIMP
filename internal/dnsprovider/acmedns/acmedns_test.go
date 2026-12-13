package acmedns_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/acmedns"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/acmednsdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/notifydouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// A challenge value is 43 characters, as a DNS-01 digest is.
func val(n int) string { return fmt.Sprintf("%043d", n) }

type fixture struct {
	d    *acmednsdouble.Double
	prov dnsprovider.Provider
	acc  acmednsdouble.Account // the account of example.test
}

func credential(d *acmednsdouble.Double, accounts map[string]acmednsdouble.Account, edit func(map[string]any)) string {
	m := map[string]any{"server": d.URL, "dns_address": d.DNSAddr, "accounts": accounts}
	if edit != nil {
		edit(m)
	}
	b, _ := json.Marshal(m)
	return string(b)
}

func env(zones ...string) dnsprovider.Env {
	return dnsprovider.Env{Guard: &netguard.Guard{LoopbackForTests: true}, Now: clock.Real().Now, Zones: zones}
}

func start(t *testing.T, edit func(map[string]any)) fixture {
	t.Helper()
	d := acmednsdouble.Start(t, "auth.example.net")
	acc := d.Register()
	prov, err := acmedns.Definition().New(vault.SecretString(credential(d, map[string]acmednsdouble.Account{"example.test": acc}, edit)), env("example.test"))
	if err != nil {
		t.Fatal(err)
	}
	return fixture{d: d, prov: prov, acc: acc}
}

func kindOf(t *testing.T, err error) remote.Kind {
	t.Helper()
	e, ok := remote.As(err)
	if !ok {
		t.Fatalf("not a classified error: %v", err)
	}
	return e.Kind
}

func TestAWildcardAndItsBaseNameNeedTwoValuesAtOneName(t *testing.T) {
	f := start(t, nil)
	ctx := context.Background()
	// The CNAME of _acme-challenge.example.test points to the account's full domain,
	// so that is the name the plan hands over; both authorizations write there.
	at := f.acc.FullDomain + "."
	if err := f.prov.Present(ctx, at, val(1)); err != nil { // the wildcard
		t.Fatal(err)
	}
	if err := f.prov.Present(ctx, at, val(2)); err != nil { // the base name
		t.Fatal(err)
	}
	if got := f.d.Values(f.acc.FullDomain); !slices.Equal(got, []string{val(1), val(2)}) {
		t.Fatalf("the account serves %v", got)
	}
}

func TestARepeatOfAServedValueSendsNothingSoNeitherValueIsPushedOut(t *testing.T) {
	f := start(t, nil)
	ctx := context.Background()
	at := f.acc.FullDomain + "."
	for _, v := range []string{val(1), val(2)} {
		if err := f.prov.Present(ctx, at, v); err != nil {
			t.Fatal(err)
		}
	}
	posted := len(f.d.Posted())
	// The second value is asked for again (a retry), and the first again too.
	for _, v := range []string{val(2), val(1), val(2)} {
		if err := f.prov.Present(ctx, at, v); err != nil {
			t.Fatal(err)
		}
	}
	if got := len(f.d.Posted()); got != posted {
		t.Errorf("%d more updates were sent for values that were served", got-posted)
	}
	if got := f.d.Values(f.acc.FullDomain); !slices.Equal(got, []string{val(1), val(2)}) {
		t.Errorf("the account serves %v: a challenge that is still being validated lost its value", got)
	}
}

func TestAThirdDistinctValueDisplacesTheOldestAndTheProviderDoesNotHideThat(t *testing.T) {
	// This is acme-dns's own behaviour (two values per account), which the
	// provider cannot change; the test pins what the double, and so the provider's
	// assumptions, say.
	f := start(t, nil)
	ctx := context.Background()
	at := f.acc.FullDomain + "."
	for _, v := range []string{val(1), val(2), val(3)} {
		if err := f.prov.Present(ctx, at, v); err != nil {
			t.Fatal(err)
		}
	}
	if got := f.d.Values(f.acc.FullDomain); !slices.Equal(got, []string{val(3), val(2)}) {
		t.Errorf("the account serves %v", got)
	}
}

func TestALostAnswerIsReadBackSoTheRepeatDoesNotDisplaceTheOtherValue(t *testing.T) {
	f := start(t, nil)
	ctx := context.Background()
	at := f.acc.FullDomain + "."
	if err := f.prov.Present(ctx, at, val(1)); err != nil {
		t.Fatal(err)
	}
	f.d.SetFaults(acmednsdouble.Faults{LoseAnswer: true})
	if err := f.prov.Present(ctx, at, val(2)); err != nil {
		t.Fatalf("the value is served, so the call has succeeded: %v", err)
	}
	if got := f.d.Values(f.acc.FullDomain); !slices.Equal(got, []string{val(1), val(2)}) {
		t.Errorf("the account serves %v", got)
	}
	if got := f.d.Posted(); len(got) != 2 {
		t.Errorf("%d updates were sent", len(got))
	}
}

func TestAnUpdateThatNeverArrivedIsUnknownAndTheRepeatSendsItOnce(t *testing.T) {
	f := start(t, nil)
	ctx := context.Background()
	at := f.acc.FullDomain + "."
	if err := f.prov.Present(ctx, at, val(1)); err != nil {
		t.Fatal(err)
	}
	f.d.SetFaults(acmednsdouble.Faults{DropBeforeApplying: true})
	err := f.prov.Present(ctx, at, val(2))
	if err == nil || kindOf(t, err) != remote.Unknown {
		t.Fatalf("the outcome has to be said to be unknown: %v", err)
	}
	if err := f.prov.Present(ctx, at, val(2)); err != nil {
		t.Fatal(err)
	}
	if got := f.d.Values(f.acc.FullDomain); !slices.Equal(got, []string{val(1), val(2)}) {
		t.Errorf("the account serves %v", got)
	}
}

func TestUnconfirmedUpdatesRequireDNSReadback(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		status     int
		applied    bool
		retryAfter string
		wantKind   remote.Kind
		wantDelay  time.Duration
	}{
		{408, false, "86401", remote.Unknown, 24 * time.Hour},
		{408, true, "90", remote.Unknown, 0},
		{202, false, now.Add(3 * time.Minute).Format(http.TimeFormat), remote.Unknown, 3 * time.Minute},
		{202, true, "90", remote.Unknown, 0},
		{429, false, "120", remote.RateLimited, 2 * time.Minute},
	} {
		t.Run(fmt.Sprintf("HTTP%d/applied=%t", tc.status, tc.applied), func(t *testing.T) {
			f := start(t, nil)
			at, value := f.acc.FullDomain+".", val(1)
			// Keep DNS and the HTTP result independent. Even an uncommitted
			// update can return an exact echo of the submitted value.
			api := notifydouble.StartWebhook(t, now, func(w http.ResponseWriter, r *http.Request, _ int) {
				if tc.applied {
					if err := f.prov.Present(r.Context(), at, value); err != nil {
						t.Error(err)
					}
				}
				w.Header().Set("Retry-After", tc.retryAfter)
				w.WriteHeader(tc.status)
				fmt.Fprintf(w, `{"txt":%q}`, value)
			})
			raw := credential(f.d, map[string]acmednsdouble.Account{"example.test": f.acc}, func(m map[string]any) {
				m["server"], m["roots_pem"] = api.URL, api.Roots
			})
			e := env("example.test")
			e.Now = clock.NewFake(now).Now
			p, err := acmedns.New(vault.SecretString(raw), e)
			if err != nil {
				t.Fatal(err)
			}
			err = p.Present(t.Context(), at, value)
			if tc.applied {
				if err != nil {
					t.Fatalf("DNS confirmed the change: %v", err)
				}
			} else {
				re, ok := remote.As(err)
				if !ok || re.Kind != tc.wantKind || re.RetryAfter != tc.wantDelay || re.Host != p.Hosts()[0] {
					t.Fatalf("want %s with delay %s for the API, got %+v", tc.wantKind, tc.wantDelay, re)
				}
				// The first operation completes before the next attempt.
				if err := f.prov.Present(t.Context(), at, value); err != nil {
					t.Fatal(err)
				}
			}
			if err := p.Present(t.Context(), at, value); err != nil || len(api.Requests()) != 1 {
				t.Fatal("retry must recognise the served value without another update")
			}
		})
	}
}

func TestWhatTheServerAnswersIsClassified(t *testing.T) {
	ctx := context.Background()
	t.Run("a wrong password", func(t *testing.T) {
		f := start(t, nil)
		wrong := f.acc
		wrong.Password = "not-the-password-0123456789"
		prov, err := acmedns.Definition().New(vault.SecretString(credential(f.d, map[string]acmednsdouble.Account{"example.test": wrong}, nil)), env("example.test"))
		if err != nil {
			t.Fatal(err)
		}
		err = prov.Present(ctx, f.acc.FullDomain+".", val(1))
		if err == nil || kindOf(t, err) != remote.Unauthorized {
			t.Fatalf("%v", err)
		}
		if strings.Contains(err.Error(), wrong.Password) || strings.Contains(err.Error(), f.acc.Password) {
			t.Errorf("a password is in the error: %v", err)
		}
		if cause.Of(err).Code != cause.CredentialRejected {
			t.Errorf("cause %+v", cause.Of(err))
		}
	})
	t.Run("a value of the wrong length is never sent", func(t *testing.T) {
		f := start(t, nil)
		err := f.prov.Present(ctx, f.acc.FullDomain+".", "short")
		if err == nil || kindOf(t, err) != remote.Terminal || len(f.d.Posted()) != 0 {
			t.Errorf("%v (%d sent)", err, len(f.d.Posted()))
		}
	})
	t.Run("rate limited", func(t *testing.T) {
		f := start(t, nil)
		f.d.SetFaults(acmednsdouble.Faults{Status: http.StatusTooManyRequests})
		if err := f.prov.Present(ctx, f.acc.FullDomain+".", val(1)); err == nil || kindOf(t, err) != remote.RateLimited {
			t.Errorf("%v", err)
		}
	})
	t.Run("a server error leaves the outcome unknown", func(t *testing.T) {
		f := start(t, nil)
		f.d.SetFaults(acmednsdouble.Faults{Status: http.StatusBadGateway})
		if err := f.prov.Present(ctx, f.acc.FullDomain+".", val(1)); err == nil || kindOf(t, err) != remote.Unknown {
			t.Errorf("%v", err)
		}
	})
}

func TestWithoutAnswerFromItsDNSServerNothingIsSent(t *testing.T) {
	// The value cannot be read back, so a repeat could not be told from a first
	// update: nothing is sent.
	f := start(t, func(m map[string]any) { m["dns_address"] = "127.0.0.1:1" })
	err := f.prov.Present(context.Background(), f.acc.FullDomain+".", val(1))
	if err == nil || kindOf(t, err) != remote.Retryable || !strings.Contains(err.Error(), "dns_address") {
		t.Errorf("%v", err)
	}
	if got := f.d.Posted(); len(got) != 0 {
		t.Errorf("%d updates were sent", len(got))
	}
}

func TestAnUnknownNameHasNoAccount(t *testing.T) {
	f := start(t, nil)
	err := f.prov.Present(context.Background(), "x.auth.example.net.", val(1))
	c := cause.Of(err)
	if kindOf(t, err) != remote.Terminal || c.Code != cause.DNSAccountMissing || c.Evidence["name"] != "x.auth.example.net" {
		t.Errorf("%v / %+v", err, c)
	}
	if len(f.d.Posted()) != 0 {
		t.Error("an update was sent")
	}
}

func TestTheChallengeNameItselfIsAnsweredThroughTheAccountWhenTheCNAMEIsNotCheckable(t *testing.T) {
	f := start(t, nil)
	if err := f.prov.Present(context.Background(), "_acme-challenge.example.test.", val(1)); err != nil {
		t.Fatal(err)
	}
	if got := f.d.Values(f.acc.FullDomain); !slices.Equal(got, []string{val(1)}) {
		t.Errorf("served %v", got)
	}
}

func TestCleanUpCannotRemoveAndTheProviderSaysSo(t *testing.T) {
	f := start(t, nil)
	ctx := context.Background()
	at := f.acc.FullDomain + "."
	if err := f.prov.Present(ctx, at, val(1)); err != nil {
		t.Fatal(err)
	}
	if err := f.prov.CleanUp(ctx, at, val(1)); err != nil {
		t.Fatal(err)
	}
	r, ok := f.prov.(dnsprovider.Retaining)
	if !ok || !strings.Contains(r.Retains(), "no call that removes") {
		t.Errorf("the provider does not say that it keeps the value")
	}
	if got := f.d.Values(f.acc.FullDomain); len(got) != 1 {
		t.Errorf("served %v", got)
	}
}

func TestTheProviderSaysWhichCNAMEEachNameNeeds(t *testing.T) {
	d := acmednsdouble.Start(t, "auth.example.net")
	a, b := d.Register(), d.Register()
	prov, err := acmedns.Definition().New(vault.SecretString(credential(d, map[string]acmednsdouble.Account{"example.test": a, "*.shop.example.test": b}, nil)), env("example.test"))
	if err != nil {
		t.Fatal(err)
	}
	del := prov.(dnsprovider.Delegating)
	for challenge, want := range map[string]string{
		"_acme-challenge.example.test.":      a.FullDomain + ".",
		"_acme-challenge.EXAMPLE.test":       a.FullDomain + ".",
		"_acme-challenge.shop.example.test.": b.FullDomain + ".", // a key with a wildcard prefix means the base name
	} {
		if got, ok := del.DelegationTarget(challenge); !ok || got != want {
			t.Errorf("%s: %q %v, want %q", challenge, got, ok, want)
		}
	}
	for _, none := range []string{"_acme-challenge.other.example.test.", "example.test.", "_acme-challenge.test."} {
		if got, ok := del.DelegationTarget(none); ok {
			t.Errorf("%s: %q", none, got)
		}
	}
	if c, ok := del.TestChallenge("example.test"); !ok || c != "_acme-challenge.example.test." {
		t.Errorf("test challenge %q %v", c, ok)
	}
}

func TestOneRegistrationPerChallenge(t *testing.T) {
	d := acmednsdouble.Start(t, "auth.example.net")
	a, b := d.Register(), d.Register()
	makeProvider := func(accounts any) (dnsprovider.Provider, error) {
		raw := credential(d, nil, func(m map[string]any) { m["accounts"] = accounts })
		return acmedns.New(vault.SecretString(raw), env("k.example.test"))
	}
	otherPassword, otherUser := a, a
	otherPassword.Password = b.Password
	otherUser.Username = b.Username
	first, _ := json.Marshal(a)
	second, _ := json.Marshal(b)
	duplicate := fmt.Sprintf(`{"k.example.test":%s,"k.example.test":%s}`, first, second)
	entry := fmt.Sprintf(`"k.example.test":%s`, first)
	for name, accounts := range map[string]any{
		"wildcard":                   map[string]acmednsdouble.Account{"k.example.test": a, "*.k.example.test": b},
		"case":                       map[string]acmednsdouble.Account{"k.example.test": a, "K.EXAMPLE.TEST": b},
		"trailing dot":               map[string]acmednsdouble.Account{"k.example.test": a, "k.example.test.": b},
		"changed password":           map[string]acmednsdouble.Account{"k.example.test": a, "*.k.example.test": otherPassword},
		"changed username":           map[string]acmednsdouble.Account{"k.example.test": a, "*.k.example.test": otherUser},
		"repeated JSON key":          json.RawMessage(duplicate),
		"repeated key in text field": duplicate,
		"extra object":               "{" + entry + "}{}",
		"unfinished object":          "{" + entry,
		"too many entries":           "{" + strings.Repeat(entry+",", 200) + entry + "}",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := makeProvider(accounts)
			if err == nil {
				t.Fatal("accepted conflicting registrations")
			}
			for _, secret := range []string{a.Username, b.Username, a.Password, b.Password} {
				if strings.Contains(err.Error(), secret) {
					t.Fatal("registration details in error")
				}
			}
		})
	}
	// A single CNAME can answer both authorizations. An identical
	// registration spelled twice still denotes that one account.
	alias := a
	alias.Subdomain = strings.ToUpper(a.Subdomain)
	alias.FullDomain = strings.ToUpper(a.FullDomain) + "."
	p, err := makeProvider(map[string]acmednsdouble.Account{"k.example.test": a, "*.K.EXAMPLE.TEST.": alias})
	if err != nil {
		t.Fatal(err)
	}
	owner := "_acme-challenge.k.example.test."
	if got, ok := p.(dnsprovider.Delegating).DelegationTarget(owner); !ok || got != a.FullDomain+"." {
		t.Fatal("wrong delegation for the shared challenge")
	}
	for _, v := range []string{val(1), val(2)} {
		if err := p.Present(t.Context(), owner, v); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(d.Values(a.FullDomain), []string{val(1), val(2)}) {
		t.Fatal("expected both authorizations on the same account")
	}
}

func TestRejectUnicodeAccountAliasesBeforeCaseConversion(t *testing.T) {
	d := acmednsdouble.Start(t, "k.example.net")
	a := d.Register()
	sub, full := a, a
	sub.Subdomain, sub.FullDomain = "\u212A", "k.auth.example.net"
	full.FullDomain = a.Subdomain + ".\u212A.example.net"
	for name, accounts := range map[string]map[string]acmednsdouble.Account{
		"domain":     {"\u212A.example.test": a},
		"subdomain":  {"k.example.test": sub},
		"fulldomain": {"k.example.test": full},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := acmedns.New(vault.SecretString(credential(d, accounts, nil)), env("k.example.test")); err == nil {
				t.Fatal("accepted a non-ASCII account name")
			}
		})
	}
	raw := credential(d, map[string]acmednsdouble.Account{"k.example.test": a}, nil)
	p, err := acmedns.New(vault.SecretString(raw), env("k.example.test"))
	if err != nil {
		t.Fatal(err)
	}
	del := p.(dnsprovider.Delegating)
	if _, ok := del.TestChallenge("\u212A.example.test"); ok {
		t.Error("selected account for a non-ASCII zone")
	}
	if _, ok := del.DelegationTarget("_acme-challenge.\u212A.example.test."); ok {
		t.Error("selected account for a non-ASCII owner")
	}
	for _, name := range []string{"_acme-challenge.\u212A.example.test.", full.FullDomain} {
		if err := p.Present(t.Context(), name, val(1)); err == nil || kindOf(t, err) != remote.Terminal {
			t.Error("non-ASCII owner must be refused")
		}
	}
	if len(d.Posted()) != 0 {
		t.Error("an update was sent for a non-ASCII owner")
	}
}

func TestFiveNamesAreOneTextBox(t *testing.T) {
	d := acmednsdouble.Start(t, "auth.example.net")
	accounts := map[string]acmednsdouble.Account{}
	for _, n := range []string{"a.example.test", "b.example.test", "c.example.test", "d.example.test", "example.test"} {
		accounts[n] = d.Register()
	}
	asText, _ := json.Marshal(accounts)
	for what, edit := range map[string]func(map[string]any){
		"an object":         func(m map[string]any) { m["accounts"] = accounts },
		"the text of one":   func(m map[string]any) { m["accounts"] = string(asText) },
		"text with spaces":  func(m map[string]any) { m["accounts"] = "\n  " + string(asText) + "\n" },
		"the register form": func(m map[string]any) { m["accounts"] = json.RawMessage(asText) },
	} {
		prov, err := acmedns.Definition().New(vault.SecretString(credential(d, nil, edit)), env("example.test"))
		if err != nil {
			t.Errorf("%s: %v", what, err)
			continue
		}
		if _, ok := prov.(dnsprovider.Delegating).DelegationTarget("_acme-challenge.c.example.test."); !ok {
			t.Errorf("%s: the third name has no account", what)
		}
	}
}

func TestCredentialIsChecked(t *testing.T) {
	d := acmednsdouble.Start(t, "auth.example.net")
	a, b := d.Register(), d.Register()
	good := map[string]acmednsdouble.Account{"example.test": a}
	cases := map[string]func(map[string]any){
		"no server":          func(m map[string]any) { delete(m, "server") },
		"http to a host":     func(m map[string]any) { m["server"] = "http://auth.example.net" },
		"credentials in url": func(m map[string]any) { m["server"] = "https://user:pw@auth.example.net" },
		"not a url":          func(m map[string]any) { m["server"] = "auth.example.net" },
		"no accounts":        func(m map[string]any) { delete(m, "accounts") },
		"empty accounts":     func(m map[string]any) { m["accounts"] = map[string]any{} },
		"account is text":    func(m map[string]any) { m["accounts"] = "not json" },
		"outside the zones":  func(m map[string]any) { m["accounts"] = map[string]acmednsdouble.Account{"example.org": a} },
		"no password": func(m map[string]any) {
			x := a
			x.Password = ""
			m["accounts"] = map[string]acmednsdouble.Account{"example.test": x}
		},
		"subdomain not in fulldomain": func(m map[string]any) {
			x := a
			x.FullDomain = b.FullDomain
			m["accounts"] = map[string]acmednsdouble.Account{"example.test": x}
		},
		"two names, one account": func(m map[string]any) {
			m["accounts"] = map[string]acmednsdouble.Account{"example.test": a, "www.example.test": a}
		},
		"dns_address without port": func(m map[string]any) { m["dns_address"] = "auth.example.net" },
	}
	for what, edit := range cases {
		_, err := acmedns.Definition().New(vault.SecretString(credential(d, good, edit)), env("example.test"))
		if err == nil {
			t.Errorf("%s: accepted", what)
			continue
		}
		for _, pw := range []string{a.Password, b.Password} {
			if strings.Contains(err.Error(), pw) {
				t.Errorf("%s: a password is in the error", what)
			}
		}
	}
	// https is accepted; so is the form field list.
	if _, err := acmedns.Definition().New(vault.SecretString(credential(d, good, func(m map[string]any) { m["server"] = "https://auth.example.net" })), env("example.test")); err != nil {
		t.Errorf("https: %v", err)
	}
	def := acmedns.Definition()
	if err := def.CheckFields(vault.SecretString(credential(d, good, nil))); err != nil {
		t.Errorf("fields: %v", err)
	}
	var secret []string
	for _, f := range def.Fields {
		if f.Secret {
			secret = append(secret, f.Name)
		}
	}
	if !slices.Equal(secret, []string{"accounts"}) {
		t.Errorf("secret fields %v", secret)
	}
}

func TestTheGuardDecidesWhichServersAreReached(t *testing.T) {
	d := acmednsdouble.Start(t, "auth.example.net")
	a := d.Register()
	e := dnsprovider.Env{Guard: &netguard.Guard{}, Policy: netguard.Policy{PublicOnly: true}, Now: clock.Real().Now, Zones: []string{"example.test"}}
	prov, err := acmedns.Definition().New(vault.SecretString(credential(d, map[string]acmednsdouble.Account{"example.test": a}, nil)), e)
	if err != nil {
		t.Fatal(err)
	}
	err = prov.Present(context.Background(), a.FullDomain+".", val(1))
	if err == nil || kindOf(t, err) != remote.Terminal {
		t.Errorf("%v", err)
	}
	if len(d.Posted()) != 0 {
		t.Error("the guard let a request through")
	}
}
