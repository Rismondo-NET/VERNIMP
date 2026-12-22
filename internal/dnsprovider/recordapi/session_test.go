package recordapi

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

// A wrong secret must read as a rejected credential for every service, also
// where the service says so in a 200 answer.
func TestRejectedCredential(t *testing.T) {
	for _, s := range simulations(t) {
		for _, f := range s.service.fields {
			if !f.Secret || f.Name == "private_key" || f.Name == "service_account_key" {
				continue
			}
			t.Run(s.service.id+"/"+f.Name, func(t *testing.T) {
				t.Parallel()
				w := newWorld(t)
				// The service knows the real secret, VERNIMP a mistyped one.
				api, wrong := s.api(w), s
				wrong.credential = cloneMap(s.credential)
				wrong.credential[f.Name] = strings.ToUpper(s.credential[f.Name])
				wrong.api = func(*world) http.Handler { return api }
				p := wrong.start(t, w, simEnv("example.test"))
				err := p().Present(t.Context(), simFQDN, first)
				checkError(t, err, remote.Unauthorized, cause.DNSProviderAuth)
				wrong.leaks(t, err)
				if changes, _ := w.count(); changes != 0 {
					t.Error("wrote with a rejected credential")
				}
			})
		}
	}
}

// Services with a session get a sign-out after success and after a failure. The
// next call of the same provider signs in again, also when the sign-out failed.
func TestSignOut(t *testing.T) {
	for name, damage := range map[string]func(*exchange){
		"confirmed": func(*exchange) {},
		"500":       func(e *exchange) { e.reply(500, "upstream-detail", nil) },
		"dropped":   func(e *exchange) { e.drop = true },
	} {
		for _, s := range []simulation{simNetcup(), simINWX()} {
			t.Run(s.service.id+"/"+name, func(t *testing.T) {
				w := newWorld(t)
				var actions []string
				w.trouble = func(e *exchange) {
					switch {
					case strings.Contains(e.text, `logout"`):
						actions = append(actions, "logout")
						damage(e)
					case strings.Contains(e.text, `login"`):
						actions = append(actions, "login")
					}
				}
				p := s.start(t, w, simEnv("example.test", "absent.test"))()
				must(t, p.Present(t.Context(), simFQDN, first))
				if p.Present(t.Context(), "_acme-challenge.absent.test", first) == nil {
					t.Error("found a zone that the account does not have")
				}
				must(t, p.CleanUp(t.Context(), simFQDN, first))
				if want := []string{"login", "logout", "login", "logout", "login", "logout"}; !slices.Equal(actions, want) {
					t.Error(actions)
				}
			})
		}
	}
}

// A provider that lives longer than its access token gets a new one in time.
func TestTokenExpiry(t *testing.T) {
	for _, s := range []simulation{simGoogle(t), simTransIP(t)} {
		t.Run(s.service.id, func(t *testing.T) {
			w := newWorld(t)
			clk := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
			env := simEnv("example.test")
			env.Now, w.now = clk.Now, clk.Now
			base := w.texts()
			p := s.start(t, w, env)()
			must(t, p.Present(t.Context(), simFQDN, first))
			must(t, p.Present(t.Context(), simFQDN, second))
			if len(w.tokens) != 1 {
				t.Errorf("%d tokens for two calls in a row", len(w.tokens))
			}
			for _, wait := range []time.Duration{23 * time.Minute, 6 * time.Minute, 2 * time.Minute, 2 * time.Hour} {
				clk.Advance(wait)
				must(t, p.Present(t.Context(), simFQDN, first))
			}
			must(t, p.CleanUp(t.Context(), simFQDN, first))
			must(t, p.CleanUp(t.Context(), simFQDN, second))
			expectWorld(t, w, base)
		})
	}
}

// The code of a refusal decides whether netcup says "no such zone". Any other
// refusal of the delegated zone must not lead to a write in the zone above it.
func TestNetcupRefusals(t *testing.T) {
	const fqdn = "_acme-challenge.shop.validation.example.test"
	refuse := func(e *exchange, code int) {
		e.undo()
		e.reply(200, fmt.Sprintf(`{"status":"error","statuscode":%d,"shortmessage":"upstream-detail","responsedata":""}`, code), nil)
	}
	for _, c := range []struct {
		code int
		in   string // the zone that gets the record, or none
	}{{5028, "example.test|_acme-challenge.shop.validation|TXT|"}, {4013, "example.test|_acme-challenge.shop.validation|TXT|"}, {4001, ""}, {5000, ""}, {0, ""}} {
		w := newWorld(t)
		base := w.texts()
		w.trouble = func(e *exchange) {
			if strings.Contains(e.text, `infoDnsZone"`) && strings.Contains(e.text, `"validation.example.test"`) {
				refuse(e, c.code)
			}
		}
		err := simNetcup().start(t, w, simEnv("example.test"))().Present(t.Context(), fqdn, first)
		if c.in != "" {
			must(t, err)
			expectWorld(t, w, with(base, c.in+first))
			continue
		}
		checkError(t, err, remote.Retryable, cause.DNSProviderUnavailable)
		expectWorld(t, w, base)
	}
	// A sign-in that fails for another reason is not a wrong password.
	w := newWorld(t)
	w.trouble = func(e *exchange) { refuse(e, 5000) }
	checkError(t, simNetcup().start(t, w, simEnv("example.test"))().Present(t.Context(), simFQDN, first), remote.Retryable, cause.DNSProviderUnavailable)
}

func TestINWXCodes(t *testing.T) {
	for _, c := range []struct {
		code       int
		kind       remote.Kind
		cause      string
		writeKind  remote.Kind
		writeCause string
	}{
		{2400, remote.Retryable, cause.DNSProviderUnavailable, remote.Unknown, cause.DNSWriteUnknown},
		{2500, remote.Retryable, cause.DNSProviderUnavailable, remote.Unknown, cause.DNSWriteUnknown},
		{2502, remote.RateLimited, cause.DNSProviderThrottled, remote.RateLimited, cause.DNSProviderThrottled},
		{2501, remote.Unauthorized, cause.DNSProviderAuth, remote.Unauthorized, cause.DNSProviderAuth},
		{2002, remote.Terminal, cause.DNSUpdateRefused, remote.Terminal, cause.DNSUpdateRefused},
	} {
		for _, method := range []string{"nameserver.list", "nameserver.info", "nameserver.createRecord"} {
			w := newWorld(t)
			w.trouble = func(e *exchange) {
				if strings.Contains(e.text, method) {
					e.undo()
					e.reply(200, fmt.Sprintf(`{"code":%d,"msg":"upstream-detail"}`, c.code), nil)
				}
			}
			kind, code := c.kind, c.cause
			if method == "nameserver.createRecord" {
				kind, code = c.writeKind, c.writeCause
			}
			checkError(t, simINWX().start(t, w, simEnv("example.test"))().Present(t.Context(), simFQDN, first), kind, code)
		}
	}
}

// INWX lists an internationalised zone in Unicode, a profile names it in ASCII.
func TestINWXInternationalZone(t *testing.T) {
	w := newWorld(t)
	const zone = "xn--bcher-kva.test"
	w.zones = append(w.zones, &simZone{name: zone})
	base := w.texts()
	p := simINWX().start(t, w, simEnv(zone))()
	must(t, p.Present(t.Context(), "_acme-challenge.shop."+zone, first))
	expectWorld(t, w, with(base, zone+"|_acme-challenge.shop|TXT|"+first))
	must(t, p.CleanUp(t.Context(), "_acme-challenge.shop."+zone, first))
	expectWorld(t, w, base)
}

func TestPorkbunRefusals(t *testing.T) {
	for _, c := range []struct {
		status int
		body   string
		kind   remote.Kind
		cause  string
	}{
		{400, `{"status":"ERROR","code":"INVALID_TOKEN","message":"upstream-detail"}`, remote.Unauthorized, cause.DNSProviderAuth},
		{403, `{"status":"ERROR","code":"IP_NOT_ALLOWED","message":"upstream-detail"}`, remote.Unauthorized, cause.DNSProviderAuth},
		{400, `{"status":"ERROR","code":"INVALID_DOMAIN","message":"upstream-detail"}`, remote.Terminal, cause.DNSUpdateRefused},
		// The domain is in the account, but API access is off for it.
		{200, `{"status":"SUCCESS","count":1,"domains":[{"domain":"validation.example.test","apiAccess":0}]}`, remote.Terminal, cause.DNSUpdateRefused},
		{200, `{"status":"ERROR"}`, remote.Retryable, cause.DNSResponseInvalid},
	} {
		w := newWorld(t)
		w.trouble = func(e *exchange) {
			if strings.Contains(e.text, "listAll?start=0") {
				e.reply(c.status, c.body, nil)
			}
		}
		err := simPorkbun().start(t, w, simEnv("example.test"))().Present(t.Context(), "_acme-challenge.validation.example.test", first)
		simPorkbun().leaks(t, err)
		checkError(t, err, c.kind, c.cause)
		if changes, _ := w.count(); changes != 0 {
			t.Error("wrote to the zone above a domain that cannot be used")
		}
	}
}

// The list of domains has pages of 1000. The zone may be on a later one, and
// the zone above it on the first.
func TestPorkbunManyDomains(t *testing.T) {
	w := newWorld(t)
	last := w.zone("validation.example.test")
	w.zones = slices.DeleteFunc(w.zones, func(z *simZone) bool { return z == last })
	for i := range 1500 {
		w.zones = append(w.zones, &simZone{name: "d" + strconv.Itoa(i) + ".test"})
	}
	w.zones = append(w.zones, last)
	must(t, simPorkbun().start(t, w, simEnv("example.test"))().Present(t.Context(), "_acme-challenge.shop.validation.example.test", first))
	if got := last.txt("_acme-challenge.shop"); len(got) != 1 || got[0].value != first {
		t.Error("the record is not in the zone of the second page", got)
	}
}

// TransIP answers a change with 403 while it accepts none. The credential is
// good then, so the profile must not be marked as rejected.
func TestTransIPChangesPaused(t *testing.T) {
	w := newWorld(t)
	base := w.texts()
	w.trouble = func(e *exchange) {
		if e.write {
			e.undo()
			e.reply(403, `{"error":"upstream-detail"}`, nil)
		}
	}
	p := simTransIP(t).start(t, w, simEnv("example.test"))()
	checkError(t, p.Present(t.Context(), simFQDN, first), remote.Retryable, cause.DNSProviderUnavailable)
	expectWorld(t, w, base)
}
