package rfc2136_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/rfc2136"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/rfc2136double"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const name = "_acme-challenge.a.example.test."

type fixture struct {
	d    *rfc2136double.Double
	prov dnsprovider.Provider
	// clk is the clock of this host (the provider); the double keeps its own.
	clk *clock.Fake
}

// credential is the JSON of a profile for the double; edit changes it first.
func credential(d *rfc2136double.Double, edit func(map[string]any)) string {
	m := map[string]any{"server": d.Addr, "key_name": d.KeyName, "algorithm": d.Algorithm, "secret": d.Secret}
	if edit != nil {
		edit(m)
	}
	b, _ := json.Marshal(m)
	return string(b)
}

func start(t *testing.T, edit func(map[string]any), zones ...string) fixture {
	t.Helper()
	if len(zones) == 0 {
		zones = []string{"example.test"}
	}
	// Both sides keep this time, which is the real one when the test starts, so
	// that the signature of a message is inside the window of a library that
	// reads the real clock.
	clk := clock.NewFake(clock.Real().Now())
	serverClock := clock.NewFake(clock.Real().Now())
	d := rfc2136double.Start(t, rfc2136double.Options{Zones: []string{"example.test"}, Now: serverClock.Now})
	return fixture{d: d, clk: clk, prov: build(t, d, clk, edit, zones...)}
}

func build(t *testing.T, d *rfc2136double.Double, clk *clock.Fake, edit func(map[string]any), zones ...string) dnsprovider.Provider {
	t.Helper()
	if len(zones) == 0 {
		zones = []string{"example.test"}
	}
	env := dnsprovider.Env{Guard: &netguard.Guard{LoopbackForTests: true}, Now: clk.Now, Zones: zones}
	prov, err := rfc2136.Definition().New(vault.SecretString(credential(d, edit)), env)
	if err != nil {
		t.Fatal(err)
	}
	return prov
}

func kindOf(t *testing.T, err error) remote.Kind {
	t.Helper()
	e, ok := remote.As(err)
	if !ok {
		t.Fatalf("not a classified error: %v", err)
	}
	return e.Kind
}

func TestPresentAddsOneValueAndCleanUpRemovesOnlyThatValue(t *testing.T) {
	f := start(t, nil)
	ctx := context.Background()
	// Another tool's record at the same name.
	f.d.AddTXT(name, "somebody-elses-value")
	if err := f.prov.Present(ctx, name, "v1"); err != nil {
		t.Fatal(err)
	}
	if err := f.prov.Present(ctx, name, "v2"); err != nil {
		t.Fatal(err)
	}
	if got := f.d.TXT(name); !slices.Equal(got, []string{"somebody-elses-value", "v1", "v2"}) {
		t.Fatalf("served %v", got)
	}
	if err := f.prov.CleanUp(ctx, name, "v1"); err != nil {
		t.Fatal(err)
	}
	if got := f.d.TXT(name); !slices.Equal(got, []string{"somebody-elses-value", "v2"}) {
		t.Fatalf("after removing v1 the name serves %v: the other tool's record and v2 must stay", got)
	}
	// Removing what is not there is not an error and changes nothing.
	if err := f.prov.CleanUp(ctx, name, "v1"); err != nil {
		t.Fatalf("a second removal: %v", err)
	}
	if err := f.prov.CleanUp(ctx, name, "v2"); err != nil {
		t.Fatal(err)
	}
	if got := f.d.TXT(name); !slices.Equal(got, []string{"somebody-elses-value"}) {
		t.Fatalf("served %v", got)
	}
}

func TestNotAuthNeedsProofOfTheExactUpdateZone(t *testing.T) {
	for _, tc := range []struct {
		name, zone            string
		signed, authoritative bool
		want                  string
	}{
		{"denied by policy", "example.test.", true, true, cause.DNSUpdateRefused},
		{"parent zone", "test.", true, true, cause.DNSNotAuthoritative},
		{"unsigned", "example.test.", false, true, cause.DNSNotAuthoritative},
		{"cached", "example.test.", true, false, cause.DNSNotAuthoritative},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := start(t, nil)
			f.d.SetFaults(rfc2136double.Faults{Rcode: dns.RcodeNotAuth, ChangeSignedQueryReply: func(m *dns.Msg) bool {
				if m.Question[0].Qtype == dns.TypeSOA {
					m.Authoritative = tc.authoritative
					m.Rcode = dns.RcodeSuccess
					m.Answer = []dns.RR{&dns.SOA{Hdr: dns.RR_Header{Name: tc.zone, Rrtype: dns.TypeSOA, Class: dns.ClassINET}, Ns: "ns.example.test.", Mbox: "hostmaster.example.test."}}
					return tc.signed
				}
				return true
			}})
			err := f.prov.Present(t.Context(), name, "missing")
			if cause.Of(err).Code != tc.want || kindOf(t, err) != remote.Terminal {
				t.Fatalf("publication: %v / %s, want %s", err, cause.Of(err).Code, tc.want)
			}
			err = f.prov.CleanUp(t.Context(), name, "missing")
			if tc.want == cause.DNSUpdateRefused {
				if err != nil {
					t.Fatalf("confirmed absent: %v", err)
				}
			} else if cause.Of(err).Code != cause.DNSNotAuthoritative {
				t.Errorf("unconfirmed zone: %v", err)
			}
		})
	}
}

func TestRefusedRemovalNeedsProofOfAbsence(t *testing.T) {
	for _, tc := range []struct {
		name     string
		existing []string
		change   func(*dns.Msg) bool
		absent   bool
	}{
		{name: "missing owner", absent: true},
		{name: "foreign TXT", existing: []string{"other"}, absent: true},
		{name: "still present", existing: []string{"other", "our-value"}},
		{name: "split value", existing: []string{"our-value"}, change: func(m *dns.Msg) bool { m.Answer[0].(*dns.TXT).Txt = []string{"our-", "value"}; return true }},
		{name: "different class", existing: []string{"other"}, change: func(m *dns.Msg) bool { m.Answer[0].Header().Class = dns.ClassCHAOS; return true }},
		{name: "alias", existing: []string{"other"}, change: func(m *dns.Msg) bool {
			m.Answer[0] = &dns.CNAME{Hdr: dns.RR_Header{Name: name, Class: dns.ClassINET, Rrtype: dns.TypeCNAME}, Target: "other.example.test."}
			return true
		}},
		{name: "unsigned", change: func(*dns.Msg) bool { return false }},
		{name: "non-authoritative", change: func(m *dns.Msg) bool { m.Authoritative = false; return true }},
		{name: "truncated", change: func(m *dns.Msg) bool { m.Truncated = true; return true }},
		{name: "unrelated reply", change: func(m *dns.Msg) bool { m.Id++; return true }},
		{name: "different question", change: func(m *dns.Msg) bool { m.Question[0].Name = "unrelated.example.test."; return true }},
		{name: "read failed", change: func(m *dns.Msg) bool { m.Rcode = dns.RcodeServerFailure; return true }},
		{name: "different owner", existing: []string{"our-value"}, change: func(m *dns.Msg) bool { m.Answer[0].Header().Name = "other.example.test."; return true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := start(t, nil)
			for _, value := range tc.existing {
				f.d.AddTXT(name, value)
			}
			f.d.SetFaults(rfc2136double.Faults{Rcode: dns.RcodeRefused, ChangeSignedQueryReply: tc.change})
			err := f.prov.CleanUp(t.Context(), name, "our-value")
			if tc.absent {
				if err != nil {
					t.Fatalf("confirmed absent: %v", err)
				}
			} else if err == nil || cause.Of(err).Code != cause.DNSUpdateRefused {
				t.Fatalf("the refusal must remain visible: %v", err)
			}
			if !slices.Equal(f.d.TXT(name), tc.existing) || f.d.Updates() != 1 {
				t.Fatal("refusal changed the records or repeated the write")
			}
		})
	}
}

func TestPresentSendsNothingWhenTheValueIsServed(t *testing.T) {
	f := start(t, nil)
	ctx := context.Background()
	if err := f.prov.Present(ctx, name, "v1"); err != nil {
		t.Fatal(err)
	}
	updates := f.d.Updates()
	if err := f.prov.Present(ctx, name, "v1"); err != nil {
		t.Fatal(err)
	}
	if f.d.Updates() != updates {
		t.Errorf("Present sent %d more updates for a value that was served", f.d.Updates()-updates)
	}
}

func TestTheProviderNamesTheServerItself(t *testing.T) {
	f := start(t, nil)
	ns := f.prov.(dnsprovider.Authoritative).Nameservers()
	if len(ns) != 1 || ns[0].Address != f.d.Addr {
		t.Errorf("name servers %+v", ns)
	}
	if h := f.prov.Hosts(); len(h) != 1 || h[0] != f.d.Addr {
		t.Errorf("hosts %v", h)
	}
	if f.prov.PropagationDelay() != 0 {
		t.Errorf("a primary that serves what it takes needs no delay")
	}
}

func TestZoneOverrideAddressesTheServersZone(t *testing.T) {
	// The profile lists lab.example.test; the server hosts example.test.
	f := start(t, func(m map[string]any) { m["zone_overrides"] = map[string]string{"lab.example.test": "example.test"} }, "lab.example.test")
	n := "_acme-challenge.a.lab.example.test."
	if err := f.prov.Present(context.Background(), n, "v1"); err != nil {
		t.Fatal(err)
	}
	if got := f.d.TXT(n); !slices.Equal(got, []string{"v1"}) {
		t.Errorf("served %v", got)
	}
	// Without it the update is addressed to lab.example.test, which the server
	// does not host.
	g := start(t, nil, "lab.example.test")
	err := g.prov.Present(context.Background(), n, "v1")
	if cause.Of(err).Code != cause.DNSNotAuthoritative || kindOf(t, err) != remote.Terminal {
		t.Errorf("without the override: %v (%s)", err, cause.Of(err).Code)
	}
	// The override can also be given as the text of an object.
	h := start(t, func(m map[string]any) { m["zone_overrides"] = `{"lab.example.test": "example.test"}` }, "lab.example.test")
	if err := h.prov.Present(context.Background(), n, "v1"); err != nil {
		t.Errorf("override as text: %v", err)
	}
}

func TestANameOutsideTheZonesIsRefusedWithoutAsking(t *testing.T) {
	f := start(t, nil)
	err := f.prov.Present(context.Background(), "_acme-challenge.a.other.test.", "v")
	if err == nil || kindOf(t, err) != remote.Terminal {
		t.Fatalf("%v", err)
	}
	if f.d.Queries() != 0 || f.d.Updates() != 0 {
		t.Errorf("the server was asked (%d questions, %d updates)", f.d.Queries(), f.d.Updates())
	}
}

func TestUpdateAnswersAreSeparateCauses(t *testing.T) {
	ctx := context.Background()
	t.Run("NOTAUTH: the server does not host the zone", func(t *testing.T) {
		f := start(t, nil)
		f.d.SetFaults(rfc2136double.Faults{Rcode: dns.RcodeNotAuth})
		err := f.prov.Present(ctx, name, "v")
		c := cause.Of(err)
		if c.Code != cause.DNSNotAuthoritative || kindOf(t, err) != remote.Terminal || c.Evidence["endpoint"] != f.d.Addr {
			t.Errorf("%v / %+v", err, c)
		}
		if s := cause.Sentence(c, false); !strings.Contains(s, "zone") || !strings.Contains(s, "override") {
			t.Errorf("sentence %q", s)
		}
	})
	t.Run("REFUSED: the update policy", func(t *testing.T) {
		f := start(t, nil)
		f.d.SetFaults(rfc2136double.Faults{Rcode: dns.RcodeRefused})
		err := f.prov.Present(ctx, name, "v")
		c := cause.Of(err)
		if c.Code != cause.DNSUpdateRefused || kindOf(t, err) != remote.Terminal {
			t.Errorf("%v / %+v", err, c)
		}
		if s := cause.Sentence(c, false); !strings.Contains(s, "update policy") || !strings.Contains(s, "TSIG") || !strings.Contains(s, "secret") {
			t.Errorf("sentence %q", s)
		}
	})
	t.Run("a key the server does not know", func(t *testing.T) {
		f := start(t, func(m map[string]any) { m["key_name"] = "other-key.test." })
		err := f.prov.Present(ctx, name, "v")
		c := cause.Of(err)
		if c.Code != cause.DNSKeyRejected || kindOf(t, err) != remote.Unauthorized || c.Evidence["reason"] != "BADKEY" {
			t.Errorf("%v / %+v", err, c)
		}
		if f.d.Records() != 0 {
			t.Errorf("the server applied an update it could not verify")
		}
	})
	t.Run("a wrong secret", func(t *testing.T) {
		wrong := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
		f := start(t, func(m map[string]any) { m["secret"] = wrong })
		err := f.prov.Present(ctx, name, "v")
		c := cause.Of(err)
		if c.Code != cause.DNSKeyRejected || kindOf(t, err) != remote.Unauthorized || c.Evidence["reason"] != "BADSIG" {
			t.Errorf("%v / %+v", err, c)
		}
		if strings.Contains(err.Error(), wrong) || strings.Contains(c.Evidence["keyName"].(string), wrong) {
			t.Errorf("the secret is in the error")
		}
		if s := cause.Sentence(c, false); !strings.Contains(s, "secret") || !strings.Contains(s, "algorithm") {
			t.Errorf("sentence %q", s)
		}
	})
	t.Run("a different algorithm than the server's", func(t *testing.T) {
		f := start(t, func(m map[string]any) { m["algorithm"] = "hmac-sha512" })
		err := f.prov.Present(ctx, name, "v")
		if cause.Of(err).Code != cause.DNSKeyRejected || kindOf(t, err) != remote.Unauthorized {
			t.Errorf("%v", err)
		}
	})
	t.Run("BADTIME: the clocks differ", func(t *testing.T) {
		f := start(t, nil)
		f.clk.Advance(2 * time.Hour) // this host's clock runs ahead; the server's does not
		err := f.prov.Present(ctx, name, "v")
		c := cause.Of(err)
		if c.Code != cause.DNSClockSkew || kindOf(t, err) != remote.Retryable {
			t.Errorf("%v / %+v", err, c)
		}
		if s := cause.Sentence(c, false); !strings.Contains(s, "clock") {
			t.Errorf("sentence %q", s)
		}
		if f.d.Records() != 0 {
			t.Errorf("an update outside the time window was applied")
		}
	})
	t.Run("a few seconds of skew are inside the window", func(t *testing.T) {
		f := start(t, nil)
		f.clk.Advance(60 * time.Second)
		if err := f.prov.Present(ctx, name, "v"); err != nil {
			t.Errorf("%v", err)
		}
	})
}

func TestALostAnswerIsReadBackBeforeAnythingIsRepeated(t *testing.T) {
	ctx := context.Background()
	t.Run("the update was applied and the answer lost", func(t *testing.T) {
		f := start(t, nil)
		f.d.SetFaults(rfc2136double.Faults{LoseAnswer: true})
		if err := f.prov.Present(ctx, name, "v1"); err != nil {
			t.Fatalf("the value is served, so the call has succeeded: %v", err)
		}
		if got := f.d.Adds(); len(got) != 1 {
			t.Errorf("adds %v: the update must have been sent once", got)
		}
	})
	t.Run("the update was lost on the way", func(t *testing.T) {
		f := start(t, nil)
		f.d.SetFaults(rfc2136double.Faults{DropBeforeApplying: true})
		err := f.prov.Present(ctx, name, "v1")
		if err == nil || kindOf(t, err) != remote.Unknown {
			t.Fatalf("the outcome is unknown and has to be said so: %v", err)
		}
		if f.d.Records() != 0 {
			t.Fatal("nothing should be served")
		}
		// The repeat reads first, sees nothing, and sends once.
		if err := f.prov.Present(ctx, name, "v1"); err != nil {
			t.Fatal(err)
		}
		if got := f.d.Adds(); len(got) != 1 {
			t.Errorf("adds %v", got)
		}
	})
	t.Run("a removal whose answer was lost", func(t *testing.T) {
		f := start(t, nil)
		if err := f.prov.Present(ctx, name, "v1"); err != nil {
			t.Fatal(err)
		}
		f.d.SetFaults(rfc2136double.Faults{LoseAnswer: true})
		if err := f.prov.CleanUp(ctx, name, "v1"); err != nil {
			t.Fatalf("the value is gone, so the call has succeeded: %v", err)
		}
		if len(f.d.TXT(name)) != 0 {
			t.Error("still served")
		}
	})
	t.Run("a removal that never arrived", func(t *testing.T) {
		f := start(t, nil)
		if err := f.prov.Present(ctx, name, "v1"); err != nil {
			t.Fatal(err)
		}
		f.d.SetFaults(rfc2136double.Faults{DropBeforeApplying: true})
		err := f.prov.CleanUp(ctx, name, "v1")
		if err == nil || kindOf(t, err) != remote.Unknown {
			t.Fatalf("%v", err)
		}
	})
	t.Run("SERVFAIL leaves the outcome unknown and is read back", func(t *testing.T) {
		f := start(t, nil)
		f.d.SetFaults(rfc2136double.Faults{Rcode: dns.RcodeServerFailure})
		err := f.prov.Present(ctx, name, "v1")
		if err == nil || kindOf(t, err) != remote.Unknown {
			t.Fatalf("%v", err)
		}
	})
}

func TestAServerThatCannotBeReachedHasSeenNothing(t *testing.T) {
	f := start(t, nil)
	// A provider for an address nobody listens on.
	prov := build(t, f.d, f.clk, func(m map[string]any) { m["server"] = "127.0.0.1:1" })
	err := prov.Present(context.Background(), name, "v")
	if err == nil || kindOf(t, err) != remote.Retryable {
		t.Errorf("%v", err)
	}
	err = prov.CleanUp(context.Background(), name, "v")
	if err == nil || kindOf(t, err) != remote.Retryable {
		t.Errorf("a removal that could not connect has not been sent: %v", err)
	}
}

func TestTheGuardDecidesWhichServersAreReached(t *testing.T) {
	d := rfc2136double.Start(t, rfc2136double.Options{Zones: []string{"example.test"}})
	clk := clock.NewFake(clock.Real().Now())
	// A production policy: loopback is not allowed and the test seam is off.
	env := dnsprovider.Env{Guard: &netguard.Guard{}, Policy: netguard.Policy{PublicOnly: true}, Now: clk.Now, Zones: []string{"example.test"}}
	prov, err := rfc2136.Definition().New(vault.SecretString(credential(d, nil)), env)
	if err != nil {
		t.Fatal(err)
	}
	err = prov.Present(context.Background(), name, "v")
	if err == nil || kindOf(t, err) != remote.Terminal {
		t.Errorf("%v", err)
	}
	if d.Queries() != 0 || d.Updates() != 0 {
		t.Errorf("the guard let a connection through")
	}
}

func TestCredentialIsChecked(t *testing.T) {
	d := rfc2136double.Start(t, rfc2136double.Options{Zones: []string{"example.test"}})
	env := dnsprovider.Env{Guard: &netguard.Guard{LoopbackForTests: true}, Now: clock.Real().Now, Zones: []string{"example.test"}}
	def := rfc2136.Definition()
	for what, edit := range map[string]func(map[string]any){
		"no server":              func(m map[string]any) { delete(m, "server") },
		"no key name":            func(m map[string]any) { delete(m, "key_name") },
		"md5":                    func(m map[string]any) { m["algorithm"] = "hmac-md5" },
		"sha1":                   func(m map[string]any) { m["algorithm"] = "hmac-sha1" },
		"no algorithm":           func(m map[string]any) { delete(m, "algorithm") },
		"secret not base64":      func(m map[string]any) { m["secret"] = "not base64 !!" },
		"no secret":              func(m map[string]any) { delete(m, "secret") },
		"override of a stranger": func(m map[string]any) { m["zone_overrides"] = map[string]string{"elsewhere.test": "example.test"} },
		"override not an object": func(m map[string]any) { m["zone_overrides"] = "nonsense" },
	} {
		_, err := def.New(vault.SecretString(credential(d, edit)), env)
		if err == nil {
			t.Errorf("%s: accepted", what)
			continue
		}
		if strings.Contains(err.Error(), d.Secret) {
			t.Errorf("%s: the secret is in the error", what)
		}
	}
	for _, alg := range []string{"hmac-sha256", "hmac-sha384", "hmac-sha512", "HMAC-SHA256"} {
		if _, err := def.New(vault.SecretString(credential(d, func(m map[string]any) { m["algorithm"] = alg })), env); err != nil {
			t.Errorf("%s: %v", alg, err)
		}
	}
	// A server without a port means 53.
	p, err := def.New(vault.SecretString(credential(d, func(m map[string]any) { m["server"] = "ns1.example.test" })), env)
	if err != nil || p.Hosts()[0] != "ns1.example.test:53" {
		t.Errorf("%v %v", p, err)
	}
	// The form fields the console draws.
	secret := 0
	for _, f := range def.Fields {
		if f.Secret {
			secret++
			if f.Name != "secret" {
				t.Errorf("secret field %s", f.Name)
			}
		}
	}
	if secret != 1 {
		t.Errorf("%d secret fields", secret)
	}
	if err := def.CheckFields(vault.SecretString(credential(d, nil))); err != nil {
		t.Errorf("fields: %v", err)
	}
}

func TestEachAlgorithmWorksAgainstTheServer(t *testing.T) {
	for _, alg := range []string{"hmac-sha256", "hmac-sha384", "hmac-sha512"} {
		clk := clock.NewFake(clock.Real().Now())
		d := rfc2136double.Start(t, rfc2136double.Options{Zones: []string{"example.test"}, Algorithm: alg, Now: clk.Now})
		prov := build(t, d, clk, nil)
		if err := prov.Present(context.Background(), name, "v"); err != nil {
			t.Errorf("%s: %v", alg, err)
		}
		if got := d.TXT(name); !slices.Equal(got, []string{"v"}) {
			t.Errorf("%s: served %v", alg, got)
		}
	}
}
