package e2e_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
)

// addressAnswers stands for the server's resolver. A name it does not hold
// fails with the words a resolver uses, its own address included.
type addressAnswers struct {
	names map[string][]string
	calls atomic.Int32
}

const addressResolverWords = "lookup nas.example.test on 10.53.53.53:53: no such host"

func (a *addressAnswers) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	a.calls.Add(1)
	answers, ok := a.names[host]
	if !ok {
		return nil, errors.New(addressResolverWords)
	}
	out := make([]netip.Addr, 0, len(answers))
	for _, s := range answers {
		out = append(out, netip.MustParseAddr(s))
	}
	return out, nil
}

// Reading the certificate of a new connection, saving it and moving it to
// another environment all refuse a management host the same way: a cause
// that names the rule, with the environment as its only evidence, and no
// address the name resolved to, no configured network and no resolver words
// anywhere in the answer. Nothing reaches the device, nothing is saved, and
// the certificate read never takes a credential. A listed host still works.
func TestConnectionAddressRefusalsNameTheRuleAndNothingElse(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true,
		labNetworks: []string{"10.250.43.0/24"}, stagingDevices: []string{}, productionDevices: []string{"127.0.0.1/32", "10.250.45.0/24"}})
	c := w.admin()
	answers := &addressAnswers{names: map[string][]string{
		"nas.example.test":       {"127.0.0.1"},
		"outside.example.test":   {"10.250.46.5"},
		"dual.example.test":      {"10.250.45.5", "fd00:250::5"},
		"linklocal.example.test": {"169.254.10.10"},
		"lab.example.test":       {"10.250.43.10"},
	}}
	w.app.Service.Guard.Resolver = answers

	secrets := []string{"10.250.", "fd00:250", "169.254", "10.53.53.53", "no such host", "127.0.0.1/32", "netguard"}
	clean := func(what string, out map[string]any) {
		t.Helper()
		data, _ := json.Marshal(out)
		for _, s := range secrets {
			if strings.Contains(string(data), s) {
				t.Errorf("%s: the answer shows %q: %s", what, s, data)
			}
		}
		if ev, _ := out["cause"].(map[string]any)["evidence"].(map[string]any); len(ev) != 1 || ev["environment"] == nil {
			t.Errorf("%s: evidence %v, want the environment only", what, ev)
		}
	}
	profiles := func() int {
		return len(objects(c.must(200, "GET", "/api/v1/connection-profiles", nil)["connectionProfiles"]))
	}
	beforeProfiles, beforeCalls := profiles(), w.dev.Calls("")
	inspect := func(environment, host string) map[string]any {
		return map[string]any{"adapter": fortios.Type, "environment": environment, "host": host, "port": w.dev.Port}
	}
	for _, tc := range []struct {
		environment, host string
		status            int
		code              string
	}{
		{"production", "missing.example.test", 400, cause.DeviceNameUnresolved},
		{"staging", "nas.example.test", 403, cause.DeviceAddressesNotConfigured},
		{"production", "outside.example.test", 403, cause.DeviceAddressOutsideEnvironment},
		{"production", "lab.example.test", 403, cause.DeviceAddressOutsideEnvironment},
		{"production", "dual.example.test", 403, cause.DeviceAddressPartlyOutside},
		{"production", "linklocal.example.test", 403, cause.DeviceAddressBlocked},
		{"production", "10.250.46.9", 403, cause.DeviceAddressOutsideEnvironment},
	} {
		out := c.must(tc.status, "POST", inspectCertificatePath, inspect(tc.environment, tc.host))
		w.expectCause(out["cause"], tc.code, "warning")
		clean("read "+tc.host, out)

		// Saving the same destination, credential and all, is refused for
		// the same reason before anything is stored.
		saved := c.must(tc.status, "POST", "/api/v1/connection-profiles", map[string]any{
			"name": "refused nas", "adapter": fortios.Type, "environment": tc.environment, "host": tc.host,
			"port": w.dev.Port, "pins": []string{w.dev.FactoryPin()}, "token": w.dev.Token,
		})
		w.expectCause(saved["cause"], tc.code, "warning")
		clean("save "+tc.host, saved)
		if data, _ := json.Marshal(saved); strings.Contains(string(data), w.dev.Token) {
			t.Errorf("save %s: the refusal repeats the credential", tc.host)
		}
	}
	if got := profiles(); got != beforeProfiles {
		t.Fatalf("a refused destination was saved: %d profiles before, %d after", beforeProfiles, got)
	}
	if got := w.dev.Calls(""); got != beforeCalls {
		t.Fatalf("a refused destination reached the device: %d requests", got-beforeCalls)
	}

	// The read refuses a credential before it resolves anything: no token
	// can be part of the check, whatever the destination.
	before := answers.calls.Load()
	withToken := inspect("production", "nas.example.test")
	withToken["token"] = w.dev.Token
	out := c.must(400, "POST", inspectCertificatePath, withToken)
	if _, ok := out["cause"]; ok || answers.calls.Load() != before {
		t.Fatalf("a read with a credential was looked at: %v, %d lookups", out, answers.calls.Load()-before)
	}

	// The audit trail records which rule refused, not the addresses.
	var refusedRead bool
	rows, err := w.app.Audit.Rows(w.ctx, 0, 10000)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.Action == "connection_certificate.read.outcome" && row.Detail["cause"] == cause.DeviceAddressPartlyOutside {
			refusedRead = true
			data, _ := json.Marshal(row.Detail)
			for _, s := range secrets {
				if strings.Contains(string(data), s) {
					t.Errorf("the audit detail shows %q: %s", s, data)
				}
			}
		}
	}
	if !refusedRead {
		t.Error("the audit trail does not say which rule refused the read")
	}

	// A listed name is read: the handshake goes to the address that was
	// checked, and the leaf is the device's.
	read := c.must(200, "POST", inspectCertificatePath, inspect("production", "nas.example.test"))
	if read["fingerprint"] != w.dev.FactoryFingerprint() || read["spki"] != w.dev.FactoryPin() {
		t.Fatalf("the listed device was not read: %v", read)
	}
	if got := w.dev.Calls(""); got != beforeCalls {
		t.Fatalf("reading the certificate sent %d HTTP requests to the device", got-beforeCalls)
	}

	// Moving a saved lab connection to production is refused with the same
	// cause, and the connection stays where it was.
	lab := id(w, c.must(201, "POST", "/api/v1/connection-profiles", map[string]any{
		"name": "lab nas", "adapter": fortios.Type, "environment": "lab", "host": "lab.example.test",
		"port": 443, "pins": []string{w.dev.FactoryPin()}, "token": w.dev.Token,
	}))
	moved := c.must(403, "PATCH", "/api/v1/connection-profiles/"+lab, map[string]any{"environment": "production"})
	w.expectCause(moved["cause"], cause.DeviceAddressOutsideEnvironment, "warning")
	clean("move", moved)
	for _, p := range objects(c.must(200, "GET", "/api/v1/connection-profiles", nil)["connectionProfiles"]) {
		if p["id"] == lab && p["environment"] != "lab" {
			t.Fatalf("the refused move changed the environment: %v", p["environment"])
		}
	}
}
