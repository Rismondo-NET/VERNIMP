package authz

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// deviceAnswers stands for the resolver of the server. A name it does not hold
// fails with the words a real resolver uses, including the resolver's own
// address, so that the test can prove neither reaches the refusal.
type deviceAnswers map[string][]string

const resolverWords = "lookup nas.example.test on 10.53.53.53:53: no such host"

func (d deviceAnswers) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	answers, ok := d[host]
	if !ok {
		return nil, errors.New(resolverWords)
	}
	out := make([]netip.Addr, 0, len(answers))
	for _, a := range answers {
		out = append(out, netip.MustParseAddr(a))
	}
	return out, nil
}

// A refused management host says which rule refused it, as a stable cause
// with the environment as its only evidence. It never carries an address the
// name resolved to, the configured lists or what the resolver said.
func TestDeviceRefusalNamesTheRuleWithoutTheAddresses(t *testing.T) {
	parse := func(e ...string) netguard.AddressList {
		l, err := netguard.ParseAddressList(e)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	env := Environments{
		LabDevices:        parse("127.0.0.0/8", "10.10.0.0/24", "198.51.100.0/24", "169.254.0.0/16"),
		ProductionDevices: parse("10.20.0.0/24"),
	}
	g := &netguard.Guard{Resolver: deviceAnswers{
		"nas.example.test":       {"10.20.0.5"},
		"outside.example.test":   {"10.30.0.5"},
		"dual.example.test":      {"10.20.0.6", "fd00:20::6"},
		"public.example.test":    {"198.51.100.7"},
		"self.example.test":      {"127.0.0.1"},
		"linklocal.example.test": {"169.254.10.10"},
		"labnas.example.test":    {"10.10.0.8"},
	}}
	secret := []string{"10.20.0", "10.30.0", "fd00", "198.51.100", "127.0.0", "169.254", "10.53.53.53", "no such host", "10.10.0", "netguard"}
	for _, tc := range []struct {
		environment, host string
		loopback          bool
		want              string
	}{
		{store.EnvProduction, "missing.example.test", false, cause.DeviceNameUnresolved},
		{store.EnvStaging, "nas.example.test", false, cause.DeviceAddressesNotConfigured},
		{store.EnvProduction, "outside.example.test", false, cause.DeviceAddressOutsideEnvironment},
		{store.EnvProduction, "labnas.example.test", false, cause.DeviceAddressOutsideEnvironment},
		{store.EnvProduction, "dual.example.test", false, cause.DeviceAddressPartlyOutside},
		{store.EnvLab, "public.example.test", false, cause.DeviceAddressNotPrivate},
		{store.EnvLab, "self.example.test", false, cause.DeviceAddressLoopback},
		{store.EnvProduction, "self.example.test", false, cause.DeviceAddressLoopback},
		{store.EnvLab, "linklocal.example.test", false, cause.DeviceAddressBlocked},
		{store.EnvProduction, "169.254.10.10", false, cause.DeviceAddressBlocked},
		{store.EnvProduction, "10.30.0.9", false, cause.DeviceAddressOutsideEnvironment},
	} {
		addrs, err := env.ResolveDevice(t.Context(), g, tc.environment, tc.host, tc.loopback)
		if addrs != nil || !errors.Is(err, ErrEnvironment) {
			t.Errorf("%s in %s: %v, %v; want a refusal", tc.host, tc.environment, addrs, err)
			continue
		}
		why := cause.Of(err)
		if why.Code != tc.want {
			t.Errorf("%s in %s: cause %q, want %q (%v)", tc.host, tc.environment, why.Code, tc.want, err)
		}
		if len(why.Evidence) != 1 || why.Evidence["environment"] != tc.environment {
			t.Errorf("%s: evidence %v, want the environment only", tc.host, why.Evidence)
		}
		words := err.Error() + " " + cause.Sentence(why, false)
		for _, s := range secret {
			if strings.Contains(words, s) {
				t.Errorf("%s in %s: the refusal %q shows %q", tc.host, tc.environment, words, s)
			}
		}
		if !strings.HasPrefix(err.Error(), ErrEnvironment.Error()+": ") {
			t.Errorf("%s: %q no longer reads as an environment refusal", tc.host, err)
		}
		if same := env.CheckDevice(t.Context(), g, tc.environment, tc.host, tc.loopback); cause.Of(same).Code != tc.want {
			t.Errorf("%s: saving would say %v, reading %v", tc.host, same, err)
		}
	}

	// Allowed: the addresses come back, and the loopback a lab connection
	// allows explicitly is allowed.
	for _, tc := range []struct {
		environment, host string
		loopback          bool
	}{
		{store.EnvProduction, "nas.example.test", false},
		{store.EnvProduction, "10.20.0.9", false},
		{store.EnvLab, "labnas.example.test", false},
		{store.EnvLab, "self.example.test", true},
	} {
		addrs, err := env.ResolveDevice(t.Context(), g, tc.environment, tc.host, tc.loopback)
		if err != nil || len(addrs) == 0 {
			t.Errorf("%s in %s: %v, %v; want it allowed", tc.host, tc.environment, addrs, err)
		}
	}
}

// A lab connection on this same computer needs two things: Allow a loopback
// address on the connection, and the loopback network in lab_networks. With the
// box ticked but the network missing, the refusal is about the list, so that
// the missing network is visible and not hidden behind the loopback rule.
func TestLabLoopbackNeedsTheBoxAndTheNetwork(t *testing.T) {
	parse := func(e ...string) netguard.AddressList {
		l, err := netguard.ParseAddressList(e)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	g := &netguard.Guard{Resolver: deviceAnswers{"self.example.test": {"127.0.0.1"}}}
	for _, tc := range []struct {
		name     string
		lab      netguard.AddressList
		loopback bool
		want     string
	}{
		{"listed, box off", parse("127.0.0.0/8"), false, cause.DeviceAddressLoopback},
		{"not listed, box off", parse("10.10.0.0/24"), false, cause.DeviceAddressLoopback},
		{"not listed, box on", parse("10.10.0.0/24"), true, cause.DeviceAddressOutsideEnvironment},
		{"no lab list, box on", netguard.AddressList{}, true, cause.DeviceAddressesNotConfigured},
		{"listed, box on", parse("127.0.0.0/8"), true, ""},
	} {
		env := Environments{LabDevices: tc.lab}
		_, err := env.ResolveDevice(t.Context(), g, store.EnvLab, "self.example.test", tc.loopback)
		if got := cause.Of(err).Code; got != tc.want || (tc.want == "") != (err == nil) {
			t.Errorf("%s: %q (%v), want %q", tc.name, got, err, tc.want)
		}
	}
}

// Every cause a refusal can carry has its own plain sentence for every
// environment, and says that nothing was sent to the device.
func TestDeviceRefusalSentences(t *testing.T) {
	seen := map[string]string{}
	for _, code := range cause.DeviceAddressCodes {
		for _, environment := range []string{store.EnvLab, store.EnvStaging, store.EnvProduction, ""} {
			s := cause.Sentence(cause.Cause{Code: code, Evidence: map[string]any{"environment": environment}}, false)
			if !strings.Contains(strings.ToLower(s), "nothing was sent to the device.") || strings.Contains(s, "  ") {
				t.Errorf("%s/%s: %q", code, environment, s)
			}
			if environment == store.EnvStaging {
				if other, dup := seen[s]; dup {
					t.Errorf("%s and %s share %q", code, other, s)
				}
				seen[s] = code
			}
		}
	}
}
