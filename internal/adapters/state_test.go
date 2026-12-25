package adapters

import (
	"strings"
	"testing"
)

func TestStateSelectionMatcherIsOptIn(t *testing.T) {
	state := State{Bindings: map[string][]string{"binding": {"files"}}}
	if !state.Selects("binding", "files") || state.Selects("binding", "files#snapshot") {
		t.Fatal("default selection comparison is not literal")
	}
	state.MatchSelection = func(observed, expected string) bool {
		value, _, _ := strings.Cut(expected, "#")
		return observed == value
	}
	if !state.Selects("binding", "files#snapshot") || state.Selects("wrong-binding", "files#snapshot") || state.Selects("binding", "different#snapshot") {
		t.Fatal("opt-in selection comparison did not honor the binding and selection")
	}
}

func TestAPlaceOnLoopbackIsReadBackOnly(t *testing.T) {
	m := Manifest{BindingKinds: []BindingKind{{Kind: "site", AddressParam: "ip"}, {Kind: "file"}, {Kind: "policy", ReadBackOnly: true}}}
	for _, c := range []struct {
		kind, ip string
		want     bool
	}{{"site", "127.0.0.1", true}, {"site", "127.8.0.1", true}, {"site", "::1", true}, {"site", "[::1]", true}, {"site", "::ffff:127.0.0.1", true},
		{"site", "*", false}, {"site", "0.0.0.0", false}, {"site", "192.0.2.1", false}, {"site", "", false}, {"file", "127.0.0.1", false}, {"policy", "", true}} {
		if k, ok := m.KindAt(c.kind, map[string]string{"ip": c.ip}); !ok || k.ReadBackOnly != c.want {
			t.Errorf("%s at %q: %v", c.kind, c.ip, k.ReadBackOnly)
		}
	}
}
