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
