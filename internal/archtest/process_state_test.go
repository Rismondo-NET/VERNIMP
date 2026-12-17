package archtest

import (
	"strings"
	"testing"
)

func TestProcessState(t *testing.T) { clean(t, RuleProcessState) }

func TestProcessStateBrokenTree(t *testing.T) {
	for _, decl := range []string{"var cache map[string]string", "var once sync.Once", "var tenant = sync.OnceValue(load)", "var lock sync.Mutex", "var state struct{sync.RWMutex; items []string}", "var current *Cell", "var (x,y = build())", "var inferred = newCache()", "var currentID string", "var x = errors.New(value)", "var flags atomic.Uint32"} {
		src := []byte(`package app; import "errors"; ` + decl)
		if len(rules(t, checkGo("internal/app/app.go", src), RuleProcessState)) != 1 {
			t.Error(decl)
		}
	}
	for _, decl := range []string{`var sentinel=errors.New("static")`, `var _ Interface=(*Adapter)(nil)`, `func f(){var cache sync.Map}`, `var pattern = regexp.MustCompile("literal")`} {
		src := []byte(`package app; import ("errors"; "regexp"); ` + decl)
		if got := rules(t, checkGo("internal/app/app.go", src), RuleProcessState); len(got) != 0 {
			t.Error(decl, got)
		}
	}
	for _, path := range []string{"internal/engine/engine_test.go", "internal/testutil/fixture.go"} {
		if got := rules(t, checkGo(path, []byte("package p; var state sync.Map")), RuleProcessState); len(got) != 0 {
			t.Error(path)
		}
	}
	if reviewedState("internal/engine/other.go", "DefaultPolicy") || reviewedState("internal/engine/engine.go", strings.ToLower("DefaultPolicy")) {
		t.Fatal("exception not scoped")
	}
}
