package workerchan

import (
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func testRoots(t *testing.T) (*AgentRoots, *internalca.CA, *clock.Fake) {
	t.Helper()
	platform, index := splitAgentIndex(t)
	ca, _, err := index.ca.Ensure(t.Context(), "fixture")
	if err != nil {
		t.Fatal(err)
	}
	clk, ok := platform.Clock.(*clock.Fake)
	if !ok {
		t.Fatal("the test needs a clock it can move")
	}
	return &AgentRoots{DB: platform.DB, CA: index.ca, Clock: clk}, ca, clk
}

func rootName(t *testing.T, r *AgentRoots, ca *internalca.CA, tenant string) string {
	t.Helper()
	row, err := store.GetTenant(t.Context(), r.DB.SQL(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	root, err := ca.AgentRoot(row)
	if err != nil {
		t.Fatal(err)
	}
	return root.Name
}

func TestAgentRootsPublished(t *testing.T) {
	ctx := t.Context()
	r, ca, _ := testRoots(t)
	alpha, beta := rootName(t, r, ca, "alpha"), rootName(t, r, ca, "beta")
	if r.Certificate(beta) != nil || (*AgentRoots)(nil).Tenant("x") != "" {
		t.Fatal("an answer before anything was published")
	}
	check := func(name, want string) {
		t.Helper()
		if err := r.Refresh(ctx); err != nil {
			t.Fatal(err)
		}
		leaf := r.Certificate(name)
		if got := r.Tenant(name); got != want || (leaf != nil) != (want != "") {
			t.Errorf("tenant %q, certificate %t, want %q", got, leaf != nil, want)
		}
		if leaf != nil && leaf.Leaf.VerifyHostname(name) != nil {
			t.Errorf("certificate for %v", leaf.Leaf.DNSNames)
		}
	}
	check(alpha, "alpha")
	check(beta, "beta")
	for _, name := range []string{"", "console.example.test", "A" + beta[1:], "x." + beta, "agents.vernimp.invalid"} {
		if r.Certificate(name) != nil || r.Tenant(name) != "" {
			t.Errorf("%q is answered", name)
		}
	}
	change := func(q string) {
		t.Helper()
		if _, err := r.DB.SQL().ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	change(`UPDATE tenants SET state='suspended' WHERE id='beta'`)
	check(beta, "beta")
	change(`UPDATE tenants SET state='deleted',name=NULL WHERE id='beta'`)
	check(beta, "")
	check(alpha, "alpha")
}

// A tenant whose root is not valid now, here one from the future after the
// clock was set back, must not take the others down.
func TestAgentRootsHoldUpNoOther(t *testing.T) {
	r, ca, _ := testRoots(t)
	alpha, beta := rootName(t, r, ca, "alpha"), rootName(t, r, ca, "beta")
	if _, err := r.DB.SQL().ExecContext(t.Context(), `UPDATE tenants SET created_ms=created_ms+86400000,state_ms=state_ms+86400000 WHERE id='alpha'`); err != nil {
		t.Fatal(err)
	}
	if err := r.Refresh(t.Context()); err == nil {
		t.Error("no error for a root that is not valid yet")
	}
	if r.Tenant(alpha) != "" || r.Tenant(beta) != "beta" {
		t.Errorf("answered: alpha %q, beta %q", r.Tenant(alpha), r.Tenant(beta))
	}
}

func TestAgentRootsRenewServerCertificates(t *testing.T) {
	ctx := t.Context()
	r, ca, clk := testRoots(t)
	name := rootName(t, r, ca, "beta")
	refresh := func() string {
		t.Helper()
		if err := r.Refresh(ctx); err != nil {
			t.Fatal(err)
		}
		leaf := r.Certificate(name).Leaf
		if now := clk.Now(); now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
			t.Fatalf("not valid now: %s to %s", leaf.NotBefore, leaf.NotAfter)
		}
		return leaf.SerialNumber.String()
	}
	first := refresh()
	clk.Advance(59 * 24 * time.Hour)
	if refresh() != first {
		t.Error("renewed too early")
	}
	clk.Advance(2 * 24 * time.Hour)
	second := refresh()
	if second == first {
		t.Error("not renewed 30 days before its end")
	}
	// A failure keeps what is published.
	if _, err := r.DB.SQL().ExecContext(ctx, `ALTER TABLE tenants RENAME TO gone`); err != nil {
		t.Fatal(err)
	}
	if r.Refresh(ctx) == nil {
		t.Fatal("no error without the table")
	}
	if r.Certificate(name).Leaf.SerialNumber.String() != second {
		t.Error("an error changed the published certificates")
	}
}

func TestTenantOfRoot(t *testing.T) {
	r, _, _ := testRoots(t)
	if err := r.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	alpha, beta := r.root("alpha"), r.root("beta")
	for ask, want := range map[string]string{alpha.Fingerprint(): "alpha", alpha.Fingerprint()[:16]: "alpha", beta.Fingerprint()[:16]: "beta",
		"": "", alpha.Fingerprint() + "0": "", alpha.Fingerprint()[1:17]: ""} {
		if got := r.TenantOf(ask); got != want {
			t.Errorf("%q: tenant %q, want %q", ask, got, want)
		}
	}
	// Two roots that start alike: nobody guesses.
	r.published.Store(&map[string]*agentRoot{"a": {tenant: "alpha", root: alpha}, "b": {tenant: "beta", root: alpha}})
	if got := r.TenantOf(alpha.Fingerprint()[:16]); got != "" {
		t.Errorf("an ambiguous root belongs to %q", got)
	}
}
