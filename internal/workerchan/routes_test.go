package workerchan

import (
	"errors"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func splitAgentIndex(t *testing.T) (*Channel, *AgentIndex) {
	t.Helper()
	platform, _, _ := newTestChannel(t)
	ctx := t.Context()
	version, err := store.LatestSchemaVersion()
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"alpha", "beta"} {
		if err := store.CreateTenant(ctx, platform.DB.SQL(), store.Tenant{ID: id, Name: id, Default: id == "alpha", SchemaVersion: version, Created: platform.Clock.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	ca := &internalca.Authority{DB: platform.DB, Clock: platform.Clock, Keys: platform.Keys, Audit: platform.Audit, Hosts: []string{"console.example.test"}}
	index, err := NewAgentIndex(ctx, ca)
	if err != nil {
		t.Fatal(err)
	}
	return platform, index
}

func TestSplitAgentAuthenticateRequiresOwnRoute(t *testing.T) {
	ctx := t.Context()
	platform, index := splitAgentIndex(t)
	cell, _, _ := newTestChannel(t)
	cell.CA = index.ca
	ca, _, err := cell.CA.Ensure(ctx, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	private, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.NewCSR(private, []string{"fixture-worker.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	const host = "wrk_1111111111111111"
	const address = "192.0.2.41"
	cert, err := ca.IssueWorker(host, csr, cell.Clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	_, err = cell.DB.SQL().ExecContext(ctx, `INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr,serial,expires_ms)
		VALUES(?,'fixture-worker.example.test',?,'lab',?,'active',?,?,?,?)`, host, address, spki(cert.RawSubjectPublicKeyInfo), store.Ms(cell.Clock.Now()), csr, cert.SerialNumber.Text(16), store.Ms(cert.NotAfter))
	if err != nil {
		t.Fatal(err)
	}
	if err := index.Bind(ctx, cell, "beta", func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	if _, err := cell.Authenticate(ctx, cert, address); err != nil {
		t.Fatalf("valid routed peer: %v", err)
	}
	// Call the cell directly: an edge refusal must not mask a missing check here.
	if err := store.DeleteTenantRoute(ctx, platform.DB.SQL(), "beta", "agent_host", key("agent_host", host).digest); err != nil {
		t.Fatal(err)
	}
	if _, err := cell.Authenticate(ctx, cert, address); !errors.Is(err, ErrAuth) {
		t.Fatalf("peer without a route: got %v, want ErrAuth", err)
	}
}

func TestSplitAgentBindPreservesConflictingOwner(t *testing.T) {
	ctx := t.Context()
	platform, index := splitAgentIndex(t)
	// Independent fixtures intentionally have the same synthetic host ID.
	alpha, _, p := newTestChannel(t)
	beta, _, _ := newTestChannel(t)
	available := func() bool { return true }
	if err := index.Bind(ctx, alpha, "alpha", available); err != nil {
		t.Fatal(err)
	}
	if err := index.Bind(ctx, beta, "beta", available); !errors.Is(err, ErrUnavailable) {
		t.Errorf("conflicting bind: got %v, want ErrUnavailable", err)
	}
	owner, err := store.LookupTenantRoute(ctx, platform.DB.SQL(), "agent_host", key("agent_host", p.id).digest)
	if err != nil || owner != "alpha" {
		t.Fatalf("original owner not preserved: got %q, %v", owner, err)
	}
}

func TestSplitAgentPlatformHaltVeto(t *testing.T) {
	ctx := t.Context()
	platform, index := splitAgentIndex(t)
	cell, _, original := newTestChannel(t)
	p := addProductionRolloutHost(t, cell, 42, original)
	target := AgentUpdateTarget{Version: "1.2.3", SHA256: installAgentFixture(t, cell)}
	if err := index.Bind(ctx, cell, "beta", func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	// Clear an actual cell halt while an independent platform halt remains.
	for _, c := range []*Channel{platform, cell} {
		if _, err := c.DB.SQL().ExecContext(ctx, `INSERT INTO production_agent_release_halts(version,sha256,host_id,update_id,halted_ms)
			VALUES(?,?,'wrk_fixture','update_fixture',?)`, target.Version, target.SHA256, store.Ms(c.Clock.Now())); err != nil {
			t.Fatal(err)
		}
	}
	if err := cell.ClearProductionAgentReleaseHalt(ctx, "fixture-admin", target); err != nil {
		t.Fatal(err)
	}
	if halted, err := productionAgentReleaseHalted(ctx, platform.DB.SQL(), target); err != nil || !halted {
		t.Fatalf("cell clear lost platform halt: %v", err)
	}
	if l := rolloutPoll(t, cell, p); l.ID != "" || l.Operation.AgentUpdate != nil {
		t.Error("automatic offer despite platform halt")
	}
	if _, err := queueApprovedAgentFixture(t, cell, "fixture-admin", p.id); !errors.Is(err, ErrAgentUpdateReleaseHalted) {
		t.Fatalf("approved queue under platform halt: got %v, want ErrAgentUpdateReleaseHalted", err)
	}
	if err := platform.ClearProductionAgentReleaseHalt(ctx, "fixture-admin", target); err != nil {
		t.Fatal(err)
	}
	if l := rolloutPoll(t, cell, p); l.Operation.AgentUpdate == nil || l.Operation.AgentUpdate.SHA256 != target.SHA256 {
		t.Fatal("expected the same release after the platform lifted its halt")
	}
}
