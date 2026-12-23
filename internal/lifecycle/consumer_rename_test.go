package lifecycle

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func init() {
	registerActionRoles(map[string]authz.Action{"RenameConsumer": authz.Manage})
}

type consoleTestAdapter struct{ adapters.Adapter }

func (consoleTestAdapter) Manifest() adapters.Manifest {
	return adapters.Manifest{Type: "console-test", Capabilities: adapters.Capabilities{InProcess: true}}
}

// named asserts the consumer's name and that nothing but its name changed.
func (r consumerRemoval) named(want string) store.Consumer {
	r.t.Helper()
	c, err := store.GetConsumer(r.t.Context(), r.db.SQL(), "cns")
	r.must(err)
	if c.Name != want {
		r.t.Fatalf("name %q, want %q", c.Name, want)
	}
	if c.ConnectionProfileID != "connection" || c.OwnerTeamID != "team" || c.Environment != store.EnvLab || c.Paused {
		r.t.Fatalf("the rename changed more than the name: %+v", c)
	}
	return c
}

// Renaming is a global administrator's decision: neither a lower role nor a
// manage grant of the owning team is enough.
func TestRenameConsumerNeedsTheGlobalAdministratorRole(t *testing.T) {
	t.Parallel()
	r := newConsumerRemoval(t)
	for _, who := range []Acting{
		r.as(authz.Viewer), r.as(authz.Operator),
		r.as(authz.Scoped, store.TeamGrant{TeamID: "team", Access: authz.TeamManage}),
	} {
		if err := who.RenameConsumer(t.Context(), "cns", "mistake", "dc01"); !errors.Is(err, authz.ErrRole) {
			t.Fatalf("%s: %v, want a refusal for the role", who.who.Role, err)
		}
	}
	r.named("mistake")
	if got := r.audited("consumer.renamed"); len(got) != 0 {
		t.Fatalf("a refused rename was audited: %v", got)
	}
}

// The label changes and everything attached to the consumer stays: the
// binding, its alert and the id that approvals and history name.
func TestRenameConsumerKeepsEverythingAttached(t *testing.T) {
	t.Parallel()
	r := newConsumerRemoval(t)
	ctx := t.Context()
	q := r.db.SQL()
	r.must(store.CreateCAProfile(ctx, q, store.CAProfile{ID: "ca", Name: "ca", Environment: store.EnvLab, Created: r.clk.Now()}))
	r.must(store.CreateCertificate(ctx, q, store.Certificate{ID: "cert", Name: "cert", CAProfileID: "ca", Names: []string{"device.test"},
		KeyPolicy: "ecdsa-p256", Environment: store.EnvLab, Created: r.clk.Now()}))
	_, err := q.ExecContext(ctx, `INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,created_ms) VALUES('b1','cns','connection','cert','service',0)`)
	r.must(err)
	_, err = q.ExecContext(ctx, `INSERT INTO approvals(id,kind,state,action,objects,created_by,created_ms,expires_ms)
		VALUES('apr','standing','active','renew_deliver','[{"type":"consumer","id":"cns"}]','u',0,?)`, store.Ms(r.clk.Now().Add(time.Hour)))
	r.must(err)

	r.must(r.as(authz.Admin).RenameConsumer(ctx, "cns", "mistake", "DC01 LDAPS"))
	r.named("DC01 LDAPS")
	bindings, err := store.ListConsumerBindings(ctx, q, "cns")
	r.must(err)
	if len(bindings) != 1 || bindings[0].ID != "b1" {
		t.Fatalf("the binding did not stay with the consumer: %v", bindings)
	}
	use, err := store.GetConsumerUse(ctx, q, "cns", r.clk.Now())
	r.must(err)
	if use.LiveApprovals != 1 {
		t.Fatalf("the approval no longer names the consumer: %+v", use)
	}
	open, err := store.OpenObjectAlerts(ctx, q, "consumer", "cns")
	r.must(err)
	if len(open) != 1 {
		t.Fatalf("the rename touched the consumer's alerts: %v", open)
	}
	events := r.audited("consumer.renamed")
	if len(events) != 1 || events[0]["name"] != "DC01 LDAPS" || events[0]["previous_name"] != "mistake" || events[0]["ownerTeamId"] != "team" {
		t.Fatalf("audit: %v", events)
	}

	// The same name again changes and records nothing.
	r.must(r.as(authz.Admin).RenameConsumer(ctx, "cns", "DC01 LDAPS", "DC01 LDAPS"))
	if got := r.audited("consumer.renamed"); len(got) != 1 {
		t.Fatalf("a rename to the same name was recorded: %v", got)
	}
}

// What the administrator saw is checked: a rename made by someone else in the
// meantime is not overwritten, and a taken or badly formed name is refused.
func TestRenameConsumerRefusesStaleDuplicateAndBadNames(t *testing.T) {
	t.Parallel()
	r := newConsumerRemoval(t)
	ctx := t.Context()
	q := r.db.SQL()
	r.must(store.CreateConsumer(ctx, q, store.Consumer{ID: "cns2", Name: "taken", Adapter: "test", ConnectionProfileID: "connection",
		Environment: store.EnvLab, Created: r.clk.Now()}))
	admin := r.as(authz.Admin)

	err := admin.RenameConsumer(ctx, "cns", "an older name", "fresh")
	if !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), `renamed this consumer to "mistake"`) {
		t.Fatalf("stale: %v", err)
	}
	if err := admin.RenameConsumer(ctx, "cns", "mistake", "taken"); !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), `already named "taken"`) {
		t.Fatalf("duplicate: %v", err)
	}
	for _, bad := range []string{"", " leading space", "-dash", strings.Repeat("x", 65), "bad/slash"} {
		if err := admin.RenameConsumer(ctx, "cns", "mistake", bad); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%q: %v", bad, err)
		}
	}
	if err := admin.RenameConsumer(ctx, "gone", "x", "fresh"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
	r.named("mistake")
	if got := r.audited("consumer.renamed"); len(got) != 0 {
		t.Fatalf("a refused rename was audited: %v", got)
	}
}

// A consumer the console manages itself keeps its name.
func TestRenameConsumerRespectsAManagedTarget(t *testing.T) {
	t.Parallel()
	r := newConsumerRemoval(t)
	ctx := t.Context()
	r.s.Adapters = adapters.NewRegistry(consumerTestAdapter{}, consoleTestAdapter{})
	r.must(store.CreateConnectionProfile(ctx, r.db.SQL(), store.ConnectionProfile{ID: "console", Name: "console", Adapter: "console-test",
		Host: "console.test", Port: 443, Environment: store.EnvLab, Created: r.clk.Now()}))
	r.must(store.CreateConsumer(ctx, r.db.SQL(), store.Consumer{ID: "self", Name: "This console", Adapter: "console-test", ConnectionProfileID: "console",
		Environment: store.EnvLab, Created: r.clk.Now()}))
	err := r.as(authz.Admin).RenameConsumer(ctx, "self", "This console", "Renamed")
	if !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "console manages this consumer") {
		t.Fatalf("managed: %v", err)
	}
	c, err := store.GetConsumer(ctx, r.db.SQL(), "self")
	r.must(err)
	if c.Name != "This console" {
		t.Fatalf("renamed to %q", c.Name)
	}
}
