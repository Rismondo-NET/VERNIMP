package lifecycle

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

func init() {
	registerActionRoles(map[string]authz.Action{"RemoveConsumer": authz.Manage, "ArchiveConsumer": authz.Manage, "ConsumerRemoval": authz.Manage})
}

type consumerTestAdapter struct{ adapters.Adapter }

func (consumerTestAdapter) Manifest() adapters.Manifest { return adapters.Manifest{Type: "test"} }

type consumerRemoval struct {
	t   *testing.T
	s   *Service
	db  *store.DB
	clk *clock.Fake
}

func newConsumerRemoval(t *testing.T) consumerRemoval {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "consumers.db")
	dbfixture.Seed(t, dbPath)
	db, err := store.Open(t.Context(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	clk := clock.NewFake(time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC))
	r := consumerRemoval{t: t, s: &Service{DB: db, Adapters: adapters.NewRegistry(consumerTestAdapter{}), Clock: clk, Audit: audit.New(db, clk)}, db: db, clk: clk}
	r.must(store.CreateConnectionProfile(t.Context(), db.SQL(), store.ConnectionProfile{ID: "connection", Name: "device", Adapter: "test",
		Host: "lab.test", Port: 443, Environment: store.EnvLab, Created: clk.Now()}))
	r.must(store.CreateTeam(t.Context(), db.SQL(), store.Team{ID: "team", Name: "team"}))
	r.must(store.CreateConsumer(t.Context(), db.SQL(), store.Consumer{ID: "cns", Name: "mistake", Adapter: "test", ConnectionProfileID: "connection",
		Environment: store.EnvLab, OwnerTeamID: "team", Created: clk.Now()}))
	r.must(r.s.Audit.RaiseAlert(t.Context(), db.SQL(), "consumer", "cns", "test_condition", "still open"))
	return r
}

func (r consumerRemoval) must(err error) {
	r.t.Helper()
	if err != nil {
		r.t.Fatal(err)
	}
}

func (r consumerRemoval) as(role authz.Role, teams ...store.TeamGrant) Acting {
	return r.s.As(Actor{ID: "usr_" + string(role), Role: role, Teams: teams})
}

func (r consumerRemoval) audited(action string) []map[string]any {
	r.t.Helper()
	rows, err := r.db.SQL().QueryContext(r.t.Context(), `SELECT detail FROM audit_log WHERE action=? AND object_id='cns' ORDER BY seq`, action)
	r.must(err)
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var raw string
		r.must(rows.Scan(&raw))
		var detail map[string]any
		r.must(json.Unmarshal([]byte(raw), &detail))
		out = append(out, detail)
	}
	r.must(rows.Err())
	return out
}

// unchanged asserts that a refused removal left the consumer, its open alert
// and the audit log as they were.
func (r consumerRemoval) unchanged() {
	r.t.Helper()
	if _, err := store.GetConsumer(r.t.Context(), r.db.SQL(), "cns"); err != nil {
		r.t.Fatalf("a refused removal changed the consumer: %v", err)
	}
	open, err := store.OpenObjectAlerts(r.t.Context(), r.db.SQL(), "consumer", "cns")
	r.must(err)
	if len(open) != 1 {
		r.t.Fatalf("a refused removal touched the consumer's alerts: %v", open)
	}
	if got := r.audited("consumer.deleted"); len(got) != 0 {
		r.t.Fatalf("a refused removal was audited as done: %v", got)
	}
}

// Deleting a consumer is a global administrator's decision: neither a lower
// role nor a manage grant of the team that owns it is enough.
func TestRemoveConsumerNeedsTheGlobalAdministratorRole(t *testing.T) {
	t.Parallel()
	r := newConsumerRemoval(t)
	for _, who := range []Acting{
		r.as(authz.Viewer), r.as(authz.Operator),
		r.as(authz.Scoped, store.TeamGrant{TeamID: "team", Access: authz.TeamManage}),
	} {
		if err := who.RemoveConsumer(t.Context(), "cns"); !errors.Is(err, authz.ErrRole) {
			t.Fatalf("%s: %v, want a refusal for the role", who.who.Role, err)
		}
	}
	r.unchanged()
}

// An unused consumer goes on its own: the connection stays, its open alerts
// are closed with the reason, and the audit log records what it was.
func TestRemoveConsumerDeletesAnUnusedConsumerAndRecordsIt(t *testing.T) {
	t.Parallel()
	r := newConsumerRemoval(t)
	ctx := t.Context()
	r.must(r.as(authz.Admin).RemoveConsumer(ctx, "cns"))
	if _, err := store.GetConsumer(ctx, r.db.SQL(), "cns"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the consumer is still there: %v", err)
	}
	if _, err := store.GetConnectionProfile(ctx, r.db.SQL(), "connection"); err != nil {
		t.Fatalf("the connection went with the consumer: %v", err)
	}
	if _, err := store.GetTeam(ctx, r.db.SQL(), "team"); err != nil {
		t.Fatalf("the owning team went with the consumer: %v", err)
	}
	open, err := store.OpenObjectAlerts(ctx, r.db.SQL(), "consumer", "cns")
	r.must(err)
	if len(open) != 0 {
		t.Fatalf("alerts of the deleted consumer stay open: %v", open)
	}
	closed := r.audited("alert.closed")
	if len(closed) != 1 || closed[0]["reason"] != audit.ObjectRemoved {
		t.Fatalf("the alert was not closed with the reason: %v", closed)
	}
	events := r.audited("consumer.deleted")
	if len(events) != 1 {
		t.Fatalf("want one consumer.deleted event, got %v", events)
	}
	d := events[0]
	if d["name"] != "mistake" || d["adapter"] != "test" || d["connection_profile"] != "connection" || d["environment"] != store.EnvLab ||
		d["ownerTeamId"] != "team" {
		t.Fatalf("the audit event does not record what was deleted: %v", d)
	}
	if conditions, _ := d["closed_alerts"].([]any); len(conditions) != 1 || conditions[0] != "test_condition" {
		t.Fatalf("the audit event does not list the closed alerts: %v", d)
	}
	if err := r.as(authz.Admin).RemoveConsumer(ctx, "cns"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("removing it again: %v, want not found", err)
	}
}

// A refusal names every dependency, says how to resolve it, and changes
// nothing: no alert is closed and nothing is audited as done.
func TestRemoveConsumerRefusesWhileAnythingDependsOnIt(t *testing.T) {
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
		VALUES('apr','single_use','active','pair','[{"type":"consumer","id":"cns"}]','u',0,?)`, store.Ms(r.clk.Now().Add(time.Hour)))
	r.must(err)
	r.s.RequestPolicy.Preauthorized = []RequestGrant{{ConsumerID: "cns"}, {ConsumerID: "other"}}

	err = r.as(authz.Admin).RemoveConsumer(ctx, "cns")
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("want a conflict, got %v", err)
	}
	for _, want := range []string{`consumer "mistake" is still in use`, "it has a binding (remove it on the consumer first)",
		"an active approval names it or one of its bindings (revoke it in Approvals", "a rule for automatic review names it (remove the rule under Settings > Server settings"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal %q does not say %q", err, want)
		}
	}
	r.unchanged()

	// Each one resolved in turn: the refusal shrinks to what is left.
	_, err = q.ExecContext(ctx, `DELETE FROM bindings WHERE id='b1'`)
	r.must(err)
	r.clk.Set(r.clk.Now().Add(2 * time.Hour)) // the approval expires
	err = r.as(authz.Admin).RemoveConsumer(ctx, "cns")
	if !errors.Is(err, ErrConflict) || strings.Contains(err.Error(), "binding") || strings.Contains(err.Error(), "approval") ||
		!strings.Contains(err.Error(), "rule for automatic review") {
		t.Fatalf("want only the configuration rule left, got %v", err)
	}
	r.unchanged()
	r.s.RequestPolicy.Preauthorized = nil
	r.must(r.as(authz.Admin).RemoveConsumer(ctx, "cns"))
}

// Plural counts read as such.
func TestConsumerInUseCountsInPlural(t *testing.T) {
	t.Parallel()
	got := strings.Join(consumerInUse(store.ConsumerUse{Bindings: 2, Deliveries: 3, OpenJobs: 4, OpenRequests: 5, DiscoveryDrafts: 2}, 0, false,
		[]store.ConsumerDraft{{CertificateName: "one"}, {CertificateName: "two"}}), "; ")
	for _, want := range []string{"it has 2 bindings (remove them", "3 deliveries to it are recorded and not all", "(open them in Deliveries",
		"4 jobs for it", "5 open certificate requests", `certificate "one" plans a delivery`, `certificate "two" plans`, "choose Remove draft"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q does not say %q", got, want)
		}
	}
	if strings.Contains(got, "approval") || strings.Contains(got, "rule for automatic review") {
		t.Errorf("%q names dependencies that are not there", got)
	}
	if got := consumerInUse(store.ConsumerUse{Deliveries: 3}, 0, true, nil); len(got) != 1 || !strings.Contains(got[0], "Remove from inventory") {
		t.Errorf("settled deliveries: %q", got)
	}
}

// While a platform update holds outbound work, or a restore is not yet
// acknowledged, nothing is removed.
func TestRemoveConsumerWaitsForAnUpdateHold(t *testing.T) {
	t.Parallel()
	r := newConsumerRemoval(t)
	r.s.UpdateHold = func() (bool, error) { return true, nil }
	if err := r.as(authz.Admin).RemoveConsumer(t.Context(), "cns"); !errors.Is(err, ErrConflict) {
		t.Fatalf("want a conflict during the update hold, got %v", err)
	}
	r.unchanged()
}

// A live standing renewal approval stores {scope, ...}, not a list of
// objects. Another certificate's standing approval neither breaks the check
// nor holds the consumer; one that lists a binding of the consumer does, and
// an approval this server cannot read holds it too. The read access says
// exactly what the removal decides, the request rules of the configuration
// included.
func TestConsumerRemovalReadsStandingApprovalsAsTheRemovalDoes(t *testing.T) {
	t.Parallel()
	r := newConsumerRemoval(t)
	ctx := t.Context()
	q := r.db.SQL()
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := q.ExecContext(ctx, query, args...)
		r.must(err)
	}
	r.must(store.CreateCAProfile(ctx, q, store.CAProfile{ID: "ca", Name: "ca", Environment: store.EnvLab, Created: r.clk.Now()}))
	r.must(store.CreateCertificate(ctx, q, store.Certificate{ID: "cert", Name: "cert", CAProfileID: "ca", Names: []string{"device.test"},
		KeyPolicy: "ecdsa-p256", Environment: store.EnvLab, Created: r.clk.Now()}))
	r.must(store.CreateConsumer(ctx, q, store.Consumer{ID: "cns_other", Name: "other", Adapter: "test", ConnectionProfileID: "connection",
		Environment: store.EnvLab, Created: r.clk.Now()}))
	exec(`INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,created_ms) VALUES('b_other','cns_other','connection','cert','service',0)`)
	standing := `INSERT INTO approvals(id,kind,state,action,objects,certificate_id,binding_ids,actions,created_by,created_ms,expires_ms) VALUES(?,'standing','active','','{"scope":"0f1e"}','cert',?,'["renew","deliver"]','u',0,?)`
	exec(standing, "std_other", `["b_other"]`, store.Ms(r.clk.Now().Add(time.Hour)))
	exec(standing, "std_noend", `["b_other"]`, 0)

	check := func(wantRemovable bool, want ...string) ConsumerRemoval {
		t.Helper()
		got, err := r.as(authz.Admin).ConsumerRemoval(ctx, "cns")
		r.must(err)
		joined := strings.Join(got.Reasons, "; ")
		if got.Removable != wantRemovable || got.Managed || (wantRemovable && len(got.Reasons) != 0) {
			t.Fatalf("removal check = %+v", got)
		}
		for _, w := range want {
			if !strings.Contains(joined, w) {
				t.Fatalf("reasons %q do not say %q", joined, w)
			}
		}
		return got
	}
	check(true)

	// A team's manage grant does not ask: removal is a global decision.
	teamAdmin := r.s.As(Actor{ID: "usr_team", Role: authz.Scoped, Teams: []store.TeamGrant{{TeamID: "team", Access: authz.TeamManage}}})
	if _, err := teamAdmin.ConsumerRemoval(ctx, "cns"); !errors.Is(err, authz.ErrRole) {
		t.Fatalf("team admin: %v", err)
	}
	if _, err := r.as(authz.Admin).ConsumerRemoval(ctx, "missing"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("unknown consumer: %v", err)
	}

	// The consumer's own binding, listed by a standing approval.
	exec(`INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,params,created_ms) VALUES('b_own','cns','connection','cert','service','{"n":"2"}',0)`)
	exec(standing, "std_own", `["b_own"]`, 0)
	got := check(false, "it has a binding", "an active approval names it or one of its bindings")
	if got.Use.LiveApprovals != 1 || got.Use.Bindings != 1 {
		t.Fatalf("use = %+v", got.Use)
	}
	exec(`UPDATE approvals SET state='revoked' WHERE id='std_own'`)
	exec(`DELETE FROM bindings WHERE id='b_own'`)
	check(true)

	// Unreadable: held, and said why.
	exec(`INSERT INTO approvals(id,kind,state,action,objects,created_by,created_ms,expires_ms) VALUES('bad','single_use','active','deliver','["cns"]','u',0,?)`,
		store.Ms(r.clk.Now().Add(time.Hour)))
	check(false, "stored in a form this server cannot read")
	err := r.as(authz.Admin).RemoveConsumer(ctx, "cns")
	if !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "cannot read") {
		t.Fatalf("removal with an unreadable approval: %v", err)
	}
	r.unchanged()
	exec(`UPDATE approvals SET state='revoked' WHERE id='bad'`)

	// A preauthorized request rule is reported here as on removal.
	r.s.RequestPolicy.Preauthorized = []RequestGrant{{ConsumerID: "cns"}}
	if got := check(false, "rule for automatic review"); got.RequestRules != 1 {
		t.Fatalf("request rules = %d", got.RequestRules)
	}
	r.s.RequestPolicy.Preauthorized = nil

	// With the other certificate's standing approvals still live, the removal
	// goes through, as the check said.
	check(true)
	r.must(r.as(authz.Admin).RemoveConsumer(ctx, "cns"))
	var live int
	r.must(q.QueryRowContext(ctx, `SELECT COUNT(*) FROM approvals WHERE id IN ('std_other','std_noend') AND state='active'`).Scan(&live))
	if live != 2 {
		t.Fatal("removing the consumer touched another certificate's standing approvals")
	}
}
