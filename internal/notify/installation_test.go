package notify

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Every text says what happened and what to do, and leads to a page that a
// platform administrator can open in every tenant.
func TestInstallationTexts(t *testing.T) {
	t.Parallel()
	pages := []string{pageAlerts, pageTenants, pageInstallation, pageServer, pageBackup}
	for condition, a := range installationAlerts {
		if a.Title == "" || a.Summary == "" || a.Next == "" || !slices.Contains(pages, a.Page) || !slices.Contains([]string{"error", "warning"}, a.Severity) {
			t.Errorf("%s: %+v", condition, a)
		}
	}
	other := DescribeInstallation("not_known")
	if other.Summary == "" || other.Next == "" || other.Page != pageAlerts || other.Severity != "error" {
		t.Fatalf("%+v", other)
	}
}

// The channels of one pass are served in parallel.
type parallelReceiver struct {
	Kind
	mu       sync.Mutex
	messages []Message
}

func (r *parallelReceiver) send(_ context.Context, _ transport, _ profile, m Message) Result {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.messages = append(r.messages, m)
	return Result{}.accepted()
}

func (r *parallelReceiver) take() []Message {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.messages
	r.messages = nil
	return out
}

func installationFixture(t *testing.T) (*Service, func(time.Duration) []Message, func(string) string) {
	t.Helper()
	s, clk, _ := routingFixture(t)
	rec := &parallelReceiver{Kind: syslogKind{}}
	s.kinds = []Kind{rec}
	s.ForInstallation()
	s.publicURL = "https://console.example.test"
	add := func(name string) string {
		t.Helper()
		ch, err := s.SaveChannel(t.Context(), "admin", "", ChannelInput{Name: name, Kind: rec.Definition().ID,
			Settings: map[string]json.RawMessage{"host": json.RawMessage(`"` + name + `.example.test"`), "port": json.RawMessage(`6514`)}})
		checkRouting(t, err)
		return ch.ID
	}
	sent := func(later time.Duration) []Message {
		t.Helper()
		clk.Advance(later)
		checkRouting(t, s.Tick(t.Context()))
		return rec.take()
	}
	return s, sent, add
}

func TestInstallationMessages(t *testing.T) {
	t.Parallel()
	s, sent, add := installationFixture(t)
	ctx, q := t.Context(), s.db.SQL()
	raise := func(kind, id, condition string) {
		t.Helper()
		checkRouting(t, s.aud.RaiseAlert(ctx, q, kind, id, condition, "C:/private/directory has no room"))
	}
	// Without a channel nothing is kept for later.
	raise("system", "storage", "disk_space")
	if on, err := s.HasChannels(ctx); err != nil || !on {
		t.Fatal(on, err) // the fixture's own relay, without a rule
	}
	if got := sent(time.Minute); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
	checkRouting(t, s.aud.CloseAlert(ctx, q, "system", "storage", "disk_space"))

	add("first")
	rules, err := s.Rules(ctx)
	checkRouting(t, err)
	if len(rules) != 1 || rules[0].Name != installationRule || len(rules[0].ChannelIDs) != 1 {
		t.Fatalf("%+v", rules)
	}
	add("second")
	if rules, err = s.Rules(ctx); err != nil || len(rules) != 1 || len(rules[0].ChannelIDs) != 2 {
		t.Fatalf("%+v %v", rules, err)
	}

	for _, c := range []struct{ kind, id, condition, event, subject, link string }{
		{"system", "storage", "disk_space", Failure, "Installation failure: Server storage", "alerts"},
		{"sign_in", "sign-in", "sign_in_certificate_expiry", Warning, "Installation warning: Microsoft sign-in", "alerts"},
		{"system", "backup", "backup_stale", Warning, "Installation warning: Installation backup", "settings/backup"},
		{"system", "backup", "backup_retention:0123456789abcdef", Warning, "Installation warning: Installation backup", "settings/backup"},
	} {
		code, _, _ := strings.Cut(c.condition, ":")
		// Raising an open alert again is not a new message.
		raise(c.kind, c.id, c.condition)
		raise(c.kind, c.id, c.condition)
		got := sent(time.Minute)
		if len(got) != 2 {
			t.Fatalf("%s: %d messages", c.condition, len(got))
		}
		for _, m := range got {
			body, err := json.Marshal(m)
			checkRouting(t, err)
			if m.Event != c.event || m.Subject != c.subject || m.NextAction == "" || m.URL != "https://console.example.test/#"+c.link ||
				m.Cause == nil || m.Cause.Code != code || strings.Contains(string(body), "private/directory") {
				t.Fatalf("%s", body)
			}
		}
		if got := sent(time.Hour); len(got) != 0 {
			t.Fatalf("%s: %d repeated", c.condition, len(got))
		}
		checkRouting(t, s.aud.CloseAlert(ctx, q, c.kind, c.id, c.condition))
		checkRouting(t, s.aud.CloseAlert(ctx, q, c.kind, c.id, c.condition))
		if got := sent(time.Minute); len(got) != 2 || got[0].Event != Resolved || got[1].Event != Resolved {
			t.Fatalf("%s: end %+v", c.condition, got)
		}
		if got := sent(time.Hour); len(got) != 0 {
			t.Fatalf("%s: %d repeated ends", c.condition, len(got))
		}
	}
}

// A message about a tenant names it, and says nothing about its contents.
func TestInstallationTenantMessage(t *testing.T) {
	t.Parallel()
	s, sent, add := installationFixture(t)
	ctx := context.Background()
	add("first")
	_, err := s.db.SQL().ExecContext(ctx, `INSERT INTO tenants(id,name,is_default,state,generation,schema_version,created_ms,state_ms) VALUES('red','Red Ltd',0,'active',1,1,0,0)`)
	checkRouting(t, err)
	checkRouting(t, s.aud.RaiseAlertWithEvidence(ctx, s.db.SQL(), "tenant", "red", store.ConditionDeviceClaimed, "fw.red.example.test is in use", map[string]any{"certificate_id": "a"}))
	got := sent(time.Minute)
	if len(got) != 1 {
		t.Fatalf("%+v", got)
	}
	body, err := json.Marshal(got[0])
	checkRouting(t, err)
	if got[0].Object.Name != "Red Ltd" || got[0].URL != "https://console.example.test/#settings/tenants" || got[0].CertificateIDs != nil ||
		strings.Contains(string(body), "fw.red") || strings.Contains(string(body), "Alpha") {
		t.Fatalf("%s", body)
	}
}
