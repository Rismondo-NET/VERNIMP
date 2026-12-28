package notify

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func consoleSource(t *testing.T, names ...string) string {
	t.Helper()
	var all strings.Builder
	for _, name := range names {
		b, err := os.ReadFile(filepath.Join("..", "..", "web", "static", name))
		checkRouting(t, err)
		all.Write(b)
	}
	return all.String()
}

// pageSources are the files that draw a page. A button that a text names has
// to be in the files of the page to which the alert leads.
var pageSources = []struct {
	page  string
	files []string
}{
	{"approvals", []string{"approvals.js"}},
	{"certificates/", []string{"views-certs.js", "views-monitor.js"}},
	{"consumers/connections/", []string{"views-systems.js", "views-settings.js", "views-replacements.js"}},
	{"consumers/", []string{"views-systems.js", "views-certs.js"}},
	{"deployments/", []string{"views-ops.js"}},
	{"discovery/ct-watches/", []string{"views-discovery.js"}},
	{"discovery/monitored-endpoints/", []string{"views-monitor.js"}},
	{"discovery/scan-jobs", []string{"views-discovery.js"}},
	{"discovery/ssh-hosts/", []string{"views-discovery.js"}},
	{"discovery/sightings/", []string{"views-discovery.js", "causes/host_certificates.js"}},
	{"discovery/sources", []string{"views-discovery.js"}},
	{"reports/", []string{"views-customer-reports.js"}},
	{"history", []string{"views-ops.js"}},
	{"hosts/", []string{"views-systems.js", "views-hosts.js", "causes/host_certificates.js"}},
	{"jobs/", []string{"views-ops.js"}},
	{"settings/acme/", []string{"views-acmes.js"}},
	{"settings/address", []string{"views-address.js", "views-console-tls.js"}},
	{"settings/backup", []string{"views-backup.js"}},
	{"secure/", []string{"views-secure.js"}},
	{"settings/ca/reissue/", []string{"views-ca-reissue.js"}},
	{"settings/ca/vernimp/", []string{"views-issuingca.js"}},
	{"settings/ca", []string{"views-settings.js", "views-root-trust.js"}},
	{"settings/dns", []string{"views-settings.js"}},
	{"settings/installation", []string{"views-installation.js"}},
	{"settings/notifications", []string{"views-notifications.js"}},
	{"settings/scep", []string{"views-scep.js"}},
	{"settings/server", []string{"views-server.js"}},
	{"settings/signin", []string{"views-signin.js"}},
	{"settings/tenants", []string{"views-settings.js"}},
	{"settings/updates", []string{"views-updates.js"}},
}

// checkText compares a text of the catalogue with the console: it leads where
// it says, and the button it names is on that page.
func checkText(t *testing.T, at, text, page string) {
	t.Helper()
	bare := actionMark.ReplaceAllString(pageMark.ReplaceAllString(text, ""), "")
	if strings.ContainsAny(bare, "[]{}") {
		t.Errorf("%s: a mark in %q is not closed", at, text)
	}
	if strings.Contains(bare, "Settings") || regexp.MustCompile(`\b[Cc]hoose [A-Z]`).MatchString(bare) {
		t.Errorf("%s names a page or a button without its mark, so it is not checked: %q", at, text)
	}
	for _, m := range pageMark.FindAllStringSubmatch(text, -1) {
		if pageNames[m[1]] == "" {
			t.Errorf("%s names the page %q, which pageNames does not have", at, m[1])
		}
		if !strings.HasPrefix(page, m[1]) {
			t.Errorf("%s says to open %s, but leads to %s", at, m[1], page)
		}
	}
	var files []string
	for _, source := range pageSources {
		if strings.HasPrefix(page, source.page) {
			files = source.files
			break
		}
	}
	if files == nil && page != "alerts" {
		t.Errorf("%s leads to %q, which is no known page", at, page)
	}
	for _, m := range actionMark.FindAllStringSubmatch(text, -1) {
		label := regexp.MustCompile("['`>]" + regexp.QuoteMeta(m[1]) + "…?['`<]")
		if files == nil || !label.MatchString(consoleSource(t, files...)) {
			t.Errorf("%s names the button %q, which %s does not have", at, m[1], page)
		}
	}
}

func TestAlertTextsMatchTheConsole(t *testing.T) {
	menu := map[string]string{}
	source := consoleSource(t, "views-settings.js")
	start, end := strings.Index(source, "const groups = ["), strings.Index(source, "const settingWords")
	if start < 0 || end < start {
		t.Fatal("the settings menu was not found")
	}
	for _, m := range regexp.MustCompile(`\['([a-z-]+)', '([^']+)', '`).FindAllStringSubmatch(source[start:end], -1) {
		menu["settings/"+m[1]] = "Settings, " + m[2]
	}
	index := consoleSource(t, "index.html")
	for page, name := range pageNames {
		want, setting := menu[page], strings.HasPrefix(page, "settings/")
		switch {
		case setting:
		case page == "alerts":
			want = regexp.MustCompile(`section: 'alerts',\s*title: '([^']+)'`).FindStringSubmatch(consoleSource(t, "views-overview.js"))[1]
		case page == "history":
			want = regexp.MustCompile(`label: '(Activity)', lists: \[[^\]]*name: 'history', label: 'History'`).FindStringSubmatch(consoleSource(t, "model.js"))[1] + ", History"
		case strings.HasPrefix(page, "discovery/"):
			want = "Discovery, " + regexp.MustCompile(`'(?:#?discovery/)?` + strings.TrimPrefix(page, "discovery/") + `', '([^']+)'`).FindStringSubmatch(consoleSource(t, "views-discovery.js"))[1]
		default:
			if m := regexp.MustCompile(`(?s)data-section="` + page + `"[^>]*>.*?<span>([^<]+)</span`).FindStringSubmatch(index); m != nil {
				want = m[1]
			}
		}
		if name != want {
			t.Errorf("%s is called %q in a message and %q in the menu", page, name, want)
		}
	}
	for page, name := range tenantPageNames {
		if key := strings.TrimPrefix(page, "settings/"); !strings.Contains(source, "key === '"+key+"' ? ['"+strings.TrimPrefix(name, "Settings, ")+"'") {
			t.Errorf("a tenant's menu does not call %s %q", page, name)
		}
	}

	for code, next := range issuanceNext {
		page := "settings/dns"
		if strings.HasSuffix(code, " ca") {
			page = "settings/ca"
		}
		checkText(t, "issuance_failed "+code, next, page)
	}

	s := alertFixture(t)
	for _, tenant := range []string{"", "tenant-one"} {
		s.linkHint = tenant
		for _, cases := range raisedAlerts {
			for _, c := range cases {
				at := tenant + " " + c.kind + "/" + c.condition
				got, err := s.Explain(t.Context(), s.db.SQL(), store.Alert{ObjectType: c.kind, ObjectID: c.id, Condition: c.condition, RenewalEvidence: c.evidence()})
				checkRouting(t, err)
				if got.Title == "" || strings.Contains(got.Title, "_") || got.Summary == "" || got.NextStep == "" || got.Page == "" || got.PageName == "" || got.ObjectName == "" || got.Removed {
					t.Errorf("%s: %+v", at, got)
				}
				code, _, _ := strings.Cut(c.condition, ":")
				entry, _ := explain(code, c.kind, nil)
				text := entry.next
				if tenant != "" && tenantNext[code] != "" {
					text = tenantNext[code]
				}
				checkText(t, at, text, got.Page)
				m, err := s.alert(t.Context(), s.db.SQL(), c.kind, c.id, c.condition, c.evidence())
				checkRouting(t, err)
				if page, _, _ := strings.Cut(got.Page, "?binding="); m.Title != got.Title || m.NextAction != got.NextStep || !strings.Contains(m.URL, "/#"+page) {
					t.Errorf("%s: the message and the console differ: %+v and %+v", at, m, got)
				}
				if summary := m.Cause.Summary; summary != got.Summary && !ownSummary[code] {
					t.Errorf("%s: the message says %q and the console %q", at, summary, got.Summary)
				}
			}
		}
	}
	for condition, a := range installationAlerts {
		checkText(t, "installation "+condition, a.Next, a.Page)
		if a.Title == "" || a.Summary == "" || a.Next == "" || a.Page == "" {
			t.Errorf("installation %s is incomplete: %+v", condition, a)
		}
	}
	for condition := range tenantNext {
		if _, ok := explain(condition, "", nil); !ok {
			t.Errorf("tenantNext holds %s, which has no other text", condition)
		}
	}
}

// ownSummary are the alerts that both the message and the console describe from
// what was observed, not from the catalogue.
var ownSummary = map[string]bool{"not_serving": true, "device_identity": true, cause.DiscoveryCTExternal: true}

// The message is told the action, the console reads the gaps stored with the
// alert. Both say the same, and never that a renewal waits when it does not.
func TestApprovalAlertSaysWhatLacksTheApproval(t *testing.T) {
	s := alertFixture(t)
	renew, deliver := map[string]any{"action": "renew"}, map[string]any{"action": "deliver", "binding": map[string]any{"id": "bind", "consumerName": "Target"}}
	due := "2026-12-24T09:00:00Z"
	general, delivery := explanations["approval_due"], explanations["approval_due deliver"]
	for _, c := range []struct {
		action  string
		missing []any
		want    explanation
	}{
		{"renew", []any{renew}, general},
		{"renew", []any{renew, deliver}, general},
		{"deliver", []any{deliver, deliver}, delivery},
	} {
		got, err := s.Explain(t.Context(), s.db.SQL(), store.Alert{ObjectType: "certificate", ObjectID: "a", Condition: ApprovalDue,
			RenewalEvidence: map[string]any{"neededBy": due, "missing": c.missing}})
		checkRouting(t, err)
		m, err := s.alert(t.Context(), s.db.SQL(), "certificate", "a", ApprovalDue, map[string]any{"certificate": "a", "action": c.action, "approval_kind": "standing", "due_at": due})
		checkRouting(t, err)
		if got.Title != c.want.title || got.Summary != c.want.summary || got.NextStep != c.want.next {
			t.Errorf("%d gaps, %s: the console says %+v", len(c.missing), c.action, got)
		}
		if m.Title != got.Title || m.Cause.Summary != got.Summary || m.NextAction != got.NextStep || m.Event != ApprovalDue || m.Cause.Severity != "warning" {
			t.Errorf("%d gaps, %s: the message says %q, %q, %q", len(c.missing), c.action, m.Title, m.Cause.Summary, m.NextAction)
		}
		// The text of the mail and the fields of the webhook come from this message.
		if text := m.plainText(); !strings.Contains(text, c.want.title) || !strings.Contains(text, c.want.summary) || !strings.Contains(text, c.want.next) {
			t.Errorf("the mail says %q", text)
		}
	}
}

// Mail and webhook name the DNS provider that an order waits for. Whoever gets
// a message about the certificate sees that name on its page.
func TestFailedOrderNamesTheDNSProvider(t *testing.T) {
	s := alertFixture(t)
	m, err := s.alert(t.Context(), s.db.SQL(), "certificate", "a", "issuance_failed", map[string]any{
		"orderJob": "issue-a", "orderCause": cause.DNSProviderUnreachable, "profileCause": cause.DNSProviderUnreachable,
		"profileEvidence": map[string]any{"dnsProfileId": "dns", "dnsProfile": "Example zone", "endpoint": "token@dns.example.test"},
	})
	checkRouting(t, err)
	if m.Cause.Summary != "DNS provider Example zone did not answer." || strings.Contains(m.plainText(), "token") {
		t.Fatalf("%q, %v", m.Cause.Summary, m.Cause.Evidence)
	}
}

// The page of an object that was removed says "Not found". Its closed alert
// names it and leads nowhere.
func TestAlertOfARemovedObjectHasNoLink(t *testing.T) {
	s := alertFixture(t)
	_, err := s.db.SQL().ExecContext(t.Context(), `UPDATE consumers SET removed_name=name,name='removed:'||id,paused=1,connection_profile_id=NULL WHERE id='target'; UPDATE certificates SET archived=1,paused=1 WHERE id='a'`)
	checkRouting(t, err)
	explained := func(a store.Alert) Explanation {
		got, err := s.Explain(t.Context(), s.db.SQL(), a)
		checkRouting(t, err)
		return got
	}
	got := explained(store.Alert{ObjectType: "consumer", ObjectID: "target", Condition: "deploy_failed:b"})
	if !got.Removed || got.Page != "" || got.NextStep != "" || got.ObjectName == "" || strings.HasPrefix(got.ObjectName, "removed:") {
		t.Errorf("removed consumer: %+v", got)
	}
	got = explained(store.Alert{ObjectType: "monitored_endpoint", ObjectID: "mon_gone", Condition: cause.DeviceUnreachable, RenewalEvidence: map[string]any{"objectName": "Intranet"}})
	if !got.Removed || got.Page != "" || got.ObjectName != "Intranet" {
		t.Errorf("removed endpoint: %+v", got)
	}
	// An archived certificate still has its page, where it can be restored.
	got = explained(store.Alert{ObjectType: "certificate", ObjectID: "a", Condition: "expiring"})
	if got.Removed || got.Page != "certificates/a" || !strings.HasSuffix(got.ObjectName, " (archived)") {
		t.Errorf("archived certificate: %+v", got)
	}
}

// Special routes: the host that has to deliver, and the job that has to be
// settled, not the consumer that waits for them.
func TestAlertLeadsToWhatHasToChange(t *testing.T) {
	s := alertFixture(t)
	_, err := s.db.SQL().ExecContext(t.Context(), `UPDATE worker_hosts SET connection_id=(SELECT connection_profile_id FROM consumers WHERE id='target') WHERE id='host-1'`)
	checkRouting(t, err)
	job := "job_0123456789abcdef01234567"
	for _, c := range []struct {
		condition, page, name string
		evidence              map[string]any
	}{
		{cause.HostInspectOnly, "hosts/host-1", "agent", nil},
		{cause.PriorAtomicUploadUnresolved, "jobs/" + job, "job", map[string]any{"job": job}},
		{"live_stale:bind", "consumers/target?binding=bind", "system", nil},
	} {
		got, err := s.Explain(t.Context(), s.db.SQL(), store.Alert{ObjectType: "consumer", ObjectID: "target", Condition: c.condition, RenewalEvidence: c.evidence})
		checkRouting(t, err)
		if got.Page != c.page || got.PageName != c.name {
			t.Errorf("%s: %+v", c.condition, got)
		}
	}
}

// A failed order whose cause is known leads to the provider or the authority.
func TestIssuanceAlertLeadsToTheProfile(t *testing.T) {
	s := alertFixture(t)
	for _, c := range []struct{ code, key, page, name string }{
		{cause.DNSProviderUnreachable, "dnsProfileId", "settings/dns?profile=dns", "DNS providers"},
		{cause.CredentialRejected, "dnsProfileId", "settings/dns?profile=dns", "DNS providers"},
		{cause.CredentialRejected, "caProfileId", "settings/ca?profile=dns", "certificate authorities"},
	} {
		facts := map[string]any{"profileCause": c.code, "profileEvidence": map[string]any{c.key: "dns"}}
		got, err := s.Explain(t.Context(), s.db.SQL(), store.Alert{ObjectType: "certificate", ObjectID: "a", Condition: "issuance_failed", RenewalEvidence: facts})
		checkRouting(t, err)
		m, err := s.alert(t.Context(), s.db.SQL(), "certificate", "a", "issuance_failed", facts)
		checkRouting(t, err)
		if got.Page != c.page || got.PageName != c.name || !strings.Contains(got.NextStep, "etry the order") || m.NextAction != got.NextStep || !strings.Contains(m.URL, "#"+c.page) {
			t.Errorf("%s: %+v, message %q %s", c.code, got, m.NextAction, m.URL)
		}
	}
	got, err := s.Explain(t.Context(), s.db.SQL(), store.Alert{ObjectType: "certificate", ObjectID: "a", Condition: "issuance_failed"})
	checkRouting(t, err)
	if got.Page != "certificates/a" {
		t.Errorf("without a profile: %+v", got)
	}
}

func TestButtonNamesReadAsWords(t *testing.T) {
	var got []string
	for _, page := range []string{"settings/backup", "settings/dns", "settings/scep", "consumers/connections/p"} {
		got = append(got, buttonName(page, "connection_profile", false))
	}
	if want := []string{"backup", "DNS providers", "SCEP and EST", "connection"}; !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}

// Recent orders can hold a renewal while no clock is wrong. The alert is then not about a clock.
func TestRenewalHeldByRecentOrdersDoesNotBlameTheClock(t *testing.T) {
	s, _, _ := routingFixture(t)
	for _, c := range []struct {
		detail map[string]any
		clock  bool
	}{
		{map[string]any{"reason": "order_limit", "limit": "names", "dateHeader": "agrees"}, false},
		{map[string]any{"reason": "order_limit", "dateHeader": "ahead", "difference": "2 days"}, true},
		{map[string]any{"reason": "repeated_orders"}, true},
		{map[string]any{"difference": "2 days"}, true},
	} {
		got, err := s.Explain(t.Context(), s.db.SQL(), store.Alert{ObjectType: "ca_profile", ObjectID: "ca", Condition: cause.ClockOffset, RenewalEvidence: c.detail})
		checkRouting(t, err)
		m, err := s.alert(t.Context(), s.db.SQL(), "ca_profile", "ca", cause.ClockOffset, c.detail)
		checkRouting(t, err)
		if said := strings.Contains(got.Title+got.Summary+got.NextStep, "clock"); said != c.clock || m.Title != got.Title || m.NextAction != got.NextStep {
			t.Errorf("%v: %+v, mail %q %q", c.detail, got, m.Title, m.NextAction)
		}
	}
}
