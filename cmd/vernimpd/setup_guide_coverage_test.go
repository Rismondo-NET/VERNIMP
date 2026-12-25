package main

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/builtin"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/hostagent"
	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/cacatalogue"
	"github.com/Rismondo-NET/VERNIMP/internal/challenge"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/setupguide"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestSetupGuideCoverage(t *testing.T) {
	doc, err := openapi3.NewLoader().LoadFromFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	actual := setupAPISurface(t, doc)
	registry := builtin.Registry()
	db, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "catalogue.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for _, factory := range builtin.Persistent() {
		registry = registry.With(factory(db))
	}
	for _, adapter := range registry.Manifests() {
		actual["adapter:"+adapter.Type] = true
		if adapter.Type == hostagent.Type {
			for _, binding := range adapter.BindingKinds {
				actual["worker-binding:"+binding.Kind] = true
			}
		}
	}
	for _, provider := range options(nil).DNS.With((&challenge.Index{}).Definitions(challenge.Cell{})...).Definitions() {
		actual["dns:"+provider.ID] = true
	}
	for _, ca := range cacatalogue.Default() {
		actual["ca:"+ca.ID] = true
	}
	for _, source := range doc.Components.Schemas["CAProfile"].Value.Properties["source"].Value.Enum {
		actual[fmt.Sprintf("ca-source:%s", source)] = true
	}
	notifications, err := notify.New(nil, nil, nil, nil, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range notifications.Definitions() {
		actual["notification-kind:"+kind.ID] = true
	}
	ct := setupSettingFields(doc.Components.Schemas["DiscoveryCTSource"].Value)
	for field, prefix := range map[string]string{"kind": "ct-kind:", "provider": "ct-provider:"} {
		if property := ct[field]; property != nil {
			for _, value := range property.Value.Enum {
				actual[prefix+fmt.Sprint(value)] = true
			}
		}
	}
	config := reflect.TypeFor[app.Config]()
	for i := range config.NumField() {
		key, _, _ := strings.Cut(config.Field(i).Tag.Get("json"), ",")
		if key != "" && key != "-" {
			actual["host-config:"+key] = true
		}
	}
	for _, problem := range setupguide.CoverageProblems(actual, setupViews(t)) {
		t.Error(problem)
	}
}

// The docs state permissions, limits and test status of every provider. They must
// name exactly what the console offers, with the same test status.
func TestDNSProviderListInDocs(t *testing.T) {
	page, err := os.ReadFile("../../docs/DNS-PROVIDERS.md")
	if err != nil {
		t.Fatal(err)
	}
	list, _, _ := strings.Cut(string(page), "## Not covered")
	rows := map[string]string{}
	for _, line := range strings.Split(list, "\n") {
		if cells := strings.Split(line, "|"); len(cells) == 6 {
			rows[strings.TrimSpace(cells[1])] = strings.TrimSpace(cells[4])
		}
	}
	delete(rows, "Provider")
	delete(rows, "---")
	for _, d := range options(nil).DNS.Definitions() {
		if d.LabOnly {
			continue
		}
		status, ok := rows[d.DisplayName]
		if !ok {
			t.Errorf("docs/DNS-PROVIDERS.md does not list %s", d.DisplayName)
		} else if (status == "Simulated") != (d.Tested == dnsprovider.SimulatedOnly) || d.Tested == "" {
			t.Errorf("%s: the docs say %q, the form says %q", d.DisplayName, status, d.Tested)
		}
		delete(rows, d.DisplayName)
	}
	for name := range rows {
		t.Errorf("docs/DNS-PROVIDERS.md lists %s, which is not offered", name)
	}
}

func setupAPISurface(t *testing.T, doc *openapi3.T) map[string]bool {
	t.Helper()
	items := map[string]bool{}
	paths := doc.Paths.Map()
	unknown := make(map[string]bool)
	for _, path := range slices.Sorted(maps.Keys(paths)) {
		item := paths[path]
		rest, apiV1 := strings.CutPrefix(path, "/api/v1/")
		if !apiV1 {
			continue
		}
		root, _, _ := strings.Cut(rest, "/")
		inSetup := slices.Contains(setupAreas, root)
		if !inSetup && notSettings[root] == "" && !unknown[root] {
			t.Errorf("unclassified API root /api/v1/%s: add %q to setupAreas, or to notSettings with a reason", root, root)
			unknown[root] = true
		}
		parts := strings.Split(path, "/")
		policy := slices.Contains(parts, "policy") || slices.Contains(parts, "policies") || path == "/api/v1/auth/entra/config"
		settings := (root == "settings" || root == "server-settings") && !slices.Contains(parts, "reauth") ||
			root == "discovery" && slices.Contains(parts, "ct-sources")
		for method, op := range item.Operations() {
			route := strings.ToUpper(method) + " " + path
			declared := op.Extensions["x-setup-setting"] == true
			if inSetup || policy || declared {
				items["api:"+route] = true
			}
			if op.RequestBody == nil || !(policy || settings || declared) {
				continue
			}
			json := op.RequestBody.Value.Content.Get("application/json")
			if json == nil || json.Schema == nil {
				continue
			}
			for field := range maps.Keys(setupSettingFields(json.Schema.Value)) {
				if field != "ownPassword" && field != "reauthId" {
					items["setting:"+route+"#"+field] = true
				}
			}
		}
	}
	return items
}

var setupAreas = []string{
	"agent-packages", "certificates-elsewhere",
	"settings", "server-settings", "health", "internal-ca", "console", "bootstrap", "users", "auth", "teams",
	"ca-catalogue", "ca-profiles", "issuing-cas", "acme-profiles", "scep-profiles", "csr-requests", "dns-providers", "dns-profiles",
	"adapters", "connection-profiles", "consumers", "hosts", "discovery", "mcp",
	"policy", "retention", "cleanup", "customer-reports", "approvals", "updates", "backup-status", "backups", "restore", "setup-guide",
	"notification-channel-kinds", "notification-channels", "notification-outbox", "notification-rules", "overview-mail",
	"installation", "system-setups", "blackouts", "secret-stores",
}

var notSettings = map[string]string{
	"tenants":           "Tenant administration, with the time to restore a deleted tenant, is a platform operation after setup.",
	"tenant-conversion": "Converting an existing installation requires a separate administrator decision and service downtime.",
	"device-requests":   "operators review agent requests after enrollment",
	"requests":          "the request portal is used after local users or directory groups are assigned the Requester role",
	"team-access":       "The current operator's effective scope and available profile choices.",
	"alerts":            "Attention and resolution for existing work.",
	"audit":             "History of recorded actions.",
	"ca-reissues":       "Replaces certificates that were already issued. Started under Certificates or from a CA.",
	"certificates":      "Issuance and lifecycle operations for individual certificates. The guide's test issuance uses the existing editor.",
	"deployments":       "Delivery state and follow-up actions on existing bindings.",
	"dns-plan":          "A diagnostic preview for the names and providers in a draft certificate.",
	"incidents":         "Read-only list of what needs attention now, from open alerts and stopped jobs.",
	"jobs":              "Running work, its results and retries.",
	"reports":           "Read-only exports of current state and history.",
	"repairs":           "Shows and continues work that stopped for one cause. The credential itself is replaced on its connection, DNS provider or CA.",
	"search":            "Read-only search across objects that already exist; it has nothing to set up.",
	"systems":           "Read-only view of the connections, consumers and hosts that their own steps set up.",
	"session":           "Sign-in, sign-out and personal password changes belong to the current session.",
}

// Inspect the rendering function for each step and the helpers it calls. For
// the shared views, require the embedded renderer to be called by the step
// before considering anchors in that renderer's source.
func setupViews(t *testing.T) map[string]string {
	t.Helper()
	read := func(file string) string {
		source, err := os.ReadFile(filepath.Join("../../web/static", file))
		if err != nil {
			t.Fatal(err)
		}
		return string(source)
	}
	source := read("views-setup.js")
	topLevel := regexp.MustCompile(`(?m)^  (?:const |var |(?:async )?function )([a-zA-Z0-9_]+)\b`)
	index := topLevel.FindAllStringSubmatchIndex(source, -1)
	renderers := make(map[string]string)
	for i, entry := range index {
		end := len(source)
		if i+1 < len(index) {
			end = index[i+1][0]
		}
		renderers[source[entry[2]:entry[3]]] = source[entry[0]:end]
	}
	call := regexp.MustCompile(`\b([a-zA-Z0-9_]+)\(`)
	var renderSource func(string, map[string]bool) string
	renderSource = func(body string, seen map[string]bool) string {
		result := body
		for _, match := range call.FindAllStringSubmatch(body, -1) {
			name := match[1]
			if helper := renderers[name]; helper != "" && !seen[name] {
				seen[name] = true
				result += renderSource(helper, seen)
			}
		}
		return result
	}
	views := make(map[string]string)
	step := regexp.MustCompile(`(?m)^      case '([a-z]+)':`)
	content := renderers["content"]
	matches := step.FindAllStringSubmatchIndex(content, -1)
	for i, entry := range matches {
		end := len(content)
		if i+1 < len(matches) {
			end = matches[i+1][0]
		}
		views[content[entry[2]:entry[3]]] = renderSource(content[entry[1]:end], make(map[string]bool))
	}
	for step, afterRender := range map[string]string{"signin": "    bind(", "notifications": "    bindChannel("} {
		if strings.Contains(views[step], "'settings-"+step+"'].render(") && strings.Contains(views[step], "embedded: true") {
			_, renderer, _ := strings.Cut(read("views-"+step+".js"), "    render(")
			renderer, _, _ = strings.Cut(renderer, afterRender)
			if strings.Contains(renderer, "ldapSection(") { // shared by both kinds of directory
				_, section, _ := strings.Cut(read("views-signin.js"), "  function ldapSection(")
				section, _, _ = strings.Cut(section, "\n  }\n")
				renderer += section
			}
			views[step] += renderer
		}
	}
	// The first delivery is the start of "Secure a system" with the one connection form.
	if strings.Contains(views["targets"], "V.views.secure.render(values.secure, { embedded: true })") {
		_, start, _ := strings.Cut(read("views-secure.js"), "  views.secure = {")
		start, _, _ = strings.Cut(start, "\n  // ---- 2.")
		if strings.Contains(start, "V.connections.form(host") {
			_, form, _ := strings.Cut(read("views-settings.js"), "  function connectionForm(")
			form, _, _ = strings.Cut(form, "\n  }\n")
			start += form
		}
		views["targets"] += start
	}
	return views
}

func setupSettingFields(schema *openapi3.Schema) openapi3.Schemas {
	fields := maps.Clone(schema.Properties)
	if fields == nil {
		fields = openapi3.Schemas{}
	}
	for _, alternatives := range []openapi3.SchemaRefs{schema.AllOf, schema.OneOf, schema.AnyOf} {
		for _, option := range alternatives {
			maps.Copy(fields, setupSettingFields(option.Value))
		}
	}
	return fields
}
