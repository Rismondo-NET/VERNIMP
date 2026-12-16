package metrics

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

type grafanaSource struct{ Type, UID string }

type grafanaPanel struct {
	ID          int
	Type, Title string
	Datasource  grafanaSource
	Targets     []struct {
		RefID, Expr, Format string
		Datasource          grafanaSource
		Instant, Range      bool
	}
}

func loadGrafanaPanels(t *testing.T) []grafanaPanel {
	t.Helper()
	var dashboard struct {
		ID            *int
		UID, Title    string
		SchemaVersion int
		Templating    struct {
			List []struct {
				Name, Type, Definition, AllValue string
				Datasource                       grafanaSource
				Query                            any
				Multi, IncludeAll                bool
				Options                          []any
				Current                          struct{ Value []string }
			}
		}
		Panels []grafanaPanel
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "operations", "grafana", "vernimp.json"))
	if err != nil {
		t.Fatal(err)
	}
	if json.Unmarshal(raw, &dashboard) != nil || dashboard.ID != nil || dashboard.UID != "vernimp-overview" ||
		dashboard.Title == "" || dashboard.SchemaVersion < 1 || len(dashboard.Templating.List) != 2 {
		t.Fatal("expected a standalone Grafana dashboard with two variables")
	}
	source, instance := dashboard.Templating.List[0], dashboard.Templating.List[1]
	wantSource := grafanaSource{"prometheus", "${source}"}
	const query = `label_values(up{job="vernimp"}, instance)`
	q, _ := instance.Query.(map[string]any)
	if source.Name != "source" || source.Type != "datasource" || source.Query != "prometheus" ||
		source.Multi || source.IncludeAll || len(source.Current.Value)+len(source.Options) != 0 ||
		instance.Name != "instance" || instance.Type != "query" || instance.Datasource != wantSource ||
		instance.Definition != query || q["query"] != query || !instance.Multi || !instance.IncludeAll ||
		instance.AllValue != ".+" || len(instance.Options) != 0 || len(instance.Current.Value) != 1 || instance.Current.Value[0] != "$__all" {
		t.Fatal("expected a selectable Prometheus source and an uncached instance filter including failed scrapes")
	}

	return dashboard.Panels
}

func grafanaExpressions(t *testing.T) map[string]bool {
	t.Helper()
	var suite struct {
		Tests []struct {
			Queries []struct {
				Expr    string
				Samples []map[string]any `yaml:"exp_samples"`
			} `yaml:"promql_expr_test"`
		}
	}
	loadExample(t, "../grafana/vernimp.test.yml", &suite)
	tested := map[string]bool{}
	for _, test := range suite.Tests {
		for _, check := range test.Queries {
			if len(check.Samples) > 0 {
				tested[strings.TrimSpace(check.Expr)] = true
			}
		}
	}
	return tested
}

// Only up, job and instance come from the scraper. Check actual samples
// with display names disabled, including the dimension used in each table.
func TestGrafanaDashboard(t *testing.T) {
	t.Parallel()
	scrape, err := operationalMetricsService(t).collect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	panels := loadGrafanaPanels(t)
	tested := grafanaExpressions(t)
	wantSource := grafanaSource{"prometheus", "${source}"}
	dimensions := map[string]string{
		"vernimp_build_info":                   "version",
		"vernimp_certificate_expiry_days":      "id",
		"vernimp_worker_last_poll_age_seconds": "id",
		"vernimp_open_alerts":                  "condition",
		"vernimp_certificates":                 "state",
	}
	selector := regexp.MustCompile(`\b(\w+)\{([^{}]*)\}`)
	ids, seen := map[int]bool{}, map[string]bool{}
	for _, panel := range panels {
		if panel.ID <= 0 || ids[panel.ID] || panel.Title == "" || panel.Datasource != wantSource || len(panel.Targets) != 1 {
			t.Fatalf("invalid or duplicate Grafana panel %d", panel.ID)
		}
		ids[panel.ID] = true
		target := panel.Targets[0]
		format := map[string]string{"stat": "time_series", "table": "table"}[panel.Type]
		if target.RefID != "A" || target.Datasource != wantSource || !target.Instant || target.Range || format == "" || target.Format != format {
			t.Errorf("panel %d needs an instant query on the selected source", panel.ID)
		}
		expanded := strings.ReplaceAll(target.Expr, "$instance", "(lab|quiet|failed|wrong|gone)")
		if !tested[expanded] {
			t.Errorf("panel %d has no matching promtool case", panel.ID)
		}
		delete(tested, expanded)
		matches := selector.FindAllStringSubmatch(target.Expr, -1)
		if len(matches) == 0 || len(matches) != strings.Count(target.Expr, "{") {
			t.Fatalf("panel %d has an invalid selector", panel.ID)
		}
		inputs := map[string]bool{}
		for _, match := range matches {
			if match[2] != `job="vernimp",instance=~"$instance"` {
				t.Errorf("panel %d must scope every selector to the job and instance", panel.ID)
			}
			name := match[1]
			inputs[name], seen[name] = true, true
			if name == "up" {
				continue
			}
			key, known := dimensions[name]
			if !known || !bytes.Contains(scrape, []byte("\n"+name+"{"+key+"=\"")) {
				t.Errorf("panel %d needs an exported sample with its grouping label", panel.ID)
			}
			if key != "version" && panel.Type == "table" && !strings.Contains(target.Expr, "by (job, instance, "+key+")") {
				t.Errorf("panel %d must retain the instance and object dimension", panel.ID)
			}
		}
		if !inputs["up"] || !inputs["vernimp_build_info"] {
			t.Errorf("panel %d must account for unavailable scrapes", panel.ID)
		}
	}
	if len(ids) != 6 || len(tested) != 0 {
		t.Error("expected six panels and matching promtool expressions")
	}
	for name := range dimensions {
		if !seen[name] {
			t.Errorf("dashboard lost %s", name)
		}
	}
}
