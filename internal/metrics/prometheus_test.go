package metrics

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"
)

func loadExample(t *testing.T, name string, dest any, opts ...yaml.Option) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "operations", "prometheus", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Load(data, dest, opts...); err != nil {
		// Parser errors can quote input, including a credential pasted by mistake.
		t.Fatalf("%s is invalid or contains unexpected configuration fields", name)
	}
}

func TestPrometheusScrapeConfig(t *testing.T) {
	var cfg struct {
		Files []string `yaml:"rule_files"`
		Jobs  []struct {
			Name          string `yaml:"job_name"`
			Scheme        string
			Path          string `yaml:"metrics_path"`
			Interval      string `yaml:"scrape_interval"`
			Timeout       string `yaml:"scrape_timeout"`
			Redirects     *bool  `yaml:"follow_redirects"`
			Authorization struct {
				Type string
				File string `yaml:"credentials_file"`
			}
			TLS struct {
				CA string `yaml:"ca_file"`
			} `yaml:"tls_config"`
			Static []struct {
				Targets []string
			} `yaml:"static_configs"`
		} `yaml:"scrape_configs"`
	}
	// Reject extra fields, including inline credentials and TLS bypasses.
	loadExample(t, "prometheus.yml", &cfg, yaml.WithKnownFields())
	if !slices.Equal(cfg.Files, []string{"vernimp.rules.yml"}) || len(cfg.Jobs) != 1 {
		t.Fatal("expected the VERNIMP rules and a single scrape job")
	}
	job := cfg.Jobs[0]
	if job.Name != "vernimp" || job.Scheme != "https" || job.Path != "/metrics" ||
		job.Interval != "1m" || job.Timeout != "10s" ||
		job.Redirects == nil || *job.Redirects || job.TLS.CA == "" ||
		job.Authorization.Type != "Bearer" || job.Authorization.File == "" ||
		len(job.Static) != 1 || !slices.Equal(job.Static[0].Targets, []string{"console.example.invalid:8443"}) {
		t.Fatal("expected a direct HTTPS scrape of the example console with a CA and file-backed bearer token")
	}
}

// Use the populated synthetic inventory in TestOperationalMetricsIncludeStoredOutcomesAgesAndExpiry.
// Promtool evaluates the expressions separately. This check ties their inputs to the actual exporter.
func checkPrometheusExamples(t *testing.T, scrape []byte) {
	t.Helper()
	var rules struct {
		Groups []struct {
			Rules []struct{ Alert, Expr string }
		}
	}
	var suite struct {
		Files []string `yaml:"rule_files"`
		Tests []struct {
			Input  []struct{ Series string } `yaml:"input_series"`
			Checks []struct {
				Alert    string           `yaml:"alertname"`
				Expected []map[string]any `yaml:"exp_alerts"`
			} `yaml:"alert_rule_test"`
		}
	}
	loadExample(t, "vernimp.rules.yml", &rules)
	loadExample(t, "vernimp.test.yml", &suite)
	if !slices.Equal(suite.Files, []string{"vernimp.rules.yml"}) || len(rules.Groups) != 1 || len(rules.Groups[0].Rules) == 0 {
		t.Fatal("expected the sample rules and their promtool suite")
	}
	inputs, firing, quiet := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, test := range suite.Tests {
		for _, in := range test.Input {
			name, _, _ := strings.Cut(in.Series, "{")
			inputs[name] = true
		}
		for _, check := range test.Checks {
			if len(check.Expected) > 0 {
				firing[check.Alert] = true
			} else {
				quiet[check.Alert] = true
			}
		}
	}
	selector := regexp.MustCompile(`\b(\w+)\{job="vernimp"\}`)
	for _, rule := range rules.Groups[0].Rules {
		matches := selector.FindAllStringSubmatch(rule.Expr, -1)
		if len(matches) == 0 || !firing[rule.Alert] || !quiet[rule.Alert] {
			t.Errorf("%s needs a scoped selector and firing and quiet cases", rule.Alert)
		}
		for _, match := range matches {
			name := match[1]
			if !inputs[name] || (name != "up" && !bytes.Contains(scrape, []byte("\n"+name+"{"))) {
				t.Errorf("%s uses %s without corresponding synthetic input or exported sample", rule.Alert, name)
			}
		}
	}
}
