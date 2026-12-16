package main

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"
)

// Compare the input series in both promtool suites with the same HTTP bodies
// accepted by Checkmk. Prometheus adds up, job and instance at scrape time.
func checkMonitoringExamples(t *testing.T, plain, named string) {
	t.Helper()
	exported := map[string]bool{"up,instance,job": true}
	for _, body := range []string{plain, named} {
		for line := range strings.SplitSeq(body, "\n") {
			if !strings.HasPrefix(line, "vernimp_") {
				continue
			}
			// The numeric value follows the final space, even with display names.
			key, _ := seriesKey(line[:strings.LastIndexByte(line, ' ')], "job", "instance")
			if key == "" {
				t.Fatal("invalid metric in synthetic scrape")
			}
			exported[key] = true
		}
	}
	for _, source := range []string{"prometheus", "grafana"} {
		t.Run(source, func(t *testing.T) {
			var suite struct {
				Tests []struct {
					Input []struct{ Series string } `yaml:"input_series"`
				}
			}
			data, err := os.ReadFile(filepath.Join("..", "..", "docs", "operations", source, "vernimp.test.yml"))
			if err != nil {
				t.Fatal(err)
			}
			if yaml.Load(data, &suite) != nil {
				t.Fatal("invalid monitoring test suite")
			}
			seen := map[string]bool{}
			for i, test := range suite.Tests {
				for j, in := range test.Input {
					key, job := seriesKey(in.Series)
					if !exported[key] {
						t.Errorf("test %d input %d has a metric or label set absent from the scrape", i+1, j+1)
					}
					if job == "vernimp" {
						name, _, _ := strings.Cut(key, ",")
						seen[name] = true
					}
				}
			}
			required := []string{"up", build, expiry, alerts, worker}
			if source == "grafana" {
				required = append(required, inventory)
			}
			for _, name := range required {
				if !seen[name] {
					t.Errorf("missing input for %s in the vernimp job", name)
				}
			}
		})
	}
}

// Compare label sets independent of order and values. Only the quoted label
// syntax used in the synthetic scrapes and input_series is needed here.
var exampleLabel = regexp.MustCompile(`^\s*(\w+)="(` + label + `)"\s*(,|$)`)

func seriesKey(series string, keys ...string) (key, job string) {
	name, rest, ok := strings.Cut(series, "{")
	if ok && !strings.HasSuffix(rest, "}") {
		return "", ""
	}
	for rest = strings.TrimSuffix(rest, "}"); rest != ""; {
		m := exampleLabel.FindStringSubmatch(rest)
		if m == nil || m[2] == "" {
			return "", ""
		}
		if m[1] == "job" {
			job = m[2]
		}
		keys = append(keys, m[1])
		rest = rest[len(m[0]):]
	}
	slices.Sort(keys)
	return strings.Join(append([]string{name}, keys...), ","), job
}
