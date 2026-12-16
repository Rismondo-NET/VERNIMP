package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

func healthy(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("testdata/healthy.prom")
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(data), "\r\n", "\n")
}

func TestLocalService(t *testing.T) {
	input := healthy(t)
	const ok = `0 "VERNIMP" vernimp_expiring=0|vernimp_expired=0|vernimp_open_alerts=0|vernimp_overdue_workers=0 0 due within 7 days, 0 expired, 0 open alerts, 0 workers over 600s`
	if got := evaluate(strings.NewReader(input)); got != ok {
		t.Fatal("unexpected service name, state, performance data or summary")
	}
	for _, tc := range []struct {
		name, from, to, prefix, metric string
	}{
		{"above warning", "} 30", "} 7.00001", "0", "vernimp_expiring=0"},
		{"warning", "} 30", "} 7", "1", "vernimp_expiring=1"},
		{"fractional", "} 30", "} 1e-06", "1", "vernimp_expiring=1"},
		{"expires now", "} 30", "} 0", "2", "vernimp_expired=1"},
		{"expired", "} 30", "} -2.5", "2", "vernimp_expired=1"},
		{"late worker", "} 600", "} 601", "1", "vernimp_overdue_workers=1"},
		{"open alert", "alerts gauge", "alerts gauge\nvernimp_open_alerts{condition=\"internal-only\"} 3", "1", "vernimp_open_alerts=3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := evaluate(strings.NewReader(strings.Replace(input, tc.from, tc.to, 1)))
			if !strings.HasPrefix(got, tc.prefix+` "VERNIMP" `) || !strings.Contains(got, tc.metric) ||
				strings.ContainsAny(got, "\r\n") || strings.Contains(got, "internal-only") {
				t.Fatal("unexpected service output")
			}
		})
	}
}

func TestRejectInvalidScrapes(t *testing.T) {
	input := healthy(t)
	alter := func(from, to string) string { return strings.Replace(input, from, to, 1) }
	const poll = `vernimp_worker_last_poll_age_seconds{id="example-worker"} 600`
	const buildLine = `vernimp_build_info{version="synthetic"} 1`
	for name, body := range map[string]string{
		"empty":             "",
		"error":             "internal-only failure\n",
		"truncated":         strings.TrimSuffix(input, "\n"),
		"missing build":     alter(buildLine, ""),
		"invalid build":     alter(buildLine, `vernimp_build_info{version="internal-only"} 0`),
		"missing family":    alter("# TYPE vernimp_open_alerts gauge\n", ""),
		"missing expiry":    alter(`vernimp_certificate_expiry_days{id="example"} 30`, ""),
		"missing inventory": alter(`vernimp_certificates{state="active"} 1`, ""),
		"mixed targets":     input + input,
		"wrong label":       alter(`id="example"`, `name="internal-only"`),
		"nonfinite":         alter("} 30", "} NaN"),
		"overflow":          alter("} 30", "} 9e+999"),
		"negative poll":     alter("} 600", "} -1"),
		"duplicate poll":    alter(poll, poll+"\n"+poll),
		"fractional count":  alter("alerts gauge", "alerts gauge\nvernimp_open_alerts{condition=\"internal-only\"} 0.1"),
		"extra output":      input + "0 \"Injected\" - internal-only\n",
		"oversize":          input + strings.Repeat("\n", maxBytes),
	} {
		t.Run(name, func(t *testing.T) {
			got := evaluate(strings.NewReader(body))
			if got != `3 "VERNIMP" - Incomplete or invalid VERNIMP metrics` {
				t.Fatal("invalid scrape must give one fixed UNKNOWN line without source data")
			}
		})
	}
}

func TestSnapshotFreshness(t *testing.T) {
	path := filepath.Join(t.TempDir(), "internal-only.prom")
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clk := clock.NewFake(now)
	if !strings.HasPrefix(check(path, clk), unknown) || !strings.HasPrefix(check(filepath.Dir(path), clk), unknown) {
		t.Fatal("missing or nonregular snapshot accepted")
	}
	if err := os.WriteFile(path, []byte(healthy(t)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, now, now); err != nil {
		t.Fatal(err)
	}
	clk.StepBack(time.Second)
	if !strings.HasPrefix(check(path, clk), unknown) {
		t.Fatal("future snapshot accepted")
	}
	clk.Advance(121 * time.Second)
	if check(path, clk) != (counts{}).line() {
		t.Fatal("120-second snapshot rejected")
	}
	clk.Advance(time.Second)
	if !strings.HasPrefix(check(path, clk), unknown) {
		t.Fatal("stale snapshot accepted")
	}
}
