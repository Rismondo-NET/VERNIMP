// Command vernimp-checkmk prints one Checkmk local service for one VERNIMP
// console. Only the external collector needs the metrics credential.
package main

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

const (
	snapshot = "/run/vernimp-checkmk/metrics.prom"
	maxAge   = 2 * time.Minute
	maxBytes = 8 << 20
	unknown  = `3 "VERNIMP" - `
)

func main() {
	switch {
	case len(os.Args) == 1:
		fmt.Println(check(snapshot, clock.Real()))
	case len(os.Args) == 2 && os.Args[1] == "--stdin":
		fmt.Println(evaluate(os.Stdin))
	default:
		fmt.Println(unknown + "Invalid check arguments")
	}
}

func check(path string, clk clock.Clock) string {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return unknown + "Metrics snapshot missing or invalid"
	}
	f, err := os.Open(path)
	if err != nil {
		return unknown + "Cannot read metrics snapshot"
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return unknown + "Cannot inspect metrics snapshot"
	}
	if age := clk.Now().Sub(info.ModTime()); age < 0 || age > maxAge {
		return unknown + "Metrics timestamp outside the last two minutes"
	}
	return evaluate(f)
}

const (
	expiry    = "vernimp_certificate_expiry_days"
	inventory = "vernimp_certificates"
	alerts    = "vernimp_open_alerts"
	worker    = "vernimp_worker_last_poll_age_seconds"
	build     = "vernimp_build_info"
)

// Match the raw text emitted by internal/metrics. A display name may contain
// whitespace, quotes, backslashes and escaped newlines. Never print labels.
const label = `(?:[^"\\\n]|\\["\\n])*`

var sample = regexp.MustCompile(`^(vernimp_[a-z_]+)(?:\{([a-z]+)="(` + label + `)"(,name="` + label + `")?\})? ` +
	`(-?[0-9]+(?:\.[0-9]+)?(?:e[+-]?[0-9]+)?)$`)

type counts struct {
	expiring, expired, overdue int
	open                       uint64
}

func (c counts) line() string {
	state := 0
	if c.expired > 0 {
		state = 2
	} else if c.expiring > 0 || c.open > 0 || c.overdue > 0 {
		state = 1
	}
	return fmt.Sprintf(`%d "VERNIMP" vernimp_expiring=%d|vernimp_expired=%d|vernimp_open_alerts=%d|vernimp_overdue_workers=%d `+
		"%d due within 7 days, %d expired, %d open alerts, %d workers over 600s",
		state, c.expiring, c.expired, c.open, c.overdue, c.expiring, c.expired, c.open, c.overdue)
}

func evaluate(r io.Reader) string {
	const invalid = unknown + "Incomplete or invalid VERNIMP metrics"
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil || len(data) > maxBytes || !utf8.Valid(data) || len(data) == 0 || data[len(data)-1] != '\n' {
		return invalid
	}
	var c counts
	var dated uint64
	types := map[string]bool{}
	seen := map[[2]string]bool{}
	states := map[string]uint64{}
	var family string
	var built bool
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			continue
		}
		if header, ok := strings.CutPrefix(line, "# TYPE "); ok {
			name, kind, _ := strings.Cut(header, " ")
			if kind != "gauge" || types[name] {
				return invalid
			}
			types[name], family = true, name
			continue
		}
		m := sample.FindStringSubmatch(line)
		if m == nil || m[1] != family || (m[4] != "" && family != expiry) {
			return invalid
		}
		key, value, raw := m[2], m[3], m[5]
		id := [2]string{family, value}
		if seen[id] {
			return invalid
		}
		seen[id] = true
		switch family {
		case build:
			if built || key != "version" || raw != "1" {
				return invalid
			}
			built = true
		case expiry:
			days, err := strconv.ParseFloat(raw, 64)
			if err != nil || key != "id" || value == "" {
				return invalid
			}
			dated++
			if days <= 0 {
				c.expired++
			} else if days <= 7 {
				c.expiring++
			}
		case worker:
			age, err := strconv.ParseUint(raw, 10, 64)
			if err != nil || key != "id" || value == "" {
				return invalid
			}
			if age > 600 {
				c.overdue++
			}
		case alerts:
			n, err := strconv.ParseUint(raw, 10, 64)
			if err != nil || key != "condition" || n > ^uint64(0)-c.open {
				return invalid
			}
			c.open += n
		case inventory:
			n, err := strconv.ParseUint(raw, 10, 32)
			if err != nil || key != "state" {
				return invalid
			}
			states[value] = n
		}
	}
	// Empty groups still have TYPE headers. A missing group must never
	// silently turn warnings into OK when a scrape is cut short or filtered.
	if !built || !types[expiry] || !types[alerts] || !types[worker] {
		return invalid
	}
	for _, state := range []string{"active", "expired", "needs_attention", "not_issued", "paused", "revoked"} {
		if _, ok := states[state]; !ok {
			return invalid
		}
	}
	// Paused certificates and those awaiting attention can lack a version.
	required := states["active"] + states["expired"] + states["revoked"]
	if uint64(c.expired) < states["expired"] || dated < required ||
		dated > required+states["paused"]+states["needs_attention"] {
		return invalid
	}
	return c.line()
}
