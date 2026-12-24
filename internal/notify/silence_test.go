package notify

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func hostID(i int) string { return fmt.Sprintf("h%03d", i) }

func TestSilentTogether(t *testing.T) {
	t.Parallel()
	at := func(minutes ...int) (list []time.Time) {
		for _, m := range minutes {
			list = append(list, time.Unix(0, 0).Add(time.Duration(m)*time.Minute))
		}
		return
	}
	for _, c := range []struct {
		opened []time.Time
		want   string
	}{
		{at(), "[]"},
		{at(0, 1, 2), "[]"},
		{at(3, 0, 2, 1), "[[1 3 2 0]]"},
		{at(0, 9, 18, 27), "[[0 1 2 3]]"}, // spread, but without a longer pause
		{at(0, 1, 2, 14), "[]"},           // three, and one much later
		{at(0, 1, 2, 3, 60, 61, 62, 63, 200), "[[0 1 2 3] [4 5 6 7]]"},
	} {
		if got := fmt.Sprint(SilentTogether(c.opened)); got != c.want {
			t.Errorf("%v: %s, want %s", c.opened, got, c.want)
		}
	}
}

func TestWhatSilentComputersHaveInCommon(t *testing.T) {
	t.Parallel()
	s, clk, _, _ := groupFixture(t, 40)
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := s.db.SQL().ExecContext(t.Context(), query, args...)
		checkRouting(t, err)
	}
	for i := range 40 {
		exec(`UPDATE worker_hosts SET address=? WHERE id=?`, fmt.Sprintf([]string{"192.0.2.%d", "198.51.100.%d"}[i%2], i+1), hostID(i))
	}
	hosts := func(step, from, to int) (ids []string) {
		for i := from; i < to; i += step {
			ids = append(ids, hostID(i))
		}
		return
	}
	silent := func(ids []string, evidence map[string]any) {
		exec(`UPDATE alerts SET state='closed'`)
		exec(`UPDATE worker_hosts SET last_seen_ms=?`, store.Ms(clk.Now()))
		for _, id := range ids {
			checkRouting(t, s.aud.RaiseAlert(t.Context(), s.db.SQL(), "worker_host", id, conditionSilent, "silent"))
			checkRouting(t, store.SetAlertEvidence(t.Context(), s.db.SQL(), "worker_host", id, conditionSilent, evidence))
		}
	}
	admin := true
	check := func(name string, ids []string, page string, parts ...string) {
		t.Helper()
		got, err := s.Silence(t.Context(), s.db.SQL(), ids, admin, false)
		checkRouting(t, err)
		text := got.Title + ". " + got.Summary + " " + got.NextStep
		for _, p := range parts {
			if !strings.Contains(text, p) {
				t.Errorf("%s: %q is not in %q", name, p, text)
			}
		}
		if got.Page != page {
			t.Errorf("%s leads to %s, want %s", name, got.Page, page)
		}
	}
	all := hosts(1, 0, 40)
	silent(all, nil)
	check("everybody", all, agentPort, "40 computers do not contact VERNIMP.", "probably at this server", "Open Settings, Server settings")
	// Another team's silent computers are neither counted nor named.
	check("a part of everybody", hosts(1, 0, 10), agentPort, "10 computers do not contact VERNIMP.")
	s.linkHint = "tenant-one"
	check("everybody of a tenant", all, silentHostList, "No other computer of this tenant", "ask the server administrator")
	s.linkHint, admin = "", false
	check("everybody for a viewer", all, silentHostList, "probably at this server", "ask the server administrator")
	admin = true
	even := hosts(2, 0, 40)
	silent(even, nil)
	check("a network", even, silentHostList, "All are in 192.0.2.0/24, where no other computer has contact.", "Check the connection, the firewall rules and the route")
	silent(append(slices.Clone(even), "h001"), nil)
	check("most of them in a network", append(slices.Clone(even), "h001"), silentHostList, "20 of them are in 192.0.2.0/24")
	silent(hosts(1, 0, 20), nil)
	check("mixed", hosts(1, 0, 20), silentHostList, "They are in 2 networks. Other computers still have contact.", "Look for what these computers have in common")
	silent(hosts(2, 0, 20), nil)
	check("a part of a network", hosts(2, 0, 20), silentHostList, "Other computers in the same network still have contact.")
	silent(even, map[string]any{"address": "192.0.2.1"})
	check("refused", even, agentNetworks, "All ask from an address in no network that is allowed for agents", "add the network of these computers")
}
