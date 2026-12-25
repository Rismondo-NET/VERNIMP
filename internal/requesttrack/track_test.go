package requesttrack

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestRequestTrackingBounds(t *testing.T) {
	var tags, pairs []string
	for i := range Limit {
		tag := fmt.Sprintf("%032x", i)
		tags = append(tags, tag)
		pairs = append(pairs, tag+"=approved")
	}
	query, raw := strings.Join(tags, ","), strings.Join(pairs, ",")
	if len(Decisions(query, raw)) != Limit {
		t.Fatal("full size response rejected")
	}
	for _, progress := range strings.Fields(States) {
		if states := Decisions(query, strings.ReplaceAll(raw, "approved", progress)); len(states) != Limit || states[tags[0]] != progress {
			t.Fatal("rejected bounded progress", progress)
		}
	}
	for _, invalid := range []string{"", query + "," + strings.Repeat("a", 32), tags[0] + "," + tags[0], tags[0] + "\n", " " + tags[0]} {
		if Tags(invalid) != nil {
			t.Fatal("malformed tags accepted")
		}
	}
	for _, invalid := range []string{"", raw + "," + pairs[0], strings.Replace(raw, "approved", "somewhere", 1), strings.Replace(raw, "approved", "Approved", 1), raw + "\n"} {
		if Decisions(query, invalid) != nil {
			t.Fatal("accepted invalid answer")
		}
	}
	states := Decisions(query, strings.Replace(raw, "approved", "newer", 1))
	if len(states) != Limit || states[tags[0]] != "unknown" || states[tags[1]] != "approved" {
		t.Fatal("a word of a newer server changed the state of other requests:", states)
	}
}

// The Windows payload stands between server and agent and once knew only four
// of these words, so every later state of a request was lost.
func TestWindowsPayloadPassesOnEveryState(t *testing.T) {
	script, err := os.ReadFile("../../worker/windows/Wire.ps1")
	if err != nil {
		t.Fatal(err)
	}
	found := regexp.MustCompile(`-cnotmatch '(\\A\(\[0-9a-f\]\{32\}\)=[^']+)'`).FindSubmatch(script)
	if found == nil {
		t.Fatal("no pattern for the states of requests in Wire.ps1")
	}
	pattern := regexp.MustCompile(string(found[1]))
	for _, state := range strings.Fields(States) {
		if !pattern.MatchString(strings.Repeat("a", 32) + "=" + state) {
			t.Error("the Windows payload drops the state", state)
		}
	}
}
