package requesttrack

import (
	"fmt"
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
	for _, progress := range []string{"issuing", "defined", "issued", "paired", "sending", "bound", "readback", "verified", "changed", "blocked"} {
		if states := Decisions(query, strings.ReplaceAll(raw, "approved", progress)); len(states) != Limit || states[tags[0]] != progress {
			t.Fatal("rejected bounded progress", progress)
		}
	}
	for _, invalid := range []string{"", query + "," + strings.Repeat("a", 32), tags[0] + "," + tags[0], tags[0] + "\n", " " + tags[0]} {
		if Tags(invalid) != nil {
			t.Fatal("malformed tags accepted")
		}
	}
	for _, invalid := range []string{"", raw + "," + pairs[0], strings.Replace(raw, "approved", "none", 1), strings.Replace(raw, "approved", "Approved", 1), raw + "\n"} {
		if Decisions(query, invalid) != nil {
			t.Fatal("accepted invalid answer")
		}
	}
}
