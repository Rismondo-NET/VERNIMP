// Package requesttrack defines the bounded, non-authorizing correlation
// values shared by the Windows tray and the authenticated worker channel.
package requesttrack

import (
	"regexp"
	"slices"
	"strings"
)

const Limit = 8

var tagPattern = regexp.MustCompile(`\A[0-9a-f]{32}\z`)

func Valid(tag string) bool { return tagPattern.MatchString(tag) }

// Tags rejects duplicates and partial parsing. A submission has exactly one.
func Tags(raw string) []string {
	if len(raw) > Limit*33-1 {
		return nil
	}
	tags := strings.Split(raw, ",")
	seen := make(map[string]bool)
	for _, tag := range tags {
		if !Valid(tag) || seen[tag] {
			return nil
		}
		seen[tag] = true
	}
	return tags
}

// States are the words for the progress of a request. A newer server may send
// one that is not here. No word is longer than eight letters: the Windows
// payload between server and agent passes on only that shape.
const States = "pending approved declined unknown defined issuing issued paired sending bound readback verified blocked changed"

var statePattern = regexp.MustCompile(`\A[a-z]{1,8}\z`)

// Decisions requires the exact sequence queried. A missing, extra or
// malformed pair invalidates the whole observation, never the work lease. A
// word this version does not know leaves only its own request unknown.
func Decisions(query, raw string) map[string]string {
	tags := Tags(query)
	if tags == nil || len(raw) > Limit*42-1 {
		return nil
	}
	pairs := strings.Split(raw, ",")
	if len(pairs) != len(tags) {
		return nil
	}
	states := make(map[string]string, len(tags))
	for i, pair := range pairs {
		tag, state, _ := strings.Cut(pair, "=")
		if tag != tags[i] || !statePattern.MatchString(state) {
			return nil
		}
		if !slices.Contains(strings.Fields(States), state) {
			state = "unknown"
		}
		states[tag] = state
	}
	return states
}
