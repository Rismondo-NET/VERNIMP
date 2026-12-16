// Package requesttrack defines the bounded, non-authorizing correlation
// values shared by the Windows tray and the authenticated worker channel.
package requesttrack

import (
	"regexp"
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

// Decisions requires the exact sequence queried. A missing, extra or
// malformed pair invalidates the whole observation, never the work lease.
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
		if tag != tags[i] {
			return nil
		}
		switch state {
		case "pending", "approved", "declined", "unknown", "defined", "issuing", "issued", "paired", "sending", "bound", "readback", "verified", "blocked", "changed":
			states[tag] = state
		default:
			return nil
		}
	}
	return states
}
