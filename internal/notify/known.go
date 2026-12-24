package notify

import (
	"maps"
	"slices"
	"strings"
)

// Conditions lists every alert condition of the catalogue once. What groups or
// counts alerts is tested against it, so a new condition cannot be forgotten.
func Conditions() []string {
	known := map[string]bool{}
	for key := range explanations {
		code, _, _ := strings.Cut(key, " ")
		known[code] = true
	}
	return slices.Sorted(maps.Keys(known))
}
