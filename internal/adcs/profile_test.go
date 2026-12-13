package adcs

import "testing"

func TestNamePolicy(t *testing.T) {
	policy := Profile{AllowedNames: []string{"apex.example", "*.exact.example"}, AllowedSuffixes: []string{"corp.example"}}
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"APEX.example.", true},
		{"*.exact.example", true},
		{"app.corp.example", true},
		{"app.eu.corp.example", true},
		{"corp.example", false},
		{"notcorp.example", false},
		{"corp.example.attacker.example", false},
		{"*.corp.example", false},
		{"app..corp.example", false},
	} {
		if got := policy.Allows(tc.name); got != tc.want {
			t.Errorf("Allows(%q) = %t, want %t", tc.name, got, tc.want)
		}
	}
}
