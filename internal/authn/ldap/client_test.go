package ldap

import "testing"

func TestLoginNamesAndFilters(t *testing.T) {
	cfg := Config{Mode: ADUPN, UPNSuffix: "directory.test"}
	for _, tc := range []struct{ input, want string }{
		{"Alice", "alice@directory.test"}, {"ALICE@other.test", "alice@other.test"},
		{"alice)(uid=*", ""}, {"alice@", ""}, {"alice@a@b", ""}, {"alice\\admin", ""},
	} {
		if got := cfg.login(tc.input); got != tc.want {
			t.Errorf("login(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
	cfg.Mode = SearchBind
	if got := cfg.login("Alice"); got != "Alice" {
		t.Errorf("generic LDAP must preserve username case, got %q", got)
	}
	if got := equality("member", `cn=a*)(uid=*),dc=directory`); got != `(member=cn=a\2a\29\28uid=\2a\29,dc=directory)` {
		t.Errorf("unsafe filter: %s", got)
	}
}
