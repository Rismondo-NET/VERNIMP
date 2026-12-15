package app

import "testing"

func TestIssuingPKIOriginUsesTheHTTPSConsolePort(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ console, want string }{
		{"https://console.example.test", "http://console.example.test:443"},
		{"https://[::1]", "http://[::1]:443"},
		{"https://console.example.test:8443", "http://console.example.test:8443"},
	} {
		if got := pkiOrigin(Config{}, tt.console); got != tt.want {
			t.Errorf("%s derives %s, want %s", tt.console, got, tt.want)
		}
	}
}
