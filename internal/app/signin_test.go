package app

import "testing"

func TestSignInRedirectComesFromThePublicOrTheListenAddress(t *testing.T) {
	t.Parallel()
	const path = "/api/v1/auth/entra/callback"
	for _, tc := range []struct {
		public, listen string
		hosts          []string
		want           string
	}{
		{"https://vernimp.example.test:8443", "0.0.0.0:8443", []string{"10.0.0.5"}, "https://vernimp.example.test:8443" + path},
		{"", "10.0.0.5:8443", []string{"console"}, "https://10.0.0.5:8443" + path},
		{"", "10.0.0.5:443", nil, "https://10.0.0.5" + path},
		{"", "0.0.0.0:8443", []string{"console.example.test", "10.0.0.5"}, "https://console.example.test:8443" + path},
		{"", ":8443", []string{"console.example.test"}, "https://console.example.test:8443" + path},
		{"", "[::]:8443", []string{"fd00::5"}, "https://[fd00::5]:8443" + path},
		{"", "0.0.0.0:8443", nil, ""},
		{"", "", []string{"console"}, ""},
	} {
		if got := signInRedirect(tc.public, Config{Listen: tc.listen, AllowedHosts: tc.hosts}); got != tc.want {
			t.Errorf("public %q listen %q hosts %v: %q, want %q", tc.public, tc.listen, tc.hosts, got, tc.want)
		}
	}
}
