package workerchan

import (
	"slices"
	"testing"
)

// The request hints are written out here as they were before the lists were
// shared, so that a change to the shared tables shows up as a change of
// behaviour and not as a silent widening.
func TestRequestDestinationsPerPlatform(t *testing.T) {
	t.Parallel()
	windows := []string{"windows_store", "windows_ldaps", "iis", "rdp_listener", "rdgw", "winrm_https", "sstp", "rds_role"}
	linux := []string{"nginx", "tomcat", "openclaw", "files"}
	for _, platform := range []string{"windows", "linux", "darwin", ""} {
		if !ValidRequestDestination(platform, "auto") {
			t.Errorf("auto refused on %q", platform)
		}
		for _, d := range windows {
			if got := ValidRequestDestination(platform, d); got != (platform == "windows") {
				t.Errorf("ValidRequestDestination(%q, %q) = %v", platform, d, got)
			}
		}
		for _, d := range linux {
			if got := ValidRequestDestination(platform, d); got != (platform == "linux") {
				t.Errorf("ValidRequestDestination(%q, %q) = %v", platform, d, got)
			}
		}
		// Coverage keys that are not hints, and unknown names, are refused.
		for _, d := range []string{"ldaps", "personal_store", "http_sys", "adfs", "exchange", "", "IIS", "iis ", "windows"} {
			if ValidRequestDestination(platform, d) {
				t.Errorf("ValidRequestDestination(%q, %q) accepted", platform, d)
			}
		}
	}
}

func TestObservedRequestKinds(t *testing.T) {
	t.Parallel()
	all := map[string]string{}
	for _, k := range []string{"personal_store", "iis", "http_sys", "rdgw", "rdp_listener", "winrm_https", "ldaps", "sstp", "rds_role", "adfs", "exchange", "tomcat"} {
		all[k] = "read"
	}
	want := []string{"windows_ldaps", "iis", "rdp_listener", "rdgw", "winrm_https", "sstp", "rds_role"}
	if got := observedRequestKinds(all); !slices.Equal(got, want) {
		t.Fatalf("observedRequestKinds = %v, want %v", got, want)
	}
	for _, status := range []string{"read", "partial", "truncated"} {
		if got := observedRequestKinds(map[string]string{"ldaps": status}); !slices.Equal(got, []string{"windows_ldaps"}) {
			t.Errorf("status %q: %v", status, got)
		}
	}
	for _, status := range []string{"unsupported", "unavailable", "absent", "", "READ"} {
		if got := observedRequestKinds(map[string]string{"iis": status, "sstp": status}); len(got) != 0 {
			t.Errorf("status %q offered %v", status, got)
		}
	}
	if got := observedRequestKinds(nil); len(got) != 0 {
		t.Errorf("empty coverage offered %v", got)
	}
	// Every offered hint is one the channel accepts for Windows.
	for _, d := range observedRequestKinds(all) {
		if !ValidRequestDestination("windows", d) {
			t.Errorf("offered %q is refused", d)
		}
	}
}

func TestDiscoveryCoverageKeys(t *testing.T) {
	t.Parallel()
	baseline := []string{"personal_store", "iis", "http_sys", "rdgw", "rdp_listener", "winrm_https", "ldaps", "sstp", "rds_role"}
	complete := func() *Discovery {
		d := &Discovery{Coverage: map[string]string{}, Uses: []CertificateUse{}}
		for _, k := range baseline {
			d.Coverage[k] = "read"
		}
		return d
	}
	op := Operation{Kind: Inventory}
	if !complete().valid(op) {
		t.Fatal("complete Windows coverage refused")
	}
	for _, k := range baseline {
		d := complete()
		delete(d.Coverage, k)
		if d.valid(op) {
			t.Errorf("coverage without %q accepted", k)
		}
	}
	for _, k := range []string{"adfs", "exchange", "tomcat"} {
		d := complete()
		d.Coverage[k] = "partial"
		if !d.valid(op) {
			t.Errorf("optional coverage %q refused", k)
		}
	}
	for _, k := range []string{"windows_store", "windows_ldaps", "nginx", "IIS", ""} {
		d := complete()
		d.Coverage[k] = "read"
		if d.valid(op) {
			t.Errorf("unknown coverage key %q accepted", k)
		}
	}
}
