package cacatalogue

import (
	"net/url"
	"slices"
	"strings"
	"testing"
)

func TestEveryRowIsUsable(t *testing.T) {
	seen := map[string]bool{}
	directories := map[string]bool{}
	for _, e := range Default() {
		if e.ID == "" || e.Name == "" || seen[e.ID] {
			t.Errorf("row %+v: an id and a name, and the id only once", e)
		}
		seen[e.ID] = true
		if e.EAB != EABRequired && e.EAB != EABOptional && e.EAB != EABNone {
			t.Errorf("%s: eab %q", e.ID, e.EAB)
		}
		if e.Environment != "" && e.Environment != "production" && e.Environment != "staging" {
			t.Errorf("%s: environment %q", e.ID, e.Environment)
		}
		if !strings.HasPrefix(e.DocsURL, "https://") {
			t.Errorf("%s: no documentation link", e.ID)
		}
		if e.EAB != EABNone && e.EABHelp == "" {
			t.Errorf("%s: says nothing about where the EAB credentials come from", e.ID)
		}
		if e.DirectoryURL != "" {
			u, err := url.Parse(e.DirectoryURL)
			if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || directories[normal(e.DirectoryURL)] {
				t.Errorf("%s: use a unique public HTTPS directory without user information, query or fragment", e.ID)
			}
			directories[normal(e.DirectoryURL)] = true
		}
	}
	c := Default()
	if other, ok := c.ByID("other"); !ok || other.DirectoryURL != "" || other.EAB != EABOptional || c[len(c)-1].ID != other.ID {
		t.Errorf("the row for any ACME CA: %+v", other)
	}
}

// The requirement follows the address as well as the chosen row, however the
// address is written.
func TestRequiringFollowsTheDirectory(t *testing.T) {
	c := Catalogue{
		{ID: "needs", Name: "Needs", DirectoryURL: "https://acme.example.test/dir", EAB: EABRequired},
		{ID: "own", Name: "Own", EAB: EABRequired},
		{ID: "other", Name: "Other", EAB: EABOptional},
	}
	for _, url := range []string{"https://acme.example.test/dir", "https://ACME.Example.Test/dir/", "https://acme.example.test.:443/dir"} {
		if e, ok := c.Requiring("other", url); !ok || e.ID != "needs" {
			t.Errorf("%s under another row: not required", url)
		}
	}
	if e, ok := c.Requiring("own", "https://mine.example.test/dir"); !ok || e.ID != "own" {
		t.Error("a row without an address does not require")
	}
	for _, url := range []string{"https://acme.example.test:8443/dir", "https://acme.example.test/dir2", "https://other.example.test/dir", ""} {
		if _, ok := c.Requiring("other", url); ok {
			t.Errorf("%q: required", url)
		}
	}
}

func TestDefaultIsACopy(t *testing.T) {
	a := Default()
	a[0].EAB = EABRequired
	a[0].CAAIssuers[0] = "changed.test"
	if got := Default()[0]; got.EAB == EABRequired || got.CAAIssuers[0] == "changed.test" {
		t.Fatal("a caller changed the built-in table")
	}
}

// Known directories carry both checks even when the operator chooses a
// different preset. No DNS resolution or directory request is needed here.
func TestCommercialDirectoriesCarryEABAndCAA(t *testing.T) {
	c := Default()
	for _, tt := range []struct {
		id, directory string
		issuers       []string
	}{
		{"globalsign-atlas-emea", "https://emea.acme.atlas.globalsign.com/directory", []string{"globalsign.com"}},
		{"harica-flexible", "https://acme-v02.harica.gr/acme/directory", []string{"harica.gr"}},
		{"certum", "https://acme.certum.pl/directory", []string{"certum.pl", "certum.eu"}},
	} {
		t.Run(tt.id, func(t *testing.T) {
			e, ok := c.ByID(tt.id)
			if !ok || e.Environment != "production" || e.DirectoryURL != tt.directory || e.EAB != EABRequired {
				t.Fatalf("unexpected preset: %+v", e)
			}
			alias := tt.directory + "/"
			if got, required := c.Requiring("other", alias); !required || got.ID != tt.id {
				t.Error("custom profile bypassed EAB for a known directory")
			}
			got := c.CAAEntry("vault-pki", alias, true)
			if got.ID != tt.id || got.CAAExempt || !slices.Equal(got.CAAIssuers, tt.issuers) {
				t.Errorf("wrong CAA policy for known directory: %+v", got)
			}
			if _, found := c.ByDirectory(tt.directory + "-other"); found {
				t.Error("another directory inherited this preset")
			}
		})
	}
}

// A hosted ACME service can route orders to different issuing authorities.
// Neither its name nor a conflicting preset identifies the eventual issuer.
func TestHostedAutomationServiceKeepsIssuerUnknown(t *testing.T) {
	c := Default()
	const directory = "https://one.digicert.com/mpki/api/v1/acme/v2/directory"
	e, ok := c.ByID("digicert-tlm")
	if !ok || e.DirectoryURL != directory || e.Environment != "production" || e.EAB != EABRequired {
		t.Fatalf("unexpected hosted automation preset: %+v", e)
	}
	alias := "https://ONE.DigiCert.com.:443/mpki/api/v1/acme/v2/directory/"
	if got, required := c.Requiring("other", alias); !required || got.ID != e.ID {
		t.Error("pasting the directory under Other bypassed EAB")
	}
	if got := c.CAAEntry("digicert", alias, true); got.ID != e.ID || got.CAAExempt || len(got.CAAIssuers) != 0 {
		t.Errorf("hosted service inherited CertCentral CAA authority: %+v", got)
	}
	if _, ok := c.ByDirectory(directory + "-unrelated"); ok {
		t.Error("another directory inherited hosted automation settings")
	}
}

func TestACMPreapprovedEndpoint(t *testing.T) {
	c := Default()
	const directory = "https://acme.example.test/customer/directory"
	e, ok := c.ByID("aws-acm")
	if !ok || e.DirectoryURL != "" || e.Environment != "production" || e.EAB != EABRequired {
		t.Fatalf("unexpected ACM preset: %+v", e)
	}
	if got, required := c.Requiring(e.ID, directory); !required || got.ID != e.ID {
		t.Error("ACM endpoint did not require a binding")
	}
	want := []string{"amazon.com", "amazontrust.com", "awstrust.com", "amazonaws.com"}
	if got := c.CAAEntry(e.ID, directory, true); got.CAAExempt || !slices.Equal(got.CAAIssuers, want) {
		t.Errorf("unexpected Amazon Trust Services CAA policy: %+v", got)
	}
	if got := c.CAAEntry(e.ID, "https://one.digicert.com/mpki/api/v1/acme/v2/directory", true); got.ID != "digicert-tlm" || len(got.CAAIssuers) != 0 {
		t.Errorf("ACM selection overrode a known directory: %+v", got)
	}
}

func TestCustomCatalogueRowsCannotGrantTrust(t *testing.T) {
	c := Default()
	for _, tt := range []struct{ id, environment, eab string }{
		{"step-ca", "", EABOptional},
		{"vault-pki", "", EABOptional},
		{"ejbca", "", EABOptional},
		{"openbao-pki", "", EABOptional},
		{"caddy", "", EABNone},
		{"redhat-idm", "", EABNone},
		{"cyberark", "production", EABRequired},
		{"securitls", "production", EABRequired},
		{"keyfactor-acme", "", EABRequired},
		{"swisssign-horizon", "", EABOptional},
		{"appviewx", "", EABOptional},
	} {
		t.Run(tt.id, func(t *testing.T) {
			const directory = "https://ca.example.test/tenant/dir"
			e, ok := c.ByID(tt.id)
			if !ok || e.DirectoryURL != "" || e.Environment != tt.environment || e.EAB != tt.eab {
				t.Fatalf("unexpected custom directory preset: %+v", e)
			}
			if got := c.CAAEntry(tt.id, directory, true); got.ID != tt.id || got.CAAExempt || len(got.CAAIssuers) != 0 {
				t.Errorf("label granted CAA authority over a custom address: %+v", got)
			}
			if _, required := c.Requiring(tt.id, directory); required != (tt.eab == EABRequired) {
				t.Errorf("EAB required = %v for custom directory", required)
			}
			if got, required := c.Requiring(tt.id, "https://acme.zerossl.com/v2/DV90"); !required || got.ID != "zerossl" {
				t.Error("custom label bypassed EAB for a known directory")
			}
		})
	}
}

func TestCAAInternalAndUnsavedProfilesDiffer(t *testing.T) {
	catalogue := Default()
	if got := catalogue.CAAEntry("", "", true); !got.CAAExempt {
		t.Fatal("a saved private CA requires no CAA check")
	}
	if got := catalogue.CAAEntry("", "", false); got.CAAExempt || len(got.CAAIssuers) != 0 {
		t.Fatal("an unsaved draft did not select a CA")
	}
	if got := catalogue.CAAEntry("other", "https://acme-v02.api.letsencrypt.org/directory", true); len(got.CAAIssuers) != 1 || got.CAAIssuers[0] != "letsencrypt.org" {
		t.Fatal("a public directory retains its CAA identifier")
	}
}

// The comparison also decides which directories are configured staging ones, so
// an IPv6 address and its port must not run together.
func TestSameDirectoryKeepsAnIPv6AddressApartFromThePort(t *testing.T) {
	if SameDirectory("https://[fd00::1]:8443/dir", "https://[fd00::1:8443]/dir") {
		t.Error("two addresses compare equal")
	}
	if !SameDirectory("https://[FD00::1]:443/dir/", "https://[fd00::1]/dir") {
		t.Error("one address compares unequal")
	}
}
