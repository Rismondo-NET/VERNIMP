package authn_test

import (
	"encoding/pem"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/idfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
)

func TestValidateSplitSAMLSettings(t *testing.T) {
	tenant := idfixture.UUID(101)
	group := idfixture.UUID(102)
	const origin = "https://console.example.test:8443"
	const acs = origin + authn.SignInCallbackPath
	now := time.Date(2031, 2, 3, 4, 5, 6, 0, time.UTC)
	clk := clock.NewFake(now)
	cert := samldouble.New(t, tenant, now).CertificatePEM()
	base := store.SignInSettings{Active: true, Protocol: store.SignInProtocolSAML, Version: 4,
		Updated: now.Add(-time.Hour), TenantID: tenant, SAMLEntityID: "https://audience.example.test/application",
		SAMLSigningCertificate: cert, LocalSignIn: store.LocalSignInBreakGlass,
		SessionMinutes: store.DefaultSessionMinutes, LoginLabel: "Anmeldung Ä"}
	check := func(t *testing.T, s store.SignInSettings, redirect string, c clock.Clock, want error) {
		t.Helper()
		before := s
		if s.Roles != nil {
			policy := *s.Roles
			policy.Groups = slices.Clone(policy.Groups)
			before.Roles = &policy
		}
		if err := authn.ValidateSplitSAMLSettings(s, redirect, c); err != want {
			t.Fatal("unexpected staging validation result")
		}
		if !reflect.DeepEqual(s, before) {
			t.Fatal("validation changed the expected settings")
		}
	}
	t.Run("legacy policy", func(t *testing.T) { check(t, base, acs, clk, nil) })
	t.Run("explicit app roles", func(t *testing.T) {
		s := base
		s.Roles = &store.EntraRoles{AppRoles: true, Groups: []store.GroupRole{}}
		s.SessionMinutes, s.LocalSignIn, s.LoginLabel = authn.MinSessionMinutes, store.LocalSignInAll, ""
		check(t, s, "https://[2001:db8::1]"+authn.SignInCallbackPath, clk, nil)
	})
	mapping := func() store.SignInSettings {
		s := base
		s.Roles = &store.EntraRoles{GroupMapping: true, Groups: []store.GroupRole{{Group: group, DisplayName: "Fixture A", Role: "viewer"}}}
		s.SessionMinutes = authn.MaxSessionMinutes
		return s
	}
	t.Run("group policy", func(t *testing.T) { check(t, mapping(), acs, clk, nil) })
	t.Run("saved mappings", func(t *testing.T) {
		s := mapping()
		s.Roles.AppRoles, s.Roles.GroupMapping = true, false
		check(t, s, acs, clk, nil)
		s.Roles.Groups[0].DisplayName += " "
		check(t, s, acs, clk, store.ErrConflict)
	})
	for _, tc := range []struct {
		name         string
		groups       int
		active, apps bool
		want         error
	}{
		{"32 groups", 32, true, false, nil},
		{"33 groups", 33, true, false, store.ErrConflict},
		{"29 groups plus apps", 29, true, true, nil},
		{"30 groups plus apps", 30, true, true, store.ErrConflict},
		{"32 groups plus apps", 32, true, true, store.ErrConflict},
		{"32 inactive groups plus apps", 32, false, true, nil},
		{"33 inactive groups plus apps", 33, false, true, store.ErrConflict},
	} {
		t.Run("capacity/"+tc.name, func(t *testing.T) {
			s := base
			s.Roles = &store.EntraRoles{GroupMapping: tc.active, AppRoles: tc.apps}
			for i := range tc.groups {
				s.Roles.Groups = append(s.Roles.Groups, store.GroupRole{
					Group: idfixture.UUID(50 + uint32(i)), DisplayName: "Readers", Role: "viewer",
				})
			}
			check(t, s, acs, clk, tc.want)
		})
	}
	t.Run("null group list", func(t *testing.T) {
		s := base
		s.Roles = &store.EntraRoles{AppRoles: true}
		check(t, s, acs, clk, store.ErrConflict)
	})
	t.Run("bare certificate", func(t *testing.T) {
		s := base
		block, rest := pem.Decode([]byte(cert))
		if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
			t.Fatal("expected one test certificate")
		}
		// Keep the PEM body's line wrapping and final newline.
		lines := strings.SplitAfter(strings.TrimSuffix(cert, "\n"), "\n")
		s.SAMLSigningCertificate = strings.Join(lines[1:len(lines)-1], "")
		check(t, s, acs, clk, store.ErrConflict)
	})
	t.Run("missing clock", func(t *testing.T) { check(t, base, acs, nil, store.ErrConflict) })
	t.Run("not yet valid", func(t *testing.T) {
		s := base
		s.Updated = now.Add(-48 * time.Hour)
		check(t, s, acs, clock.NewFake(now.Add(-25*time.Hour)), store.ErrConflict)
	})
	t.Run("expired on recheck", func(t *testing.T) {
		c := clock.NewFake(now)
		check(t, base, acs, c, nil)
		c.Advance(366 * 24 * time.Hour)
		check(t, base, acs, c, store.ErrConflict)
	})
	for name, redirect := range map[string]string{
		"missing": "", "relative": authn.SignInCallbackPath, "no host": "https://:443" + authn.SignInCallbackPath,
		"http": "http://console.example.test" + authn.SignInCallbackPath, "origin": origin,
		"different route": origin + authn.SignInStartPath, "prefix": origin + "/other" + authn.SignInCallbackPath,
		"encoded route": strings.Replace(acs, "/api/", "/%61pi/", 1), "empty query": acs + "?",
		"query": acs + "?x=1", "fragment": acs + "#test", "userinfo": "https://sample@console.example.test" + authn.SignInCallbackPath,
		"empty port":   "https://console.example.test:" + authn.SignInCallbackPath,
		"invalid port": "https://console.example.test:65536" + authn.SignInCallbackPath,
	} {
		t.Run("ACS/"+name, func(t *testing.T) { check(t, base, redirect, clk, store.ErrConflict) })
	}
	for name, change := range map[string]func(*store.SignInSettings){
		"inactive":              func(s *store.SignInSettings) { s.Active = false },
		"other protocol":        func(s *store.SignInSettings) { s.Protocol = store.SignInProtocolOIDC },
		"missing protocol":      func(s *store.SignInSettings) { s.Protocol = "" },
		"version":               func(s *store.SignInSettings) { s.Version = 0 },
		"missing time":          func(s *store.SignInSettings) { s.Updated = time.Time{} },
		"submillisecond":        func(s *store.SignInSettings) { s.Updated = s.Updated.Add(time.Nanosecond) },
		"future":                func(s *store.SignInSettings) { s.Updated = now.Add(time.Millisecond) },
		"tenant case":           func(s *store.SignInSettings) { s.TenantID = strings.ToUpper(tenant) },
		"tenant space":          func(s *store.SignInSettings) { s.TenantID += " " },
		"invalid tenant":        func(s *store.SignInSettings) { s.TenantID = "fixture" },
		"missing policy":        func(s *store.SignInSettings) { s.LocalSignIn = "" },
		"invalid policy":        func(s *store.SignInSettings) { s.LocalSignIn = "unknown" },
		"missing minutes":       func(s *store.SignInSettings) { s.SessionMinutes = 0 },
		"short":                 func(s *store.SignInSettings) { s.SessionMinutes = authn.MinSessionMinutes - 1 },
		"long":                  func(s *store.SignInSettings) { s.SessionMinutes++ },
		"label drift":           func(s *store.SignInSettings) { s.LoginLabel += " " },
		"label length":          func(s *store.SignInSettings) { s.LoginLabel = strings.Repeat("ä", 49) },
		"label encoding":        func(s *store.SignInSettings) { s.LoginLabel = "\xff" },
		"entity scheme":         func(s *store.SignInSettings) { s.SAMLEntityID = "urn:example:test" },
		"entity length":         func(s *store.SignInSettings) { s.SAMLEntityID += strings.Repeat("a", 512) },
		"entity space":          func(s *store.SignInSettings) { s.SAMLEntityID += " " },
		"entity query":          func(s *store.SignInSettings) { s.SAMLEntityID += "?x" },
		"entity encoding":       func(s *store.SignInSettings) { s.SAMLEntityID += "\xff" },
		"missing certificate":   func(s *store.SignInSettings) { s.SAMLSigningCertificate = "" },
		"invalid certificate":   func(s *store.SignInSettings) { s.SAMLSigningCertificate = "fixture" },
		"multiple certificates": func(s *store.SignInSettings) { s.SAMLSigningCertificate += cert },
		"PEM line endings":      func(s *store.SignInSettings) { s.SAMLSigningCertificate = strings.ReplaceAll(cert, "\n", "\r\n") },
		"PEM whitespace":        func(s *store.SignInSettings) { s.SAMLSigningCertificate = strings.TrimSpace(cert) },
		"client":                func(s *store.SignInSettings) { s.ClientID = tenant },
		"current reference":     func(s *store.SignInSettings) { s.SecretID = "fixture" },
		"current certificate":   func(s *store.SignInSettings) { s.CertificatePEM = cert },
		"pending reference":     func(s *store.SignInSettings) { s.PendingSecretID = "fixture" },
		"pending certificate":   func(s *store.SignInSettings) { s.PendingCertificatePEM = cert },
		"test reference":        func(s *store.SignInSettings) { s.TestedSecretID = "fixture" },
		"test redirect":         func(s *store.SignInSettings) { s.TestedRedirectURI = acs },
		"test subject":          func(s *store.SignInSettings) { s.TestedSubject = group },
		"test time":             func(s *store.SignInSettings) { s.Tested = now },
		"no role source":        func(s *store.SignInSettings) { s.Roles.GroupMapping = false },
		"empty mapping":         func(s *store.SignInSettings) { s.Roles.Groups = nil },
		"group case":            func(s *store.SignInSettings) { s.Roles.Groups[0].Group = strings.ToUpper(group) },
		"group label drift":     func(s *store.SignInSettings) { s.Roles.Groups[0].DisplayName += " " },
		"group encoding":        func(s *store.SignInSettings) { s.Roles.Groups[0].DisplayName = "\xff" },
		"group role":            func(s *store.SignInSettings) { s.Roles.Groups[0].Role = "unknown" },
		"duplicate":             func(s *store.SignInSettings) { s.Roles.Groups = append(s.Roles.Groups, s.Roles.Groups[0]) },
	} {
		t.Run(name, func(t *testing.T) {
			s := mapping()
			change(&s)
			check(t, s, acs, clk, store.ErrConflict)
		})
	}
}
