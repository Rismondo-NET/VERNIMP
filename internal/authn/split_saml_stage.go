package authn

import (
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// ValidateSplitSAMLSettings checks an independently approved expectation before
// staging. Supply the app's actual RedirectURI, never a URL inferred from the
// entity ID or a previous test. This checks form, current validity and first
// tenant mapping capacity, not the installation or source row. It does not sign
// in or activate.
func ValidateSplitSAMLSettings(expected store.SignInSettings, acs string, clk clock.Clock) error {
	// An edit may omit local policy and duration or retain inactive credentials.
	// A complete staging expectation may do neither, nor carry a sign-in test.
	if clk == nil || !expected.Active || expected.Protocol != store.SignInProtocolSAML || expected.Version < 1 ||
		expected.Updated.IsZero() || !expected.Updated.Equal(store.T(store.Ms(expected.Updated))) || expected.Updated.After(clk.Now()) ||
		expected.LocalSignIn == "" || expected.SessionMinutes == 0 || !utf8.ValidString(expected.LoginLabel) ||
		!utf8.ValidString(expected.SAMLEntityID) || expected.ClientID != "" || expected.SecretID != "" || expected.CertificatePEM != "" ||
		expected.PendingSecretID != "" || expected.PendingCertificatePEM != "" || expected.TestedSecretID != "" ||
		expected.TestedRedirectURI != "" || expected.TestedSubject != "" || !expected.Tested.IsZero() {
		return store.ErrConflict
	}
	// entrasaml checks canonical HTTPS syntax. Additionally require the exact
	// console callback route, not another valid URL on the same origin.
	u, err := url.Parse(acs)
	if err != nil || u.Hostname() == "" || u.EscapedPath() != SignInCallbackPath || strings.HasSuffix(u.Host, ":") {
		return store.ErrConflict
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return store.ErrConflict
		}
	}
	roles, err := normalizeEntraRoles(expected.Roles)
	if err != nil {
		return store.ErrConflict
	}
	// PrepareMigrationAccess puts all enabled sources on the first tenant.
	// Saved groups still need validation even when they take no slots.
	const maxTenantMappings = 32 // store.CreateTenantRoleMapping per-target limit
	policy := EntraRolePolicy(expected)
	mappings := 0
	if policy.AppRoles {
		mappings += 3 // viewer, operator, admin
	}
	if policy.GroupMapping {
		mappings += len(policy.Groups)
	}
	if mappings > maxTenantMappings {
		return store.ErrConflict
	}
	for _, group := range policy.Groups {
		if !utf8.ValidString(group.DisplayName) {
			return store.ErrConflict
		}
	}
	// Run the same configuration and certificate checks as Configure, on a
	// copy without a store or provider. Even cosmetic edits would change the
	// expected bytes, so the access-change flag alone is not sufficient.
	f := Federation{RedirectURI: acs, Service: &Service{Clock: clk}}
	checked := expected
	opts := EntraOptions{Protocol: expected.Protocol, LoginLabel: &expected.LoginLabel,
		SAMLEntityID: expected.SAMLEntityID, SAMLSigningCertificate: expected.SAMLSigningCertificate}
	changed, err := f.applySettings(&checked, expected.TenantID, "", expected.LocalSignIn, expected.SessionMinutes, roles, opts)
	if err != nil || changed || !reflect.DeepEqual(checked, expected) {
		return store.ErrConflict
	}
	return nil
}
