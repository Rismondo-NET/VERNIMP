package authn

import (
	"context"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entrasaml"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// EntraOptions is also part of a directory administrator's exact confirmation.
type EntraOptions struct {
	Protocol               string  `json:"protocol,omitempty"`
	LoginLabel             *string `json:"loginLabel,omitempty"`
	SAMLEntityID           string  `json:"samlEntityId,omitempty"`
	SAMLSigningCertificate string  `json:"samlSigningCertificate,omitempty"`
}

func (f *Federation) saml(s store.SignInSettings) entrasaml.Config {
	return entrasaml.Config{Tenant: s.TenantID, EntityID: s.SAMLEntityID, ACS: f.RedirectURI, SigningCertificate: s.SAMLSigningCertificate, Clock: f.Service.Clock}
}

// SAML has no account picker. Retest the administrator interactively even
// when a browser already has a Microsoft session. Normal sign-in keeps SSO.
func freshSAML(purpose string) bool {
	return purpose == PurposeTest || confirms(purpose)
}

// Apply the same validation for preview and the transaction that saves the change.
// Keep an inactive issuer's details for switching back, but never its test.
func (f *Federation) applySettings(s *store.SignInSettings, tenant, client, local string, minutes int, roles *store.EntraRoles, opts EntraOptions) (bool, error) {
	if opts.Protocol == "" {
		if s.Protocol == store.SignInProtocolSAML {
			return false, settingConflict("select an explicit sign-in protocol before saving")
		}
		opts.Protocol = store.SignInProtocolOIDC
	}
	label := s.LoginLabel
	if opts.LoginLabel != nil {
		label = strings.TrimSpace(*opts.LoginLabel)
	}
	if utf8.RuneCountInString(label) > 48 || strings.IndexFunc(label, func(r rune) bool { return !unicode.IsPrint(r) }) != -1 {
		return false, settingInvalid("the sign-in button label must contain at most 48 printable characters")
	}
	changed := opts.Protocol != s.Protocol
	switch opts.Protocol {
	case store.SignInProtocolOIDC:
		if opts.SAMLEntityID != "" || opts.SAMLSigningCertificate != "" {
			return false, settingInvalid("use SAML settings only with SAML 2.0")
		}
	case store.SignInProtocolSAML:
		if client != "" {
			return false, settingInvalid("leave the OpenID Connect client ID empty for SAML")
		}
		entity := strings.TrimSpace(opts.SAMLEntityID)
		u, err := url.Parse(entity)
		if err != nil || len(entity) > 512 || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.ContainsAny(entity, "?#") {
			return false, settingInvalid("enter the exact HTTPS identifier of the SAML application without a query or fragment")
		}
		changed = changed || entity != s.SAMLEntityID
		s.SAMLEntityID = entity
		// SAML uses an audience, never an OAuth client ID.
		client = s.ClientID
	default:
		return false, settingInvalid("select OpenID Connect or SAML 2.0")
	}
	tenant, client, err := settingValues(tenant, client, local, minutes, opts.Protocol)
	if err != nil {
		return false, err
	}
	s.Protocol, s.LoginLabel = opts.Protocol, label
	if s.Protocol == store.SignInProtocolSAML {
		if f.RedirectURI == "" {
			return false, settingConflict("set the HTTPS console address before configuring SAML")
		}
		config := f.saml(*s)
		config.Tenant, config.SigningCertificate = tenant, opts.SAMLSigningCertificate
		cert, err := config.CertificatePEM()
		if err != nil {
			return false, settingInvalid("check the SAML identifier and upload one valid public Entra signing certificate in Base64 X.509 format")
		}
		changed = changed || cert != s.SAMLSigningCertificate
		s.SAMLSigningCertificate = cert
	}
	return configured(s, tenant, client, local, minutes, roles, changed), nil
}

func activeCredential(s store.SignInSettings) (string, string) {
	if s.Protocol == store.SignInProtocolSAML {
		if s.SAMLSigningCertificate == "" {
			return "", ""
		}
		return "saml:" + digest(s.SAMLSigningCertificate), s.SAMLSigningCertificate
	}
	return s.SecretID, s.CertificatePEM
}

func (f *Federation) identity(ctx context.Context, s store.SignInSettings, flow store.SignInFlow, in Callback) (entraid.Identity, error) {
	if s.Protocol == store.SignInProtocolSAML {
		id, _ := activeCredential(s)
		if id == "" || flow.CredentialID != id || in.SAMLResponse == "" || in.Code != "" || in.Error != "" {
			return entraid.Identity{}, entraid.Refuse(entraid.ProviderRefused)
		}
		return f.saml(s).Verify(ctx, in.SAMLResponse, "_"+derive(in.Cookie, "saml"), flow.Created, freshSAML(flow.Purpose))
	}
	if in.SAMLResponse != "" {
		return entraid.Identity{}, entraid.Refuse(entraid.ProviderRefused)
	}
	return f.oidcIdentity(ctx, s, flow, in)
}
