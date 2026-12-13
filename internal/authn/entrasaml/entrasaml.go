// Package entrasaml signs people in with Microsoft Entra ID over SAML 2.0: one
// tenant, service-provider initiated, the request sent with HTTP-Redirect and
// the response posted to an HTTPS assertion consumer service.
//
// The XML, its signature and the SAML conditions are checked by
// github.com/crewjam/saml (with goxmldsig) against one manually pinned Entra
// signing certificate, at the time of the injected clock. This package then
// requires that the signed assertion says exactly what this sign-in expects:
// one audience, one bearer confirmation for this request and ACS, this tenant,
// an object id, one authentication statement and, when asked, a fresh sign-in.
// IdP-initiated responses are refused. Nothing the provider sent is put into
// an error.
package entrasaml

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/crewjam/saml"
	dsig "github.com/russellhaering/goxmldsig"

	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

// Attribute names of Entra's SAML token.
const (
	claimTenant  = "http://schemas.microsoft.com/identity/claims/tenantid"
	claimObject  = "http://schemas.microsoft.com/identity/claims/objectidentifier"
	claimName    = "http://schemas.microsoft.com/identity/claims/displayname"
	claimRole    = "http://schemas.microsoft.com/ws/2008/06/identity/claims/role"
	claimGroup   = "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups"
	claimOverage = "http://schemas.microsoft.com/claims/groups.link"

	bearer = "urn:oasis:names:tc:SAML:2.0:cm:bearer"

	// authSkew is all that is granted to the age of a sign-in beyond the time
	// the flow took, as for OpenID Connect.
	authSkew = 5 * time.Second
	// maxResponse bounds the base64 form field before anything is decoded.
	maxResponse = 256 << 10
	minKeyBits  = 2048
)

var requestIDPattern = regexp.MustCompile(`^_[A-Za-z0-9_-]{22,128}$`)

// Config is one Entra enterprise application set up for SAML sign-in.
type Config struct {
	// Tenant is the directory id (lower case UUID).
	Tenant string
	// EntityID is the Identifier (Entity ID) of the application in Entra and
	// the only audience accepted.
	EntityID string
	// ACS is the Reply URL (Assertion Consumer Service URL): absolute HTTPS.
	ACS string
	// SigningCertificate is Entra's SAML signing certificate, PEM as
	// downloaded ("Certificate (Base64)") or base64 DER. It is the only key
	// trusted; federation metadata is never fetched.
	SigningCertificate string
	Clock              clock.Clock
}

// Issuer is the entity id Entra signs as for a tenant.
func Issuer(tenant string) string { return "https://sts.windows.net/" + tenant + "/" }

// LoginURL is the fixed SAML endpoint of a tenant.
func LoginURL(tenant string) string { return "https://login.microsoftonline.com/" + tenant + "/saml2" }

func setting(name, problem string) *entraid.Problem {
	return &entraid.Problem{Code: entraid.NotConfigured, Detail: map[string]any{"setting": name, "problem": problem}}
}

// Validate checks the settings. It reads the clock to refuse an expired or not
// yet valid signing certificate.
func (c Config) Validate() error {
	_, err := c.certificate()
	return err
}

func (c Config) certificate() (*x509.Certificate, error) {
	if c.Clock == nil {
		return nil, setting("clock", "missing")
	}
	if !entraid.ValidID(c.Tenant) {
		return nil, setting("tenant", "not a directory id")
	}
	if err := checkEntityID(c.EntityID); err != nil {
		return nil, err
	}
	if err := checkACS(c.ACS); err != nil {
		return nil, err
	}
	cert, err := parseCertificate(c.SigningCertificate)
	if err != nil {
		return nil, err
	}
	now := c.Clock.Now()
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return nil, &entraid.Problem{Code: entraid.NotConfigured, Detail: map[string]any{
			"setting": "signing_certificate", "problem": "outside its validity period",
			"not_before": cert.NotBefore.UTC(), "not_after": cert.NotAfter.UTC()}}
	}
	return cert, nil
}

func checkEntityID(s string) error {
	u, err := url.Parse(s)
	switch {
	case s == "" || len(s) > 1024 || strings.IndexFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0:
		return setting("entity_id", "missing or not a URI")
	case err != nil || u.Scheme == "" || (u.Host == "" && u.Opaque == "" && u.Path == ""):
		return setting("entity_id", "not an absolute URI")
	}
	return nil
}

func checkACS(s string) error {
	u, err := url.Parse(s)
	switch {
	case err != nil || s == "" || len(s) > 1024:
		return setting("acs", "not a URL")
	case u.Scheme != "https" || u.Host == "" || u.Opaque != "":
		return setting("acs", "not an absolute HTTPS URL")
	case u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.ForceQuery:
		return setting("acs", "carries user information, a query or a fragment")
	case u.String() != s:
		return setting("acs", "not in canonical form")
	}
	return nil
}

// CertificatePEM validates the application and returns its single signing
// certificate in the form stored and compared across sign-in tests.
func (c Config) CertificatePEM() (string, error) {
	cert, err := c.certificate()
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})), nil
}

func parseCertificate(s string) (*x509.Certificate, error) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 16384 {
		return nil, setting("signing_certificate", "missing or too large")
	}
	var der []byte
	if strings.HasPrefix(s, "-----BEGIN") {
		block, rest := pem.Decode([]byte(s))
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) > 0 || len(rest) != 0 || strings.Count(s, "-----BEGIN") != 1 {
			return nil, setting("signing_certificate", "not exactly one PEM certificate")
		}
		der = block.Bytes
	} else {
		var err error
		if der, err = base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), "")); err != nil {
			return nil, setting("signing_certificate", "not PEM or base64")
		}
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, setting("signing_certificate", "not a certificate")
	}
	key, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok || key.N.BitLen() < minKeyBits {
		return nil, setting("signing_certificate", "not an RSA key of at least 2048 bits")
	}
	return cert, nil
}

// ValidRequestID reports whether id can name a request: an underscore and at
// least 22 characters of [A-Za-z0-9_-] (128 random bits in base64url).
func ValidRequestID(id string) bool { return requestIDPattern.MatchString(id) }

// serviceProvider is the library's view of c at now. The clock is frozen at
// one reading of the injected clock; nothing package-wide is changed.
func (c Config) serviceProvider(cert *x509.Certificate, now time.Time, fresh bool) (*saml.ServiceProvider, error) {
	acs, err := url.Parse(c.ACS)
	if err != nil {
		return nil, setting("acs", "not a URL")
	}
	pinned := base64.StdEncoding.EncodeToString(cert.Raw)
	sp := &saml.ServiceProvider{
		EntityID:                c.EntityID,
		AcsURL:                  *acs,
		IDPMetadata:             &saml.EntityDescriptor{EntityID: Issuer(c.Tenant)},
		IDPCertificate:          &pinned,
		AuthnNameIDFormat:       saml.UnspecifiedNameIDFormat,
		Clock:                   dsig.NewFakeClockAt(now),
		RejectSHA1Signatures:    true,
		RejectUnknownConditions: true,
		LimitRelayStateLength:   true,
	}
	if fresh {
		force := true
		sp.ForceAuthn = &force
	}
	return sp, nil
}

// Start returns the URL that sends the browser to Entra with an unsigned
// AuthnRequest named requestID, asking for the response at ACS by HTTP-POST.
// fresh sets ForceAuthn. relayState is at most 80 bytes.
func (c Config) Start(requestID, relayState string, fresh bool) (string, error) {
	cert, err := c.certificate()
	if err != nil {
		return "", err
	}
	if !ValidRequestID(requestID) {
		return "", &entraid.Problem{Code: entraid.Internal, Detail: map[string]any{"problem": "request id is not a random xs:ID"}}
	}
	if len(relayState) > saml.MaxRelayStateLength {
		return "", &entraid.Problem{Code: entraid.Internal, Detail: map[string]any{"problem": "relay state longer than 80 bytes"}}
	}
	sp, err := c.serviceProvider(cert, c.Clock.Now(), fresh)
	if err != nil {
		return "", err
	}
	req, err := sp.MakeAuthenticationRequest(LoginURL(c.Tenant), saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		return "", &entraid.Problem{Code: entraid.Internal, Detail: map[string]any{"problem": "request could not be made"}}
	}
	req.ID = requestID
	u, err := req.Redirect(relayState, sp)
	if err != nil {
		return "", &entraid.Problem{Code: entraid.Internal, Detail: map[string]any{"problem": "request could not be encoded"}}
	}
	return u.String(), nil
}

// Verify checks the SAMLResponse form field posted to the ACS for the request
// requestID, sent at started. fresh requires a sign-in made after started. The
// caller makes requestID single use.
func (c Config) Verify(ctx context.Context, response, requestID string, started time.Time, fresh bool) (entraid.Identity, error) {
	var none entraid.Identity
	cert, err := c.certificate()
	if err != nil {
		return none, err
	}
	if err := ctx.Err(); err != nil {
		return none, entraid.Refuse(entraid.Expired)
	}
	if !ValidRequestID(requestID) || started.IsZero() {
		return none, entraid.Refuse(entraid.Expired)
	}
	if response == "" || len(response) > maxResponse {
		return none, refuse(entraid.TokenInvalid, "size")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, response))
	if err != nil {
		return none, refuse(entraid.TokenInvalid, "encoding")
	}
	now := c.Clock.Now()
	sp, err := c.serviceProvider(cert, now, fresh)
	if err != nil {
		return none, err
	}
	a, err := sp.ParseXMLResponse(raw, []string{requestID}, sp.AcsURL)
	if err != nil {
		return none, classify(err)
	}
	return c.identity(a, requestID, now, started, fresh)
}

// identity maps the verified assertion. Everything read here was covered by
// the signature the library checked.
func (c Config) identity(a *saml.Assertion, requestID string, now, started time.Time, fresh bool) (entraid.Identity, error) {
	var none entraid.Identity
	if a.Issuer.Value != Issuer(c.Tenant) {
		return none, refuse(entraid.TokenIssuer, "issuer")
	}
	if a.Conditions == nil || len(a.Conditions.AudienceRestrictions) != 1 {
		return none, refuse(entraid.TokenAudience, "audience")
	}
	if aud := a.Conditions.AudienceRestrictions[0].AllAudiences(); len(aud) != 1 || aud[0].Value != c.EntityID {
		return none, refuse(entraid.TokenAudience, "audience")
	}
	if a.Subject == nil || len(a.Subject.SubjectConfirmations) != 1 {
		return none, refuse(entraid.TokenNonce, "subject_confirmation")
	}
	sc := a.Subject.SubjectConfirmations[0]
	switch {
	case sc.Method != bearer || sc.SubjectConfirmationData == nil:
		return none, refuse(entraid.TokenNonce, "subject_confirmation")
	case sc.SubjectConfirmationData.InResponseTo != requestID:
		return none, refuse(entraid.TokenNonce, "in_response_to")
	case sc.SubjectConfirmationData.Recipient != c.ACS:
		return none, refuse(entraid.TokenAudience, "recipient")
	}
	if a.IssueInstant.Before(started.Add(-entraid.Skew)) {
		return none, &entraid.Problem{Code: entraid.ClockSkew, Detail: map[string]any{"check": "issue_instant", "problem": "issued before this sign-in began"}}
	}

	attrs, ok := attributes(a)
	if !ok {
		return none, refuse(entraid.TokenInvalid, "attributes")
	}
	tenant, ok := single(attrs, claimTenant)
	switch {
	case !ok:
		return none, refuse(entraid.TokenIdentity, "tenant")
	case tenant != c.Tenant:
		return none, entraid.Refuse(entraid.WrongTenant)
	}
	object, ok := single(attrs, claimObject)
	if !ok || !entraid.ValidID(object) {
		return none, refuse(entraid.TokenIdentity, "object_id")
	}
	name, _ := single(attrs, claimName)
	out := entraid.Identity{
		Tenant: tenant, Subject: object, Name: displayName(name),
		Roles: attrs[claimRole], Groups: attrs[claimGroup], GroupsOverage: attrs[claimOverage] != nil,
	}
	if !nonEmpty(out.Roles) || !nonEmpty(out.Groups) {
		return none, refuse(entraid.TokenInvalid, "attributes")
	}

	if len(a.AuthnStatements) != 1 || a.AuthnStatements[0].AuthnInstant.IsZero() {
		return none, entraid.Refuse(entraid.AuthTimeMissing)
	}
	out.AuthTime = a.AuthnStatements[0].AuthnInstant.UTC()
	if out.AuthTime.After(now.Add(entraid.Skew)) {
		return none, &entraid.Problem{Code: entraid.ClockSkew, Detail: map[string]any{"check": "authn_instant"}}
	}
	// As for OpenID Connect: compare elapsed times on each clock, and if the
	// assertion is older than the slowest permitted provider clock, require a
	// recent AuthnInstant independently.
	if fresh && (a.IssueInstant.Sub(out.AuthTime) > now.Sub(started)+authSkew ||
		(a.IssueInstant.Before(now.Add(-entraid.Skew)) && out.AuthTime.Before(started.Add(-authSkew)))) {
		return none, entraid.Refuse(entraid.AuthNotFresh)
	}
	return out, nil
}

// attributes collects attribute values by name. An attribute that appears
// twice, or a value that is not plain text, makes the assertion unreadable.
func attributes(a *saml.Assertion) (map[string][]string, bool) {
	out := map[string][]string{}
	for _, st := range a.AttributeStatements {
		for _, at := range st.Attributes {
			if _, dup := out[at.Name]; dup {
				return nil, false
			}
			vs := make([]string, 0, len(at.Values))
			for _, v := range at.Values {
				if v.NameID != nil || v.Nil {
					return nil, false
				}
				vs = append(vs, v.Value)
			}
			out[at.Name] = vs
		}
	}
	return out, true
}

func single(attrs map[string][]string, name string) (string, bool) {
	vs := attrs[name]
	if len(vs) != 1 || vs[0] == "" {
		return "", false
	}
	return vs[0], true
}

func nonEmpty(vs []string) bool {
	for _, v := range vs {
		if strings.TrimSpace(v) == "" || len(v) > 256 {
			return false
		}
	}
	return true
}

// displayName keeps what can be shown: printable characters, at most 100.
func displayName(s string) string {
	out := make([]rune, 0, len(s))
	for _, r := range s {
		if unicode.IsPrint(r) {
			out = append(out, r)
		}
		if len(out) == 100 {
			break
		}
	}
	return strings.TrimSpace(string(out))
}

func refuse(code, check string) *entraid.Problem {
	return &entraid.Problem{Code: code, Detail: map[string]any{"check": check}}
}

// classify turns a library error into a Problem whose detail names only the
// kind of check that failed; the library's message, which quotes the
// response, is dropped.
func classify(err error) *entraid.Problem {
	var status saml.ErrBadStatus
	switch {
	case errors.As(err, &status):
		return refuse(entraid.ProviderRefused, "status")
	case errors.Is(err, saml.ErrUnsupported) && errors.Is(err, saml.ErrInvalidSignature):
		return refuse(entraid.TokenAlgorithm, "signature_algorithm")
	case errors.Is(err, saml.ErrCertificateNotValidNow):
		return refuse(entraid.TokenSignature, "certificate_validity")
	case errors.Is(err, saml.ErrInvalidSignature), errors.Is(err, saml.ErrUntrustedCertificate),
		errors.Is(err, saml.ErrInvalidCertificate), unsigned(err):
		return refuse(entraid.TokenSignature, "signature")
	case errors.Is(err, saml.ErrIssuerMismatch):
		return refuse(entraid.TokenIssuer, "issuer")
	case errors.Is(err, saml.ErrRequestIDMismatch):
		return refuse(entraid.TokenNonce, "in_response_to")
	case errors.Is(err, saml.ErrAudienceMismatch):
		return refuse(entraid.TokenAudience, "audience")
	case errors.Is(err, saml.ErrDestinationMismatch):
		return refuse(entraid.TokenAudience, "destination")
	case errors.Is(err, saml.ErrExpired), errors.Is(err, saml.ErrNotYetValid):
		return &entraid.Problem{Code: entraid.ClockSkew, Detail: map[string]any{"check": "validity_period"}}
	case errors.Is(err, saml.ErrDecryptionFailed):
		return refuse(entraid.TokenInvalid, "encrypted")
	default:
		return refuse(entraid.TokenInvalid, "structure")
	}
}

// unsigned reports the library's (unexported) error for a response in which
// neither the Response nor the Assertion carries a signature.
func unsigned(err error) bool {
	for e := err; e != nil; e = errors.Unwrap(e) {
		if e.Error() == "signature element not present" {
			return true
		}
	}
	return false
}
