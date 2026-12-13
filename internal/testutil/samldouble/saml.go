// Package samldouble is a Microsoft Entra ID shaped SAML 2.0 identity provider
// for tests. It signs real responses with a key generated at test time, so the
// service provider checks them exactly as it checks Entra's. It makes no
// network calls and keeps no state between responses.
package samldouble

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	"github.com/crewjam/saml/testsaml"
	dsig "github.com/russellhaering/goxmldsig"
)

// Attribute names Entra uses in its SAML tokens.
const (
	TenantClaim   = "http://schemas.microsoft.com/identity/claims/tenantid"
	ObjectClaim   = "http://schemas.microsoft.com/identity/claims/objectidentifier"
	NameClaim     = "http://schemas.microsoft.com/identity/claims/displayname"
	RoleClaim     = "http://schemas.microsoft.com/ws/2008/06/identity/claims/role"
	GroupClaim    = "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups"
	OverageClaim  = "http://schemas.microsoft.com/claims/groups.link"
	providerClaim = "http://schemas.microsoft.com/identity/claims/identityprovider"
)

// IdP signs Entra-shaped responses for one tenant.
type IdP struct {
	Tenant string
	key    *rsa.PrivateKey
	cert   *x509.Certificate
}

// New makes an identity provider for tenant with a fresh RSA 2048 key and a
// self-signed certificate valid from a day before now for a year.
func New(t testing.TB, tenant string, now time.Time) *IdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()),
		Subject:      pkix.Name{CommonName: "Microsoft Azure Federated SSO Certificate (test)"},
		NotBefore:    now.Add(-24 * time.Hour),
		NotAfter:     now.Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &IdP{Tenant: tenant, key: key, cert: cert}
}

// CertificatePEM is the signing certificate as Entra offers it for download
// ("Certificate (Base64)"): the value to pin in the service provider.
func (p *IdP) CertificatePEM() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.cert.Raw}))
}

// Issuer is the entity id Entra signs as for this tenant.
func (p *IdP) Issuer() string { return "https://sts.windows.net/" + p.Tenant + "/" }

// Login is what one response says. RequestID, EntityID, ACS, ObjectID and
// IssueInstant are required; the rest have Entra's defaults.
type Login struct {
	RequestID string // InResponseTo of the Response and the bearer confirmation
	EntityID  string // the only Audience
	ACS       string // Destination and Recipient
	ObjectID  string
	Name      string
	Roles     []string
	Groups    []string
	// GroupsOverage replaces the groups attribute by Entra's groups.link.
	GroupsOverage bool
	// IssueInstant is when the response is made (use the test clock).
	IssueInstant time.Time
	// AuthnInstant is when the person signed in; IssueInstant if zero.
	AuthnInstant time.Time
	// TenantID is the tenantid attribute; the IdP's tenant if empty.
	TenantID string
	// SignResponse signs the Response instead of the Assertion; with
	// SignBoth, both.
	SignResponse, SignBoth bool
	// Status, if set, makes an error response without an assertion, for
	// example "urn:oasis:names:tc:SAML:2.0:status:Responder".
	Status string
	// Mutate changes the assertion before it is signed.
	Mutate func(*saml.Assertion)
}

// XML is the signed Response document.
func (p *IdP) XML(t testing.TB, l Login) []byte {
	t.Helper()
	if l.AuthnInstant.IsZero() {
		l.AuthnInstant = l.IssueInstant
	}
	if l.TenantID == "" {
		l.TenantID = p.Tenant
	}
	issue := l.IssueInstant.UTC().Truncate(time.Millisecond)
	resp := &saml.Response{
		ID:           "_" + random(t),
		InResponseTo: l.RequestID,
		Version:      "2.0",
		IssueInstant: issue,
		Destination:  l.ACS,
		Issuer:       &saml.Issuer{Value: p.Issuer()},
		Status:       saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}},
	}
	if l.Status != "" {
		resp.Status.StatusCode.Value = l.Status
		return p.finish(t, resp, l.SignResponse || l.SignBoth)
	}
	a := &saml.Assertion{
		ID:           "_" + random(t),
		IssueInstant: issue,
		Version:      "2.0",
		Issuer:       saml.Issuer{Value: p.Issuer()},
		Subject: &saml.Subject{
			NameID: &saml.NameID{Format: string(saml.EmailAddressNameIDFormat), Value: "person@contoso.example"},
			SubjectConfirmations: []saml.SubjectConfirmation{{
				Method: "urn:oasis:names:tc:SAML:2.0:cm:bearer",
				SubjectConfirmationData: &saml.SubjectConfirmationData{
					InResponseTo: l.RequestID,
					NotOnOrAfter: issue.Add(5 * time.Minute),
					Recipient:    l.ACS,
				},
			}},
		},
		Conditions: &saml.Conditions{
			NotBefore:            issue.Add(-5 * time.Minute),
			NotOnOrAfter:         issue.Add(time.Hour + 5*time.Minute),
			AudienceRestrictions: []saml.AudienceRestriction{{Audience: saml.Audience{Value: l.EntityID}}},
		},
		AttributeStatements: []saml.AttributeStatement{{Attributes: p.attributes(l)}},
		AuthnStatements: []saml.AuthnStatement{{
			AuthnInstant: l.AuthnInstant.UTC().Truncate(time.Millisecond),
			SessionIndex: "_" + random(t),
			AuthnContext: saml.AuthnContext{AuthnContextClassRef: &saml.AuthnContextClassRef{
				Value: "urn:oasis:names:tc:SAML:2.0:ac:classes:Password"}},
		}},
	}
	if l.Mutate != nil {
		l.Mutate(a)
	}
	if !l.SignResponse || l.SignBoth {
		a.Signature = p.signature(t, a.Element())
	}
	resp.Assertion = a
	return p.finish(t, resp, l.SignResponse || l.SignBoth)
}

// Response is the base64 value of the SAMLResponse form field.
func (p *IdP) Response(t testing.TB, l Login) string {
	t.Helper()
	return base64.StdEncoding.EncodeToString(p.XML(t, l))
}

// Form is the HTTP-POST body Entra's page submits to the ACS.
func (p *IdP) Form(t testing.TB, l Login, relayState string) url.Values {
	t.Helper()
	v := url.Values{"SAMLResponse": {p.Response(t, l)}}
	if relayState != "" {
		v.Set("RelayState", relayState)
	}
	return v
}

// Request is what an HTTP-Redirect sign-in URL asks of Entra.
type Request struct {
	Endpoint    string // scheme, host and path the browser is sent to
	ID          string
	Issuer      string
	ACS         string
	Destination string
	Binding     string
	ForceAuthn  bool
	RelayState  string
	Signed      bool // SigAlg or Signature present
}

// ParseRequest decodes a redirect URL made by the service provider.
func ParseRequest(t testing.TB, redirect string) Request {
	t.Helper()
	u, err := url.Parse(redirect)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := testsaml.ParseRedirectRequest(u)
	if err != nil {
		t.Fatal(err)
	}
	var r saml.AuthnRequest
	if err := xml.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	out := Request{
		Endpoint: (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String(),
		ID:       r.ID, ACS: r.AssertionConsumerServiceURL, Destination: r.Destination, Binding: r.ProtocolBinding,
		ForceAuthn: r.ForceAuthn != nil && *r.ForceAuthn, RelayState: q.Get("RelayState"),
		Signed: q.Has("SigAlg") || q.Has("Signature") || r.Signature != nil,
	}
	if r.Issuer != nil {
		out.Issuer = r.Issuer.Value
	}
	return out
}

func (p *IdP) attributes(l Login) []saml.Attribute {
	one := func(name, v string) saml.Attribute {
		return saml.Attribute{Name: name, Values: []saml.AttributeValue{{Value: v}}}
	}
	many := func(name string, vs []string) saml.Attribute {
		a := saml.Attribute{Name: name}
		for _, v := range vs {
			a.Values = append(a.Values, saml.AttributeValue{Value: v})
		}
		return a
	}
	out := []saml.Attribute{one(TenantClaim, l.TenantID), one(ObjectClaim, l.ObjectID)}
	if l.Name != "" {
		out = append(out, one(NameClaim, l.Name))
	}
	out = append(out, one(providerClaim, p.Issuer()))
	if len(l.Roles) > 0 {
		out = append(out, many(RoleClaim, l.Roles))
	}
	switch {
	case l.GroupsOverage:
		out = append(out, one(OverageClaim, "https://graph.windows.net/"+l.TenantID+"/users/"+l.ObjectID+"/getMemberObjects"))
	case len(l.Groups) > 0:
		out = append(out, many(GroupClaim, l.Groups))
	}
	return out
}

func (p *IdP) finish(t testing.TB, resp *saml.Response, sign bool) []byte {
	t.Helper()
	if sign {
		resp.Signature = p.signature(t, resp.Element())
	}
	doc := etree.NewDocument()
	doc.SetRoot(resp.Element())
	var b bytes.Buffer
	if _, err := doc.WriteTo(&b); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// signature is an enveloped RSA-SHA256 signature with exclusive c14n, the
// way Entra signs; the caller puts it after the Issuer.
func (p *IdP) signature(t testing.TB, el *etree.Element) *etree.Element {
	t.Helper()
	ctx := dsig.NewDefaultSigningContext(dsig.TLSCertKeyStore(tls.Certificate{
		Certificate: [][]byte{p.cert.Raw}, PrivateKey: p.key}))
	ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	if err := ctx.SetSignatureMethod(dsig.RSASHA256SignatureMethod); err != nil {
		t.Fatal(err)
	}
	signed, err := ctx.SignEnveloped(el)
	if err != nil {
		t.Fatal(err)
	}
	return signed.Child[len(signed.Child)-1].(*etree.Element)
}

func random(t testing.TB) string {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}
