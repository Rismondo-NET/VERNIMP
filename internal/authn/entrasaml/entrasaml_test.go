package entrasaml_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"

	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entrasaml"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
)

const (
	tenant   = "8c3a9b2e-4f1d-4e6a-9b7c-2d5e8f1a3c4b"
	other    = "1b2c3d4e-5f60-4a7b-8c9d-0e1f2a3b4c5d"
	object   = "5e1c9a7f-2b4d-4a8e-9c3f-7d1b6e2a4c90"
	entityID = "https://vernimp.example.net/saml"
	acs      = "https://vernimp.example.net/api/v1/auth/saml/acs"
	reqID    = "_Q2hlY2tlZEJ5VGhlTGlicmFyeTEyMzQ1Njc4OTA"
)

var t0 = time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)

type fixture struct {
	clk *clock.Fake
	idp *samldouble.IdP
	cfg entrasaml.Config
}

func setup(t *testing.T) *fixture {
	t.Helper()
	clk := clock.NewFake(t0)
	idp := samldouble.New(t, tenant, t0)
	return &fixture{clk: clk, idp: idp, cfg: entrasaml.Config{
		Tenant: tenant, EntityID: entityID, ACS: acs, SigningCertificate: idp.CertificatePEM(), Clock: clk}}
}

func (f *fixture) login() samldouble.Login {
	return samldouble.Login{RequestID: reqID, EntityID: entityID, ACS: acs, ObjectID: object, Name: "Alice‮ Example",
		Roles: []string{"Admin"}, Groups: []string{"0f3b5d7e-1a2c-4e6f-8b9d-3c5e7f9a1b2d"},
		IssueInstant: f.clk.Now().Add(20 * time.Second), AuthnInstant: f.clk.Now().Add(15 * time.Second)}
}

// verify answers l as if the browser came back 30 seconds after Start.
func (f *fixture) verify(t *testing.T, response string, fresh bool) (entraid.Identity, error) {
	t.Helper()
	started := f.clk.Now()
	f.clk.Advance(30 * time.Second)
	return f.cfg.Verify(context.Background(), response, reqID, started, fresh)
}

func wantProblem(t *testing.T, err error, code string, forbidden ...string) {
	t.Helper()
	var p *entraid.Problem
	if !errors.As(err, &p) {
		t.Fatalf("error %v is not a *entraid.Problem", err)
	}
	if p.Code != code {
		t.Fatalf("code %q (%v), want %q", p.Code, p.Detail, code)
	}
	if err.Error() != entraid.Message(code) {
		t.Fatalf("error text %q is not the message of %q", err.Error(), code)
	}
	text := fmt.Sprint(p.Detail)
	for _, s := range append(forbidden, "<", "saml", "urn:", object, reqID) {
		if strings.Contains(text, s) {
			t.Fatalf("detail %s carries data from the response (%q)", text, s)
		}
	}
}

func TestVerifyAcceptsEntraResponses(t *testing.T) {
	for _, tc := range []struct {
		name           string
		response, both bool
		fresh, overage bool
	}{
		{name: "assertion signed"}, {name: "response signed", response: true}, {name: "both signed", both: true},
		{name: "fresh", fresh: true}, {name: "group overage", overage: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := setup(t)
			l := f.login()
			l.SignResponse, l.SignBoth, l.GroupsOverage = tc.response, tc.both, tc.overage
			id, err := f.verify(t, f.idp.Response(t, l), tc.fresh)
			if err != nil {
				t.Fatal(err)
			}
			if id.Tenant != tenant || id.Subject != object || id.Name != "Alice Example" ||
				len(id.Roles) != 1 || id.Roles[0] != "Admin" || !id.AuthTime.Equal(l.AuthnInstant) {
				t.Fatalf("identity %+v", id)
			}
			if tc.overage != id.GroupsOverage || tc.overage != (len(id.Groups) == 0) {
				t.Fatalf("groups %v overage %v", id.Groups, id.GroupsOverage)
			}
		})
	}
}

func TestStartSendsUnsignedRedirectToTheTenant(t *testing.T) {
	f := setup(t)
	for _, fresh := range []bool{false, true} {
		u, err := f.cfg.Start(reqID, "relay-1", fresh)
		if err != nil {
			t.Fatal(err)
		}
		r := samldouble.ParseRequest(t, u)
		if r.Endpoint != "https://login.microsoftonline.com/"+tenant+"/saml2" || r.Destination != r.Endpoint ||
			r.ID != reqID || r.Issuer != entityID || r.ACS != acs || r.Binding != saml.HTTPPostBinding ||
			r.RelayState != "relay-1" || r.Signed || r.ForceAuthn != fresh {
			t.Fatalf("request %+v (fresh %v)", r, fresh)
		}
	}
	for _, id := range []string{"", "id-abc", "_short", "1" + reqID[1:], reqID + "<"} {
		_, err := f.cfg.Start(id, "", false)
		wantProblem(t, err, entraid.Internal)
	}
	_, err := f.cfg.Start(reqID, strings.Repeat("r", 81), false)
	wantProblem(t, err, entraid.Internal)
}

func TestValidateRefusesUnsafeSettings(t *testing.T) {
	f := setup(t)
	if err := f.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	der, _ := pem.Decode([]byte(f.idp.CertificatePEM()))
	bare := f.cfg
	bare.SigningCertificate = base64.StdEncoding.EncodeToString(der.Bytes)
	if err := bare.Validate(); err != nil {
		t.Fatalf("base64 DER: %v", err)
	}
	cases := map[string]func(*entrasaml.Config){
		"no clock":         func(c *entrasaml.Config) { c.Clock = nil },
		"tenant":           func(c *entrasaml.Config) { c.Tenant = "contoso.onmicrosoft.com" },
		"zero tenant":      func(c *entrasaml.Config) { c.Tenant = "00000000-0000-0000-0000-000000000000" },
		"entity id":        func(c *entrasaml.Config) { c.EntityID = "vernimp" },
		"entity id space":  func(c *entrasaml.Config) { c.EntityID = "https://a b" },
		"acs http":         func(c *entrasaml.Config) { c.ACS = "http://vernimp.example.net/acs" },
		"acs query":        func(c *entrasaml.Config) { c.ACS = acs + "?x=1" },
		"acs fragment":     func(c *entrasaml.Config) { c.ACS = acs + "#x" },
		"acs user":         func(c *entrasaml.Config) { c.ACS = "https://u@vernimp.example.net/acs" },
		"acs relative":     func(c *entrasaml.Config) { c.ACS = "/acs" },
		"no certificate":   func(c *entrasaml.Config) { c.SigningCertificate = "" },
		"not certificate":  func(c *entrasaml.Config) { c.SigningCertificate = "bm90IGEgY2VydA==" },
		"two certificates": func(c *entrasaml.Config) { c.SigningCertificate += c.SigningCertificate },
		"private key": func(c *entrasaml.Config) {
			c.SigningCertificate = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
		},
		"small key": func(c *entrasaml.Config) { c.SigningCertificate = certificate(t, 1024, t0) },
		"expired":   func(c *entrasaml.Config) { c.SigningCertificate = certificate(t, 2048, t0.Add(-2*365*24*time.Hour)) },
	}
	for name, change := range cases {
		c := f.cfg
		change(&c)
		err := c.Validate()
		wantProblem(t, err, entraid.NotConfigured)
		if _, err := c.Start(reqID, "", false); err == nil {
			t.Fatalf("%s: Start accepted the settings", name)
		}
		if _, err := c.Verify(context.Background(), "x", reqID, t0, false); err == nil {
			t.Fatalf("%s: Verify accepted the settings", name)
		}
	}
}

func certificate(t *testing.T, bits int, notBefore time.Time) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
		NotBefore: notBefore, NotAfter: notBefore.Add(365 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// edit decodes a response, changes its XML and encodes it again, as an
// attacker on the browser's side could.
func edit(t *testing.T, response string, change func(*etree.Document)) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(response)
	if err != nil {
		t.Fatal(err)
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(raw); err != nil {
		t.Fatal(err)
	}
	change(doc)
	var b bytes.Buffer
	if _, err := doc.WriteTo(&b); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b.Bytes())
}

func TestVerifyRefuses(t *testing.T) {
	type tc struct {
		code      string
		response  func(*testing.T, *fixture) string
		fresh     bool
		requestID string
	}
	with := func(change func(*samldouble.Login)) func(*testing.T, *fixture) string {
		return func(t *testing.T, f *fixture) string {
			l := f.login()
			change(&l)
			return f.idp.Response(t, l)
		}
	}
	cases := map[string]tc{
		"another key": {code: entraid.TokenSignature, response: func(t *testing.T, f *fixture) string {
			return samldouble.New(t, tenant, t0).Response(t, f.login())
		}},
		"object id changed after signing": {code: entraid.TokenSignature, response: func(t *testing.T, f *fixture) string {
			return edit(t, f.idp.Response(t, f.login()), func(d *etree.Document) {
				for _, v := range d.FindElements("//AttributeValue") {
					if v.Text() == object {
						v.SetText("6e1c9a7f-2b4d-4a8e-9c3f-7d1b6e2a4c90")
					}
				}
			})
		}},
		"unsigned": {code: entraid.TokenSignature, response: func(t *testing.T, f *fixture) string {
			return edit(t, f.idp.Response(t, f.login()), func(d *etree.Document) {
				for _, s := range d.FindElements("//Signature") {
					s.Parent().RemoveChild(s)
				}
			})
		}},
		"signed response, assertion swapped": {code: entraid.TokenSignature, response: func(t *testing.T, f *fixture) string {
			l := f.login()
			l.SignResponse = true
			return edit(t, f.idp.Response(t, l), func(d *etree.Document) {
				d.FindElement("//Assertion").CreateAttr("Version", "2.1")
			})
		}},
		"other request":  {code: entraid.TokenNonce, response: with(func(l *samldouble.Login) { l.RequestID = "_" + strings.Repeat("A", 30) })},
		"idp initiated":  {code: entraid.TokenNonce, response: with(func(l *samldouble.Login) { l.RequestID = "" })},
		"other audience": {code: entraid.TokenAudience, response: with(func(l *samldouble.Login) { l.EntityID = "https://other.example/saml" })},
		"second audience": {code: entraid.TokenAudience, response: with(func(l *samldouble.Login) {
			l.Mutate = func(a *saml.Assertion) {
				a.Conditions.AudienceRestrictions[0].AdditionalAudiences = []saml.Audience{{Value: "https://other.example/saml"}}
			}
		})},
		"second restriction": {code: entraid.TokenAudience, response: with(func(l *samldouble.Login) {
			l.Mutate = func(a *saml.Assertion) {
				a.Conditions.AudienceRestrictions = append(a.Conditions.AudienceRestrictions, a.Conditions.AudienceRestrictions[0])
			}
		})},
		"other acs": {code: entraid.TokenAudience, response: with(func(l *samldouble.Login) { l.ACS = "https://vernimp.example.net/other" })},
		"second confirmation": {code: entraid.TokenNonce, response: with(func(l *samldouble.Login) {
			l.Mutate = func(a *saml.Assertion) {
				sc := a.Subject.SubjectConfirmations[0]
				a.Subject.SubjectConfirmations = append(a.Subject.SubjectConfirmations, sc)
			}
		})},
		"other tenant claim": {code: entraid.WrongTenant, response: with(func(l *samldouble.Login) { l.TenantID = other })},
		"other issuer": {code: entraid.TokenIssuer, response: func(t *testing.T, f *fixture) string {
			idp := samldouble.New(t, other, t0)
			f.cfg.SigningCertificate = idp.CertificatePEM()
			l := f.login()
			l.TenantID = tenant
			return idp.Response(t, l)
		}},
		"no object id":      {code: entraid.TokenIdentity, response: with(func(l *samldouble.Login) { l.ObjectID = "" })},
		"invalid object id": {code: entraid.TokenIdentity, response: with(func(l *samldouble.Login) { l.ObjectID = "alice@contoso.example" })},
		"duplicate attribute": {code: entraid.TokenInvalid, response: with(func(l *samldouble.Login) {
			l.Mutate = func(a *saml.Assertion) {
				st := &a.AttributeStatements[0]
				st.Attributes = append(st.Attributes, saml.Attribute{Name: samldouble.ObjectClaim,
					Values: []saml.AttributeValue{{Value: "6e1c9a7f-2b4d-4a8e-9c3f-7d1b6e2a4c90"}}})
			}
		})},
		"empty role": {code: entraid.TokenInvalid, response: with(func(l *samldouble.Login) { l.Roles = []string{" "} })},
		"no authn statement": {code: entraid.TokenInvalid, response: with(func(l *samldouble.Login) {
			l.Mutate = func(a *saml.Assertion) { a.AuthnStatements = nil }
		})},
		"two authn statements": {code: entraid.AuthTimeMissing, response: with(func(l *samldouble.Login) {
			l.Mutate = func(a *saml.Assertion) { a.AuthnStatements = append(a.AuthnStatements, a.AuthnStatements[0]) }
		})},
		"expired": {code: entraid.ClockSkew, response: func(t *testing.T, f *fixture) string {
			l := f.login()
			r := f.idp.Response(t, l)
			f.clk.Advance(10 * time.Minute)
			return r
		}},
		"issued before the sign-in began": {code: entraid.ClockSkew, response: func(t *testing.T, f *fixture) string {
			l := f.login()
			l.IssueInstant = f.clk.Now().Add(-(entraid.Skew + time.Minute))
			l.AuthnInstant = l.IssueInstant
			l.Mutate = func(a *saml.Assertion) {
				a.Conditions.NotOnOrAfter = f.clk.Now().Add(time.Hour)
				a.Subject.SubjectConfirmations[0].SubjectConfirmationData.NotOnOrAfter = f.clk.Now().Add(time.Hour)
			}
			return f.idp.Response(t, l)
		}},
		"sign-in in the future": {code: entraid.ClockSkew, response: with(func(l *samldouble.Login) { l.AuthnInstant = l.IssueInstant.Add(time.Hour) })},
		"old sign-in, fresh": {code: entraid.AuthNotFresh, fresh: true, response: with(func(l *samldouble.Login) {
			l.AuthnInstant = l.IssueInstant.Add(-time.Hour)
		})},
		"provider error": {code: entraid.ProviderRefused, response: with(func(l *samldouble.Login) {
			l.Status = "urn:oasis:names:tc:SAML:2.0:status:Responder"
		})},
		"not base64":   {code: entraid.TokenInvalid, response: func(*testing.T, *fixture) string { return "<samlp:Response/>" }},
		"not xml":      {code: entraid.TokenInvalid, response: func(*testing.T, *fixture) string { return base64.StdEncoding.EncodeToString([]byte("hello")) }},
		"empty":        {code: entraid.TokenInvalid, response: func(*testing.T, *fixture) string { return "" }},
		"too large":    {code: entraid.TokenInvalid, response: func(*testing.T, *fixture) string { return strings.Repeat("A", 300<<10) }},
		"no request":   {code: entraid.Expired, requestID: "-", response: with(func(*samldouble.Login) {})},
		"weak request": {code: entraid.Expired, requestID: "_abc", response: with(func(l *samldouble.Login) { l.RequestID = "_abc" })},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := setup(t)
			response := c.response(t, f)
			started := f.clk.Now()
			f.clk.Advance(30 * time.Second)
			id := reqID
			switch c.requestID {
			case "-":
				id = ""
			case "":
			default:
				id = c.requestID
			}
			got, err := f.cfg.Verify(context.Background(), response, id, started, c.fresh)
			if err == nil {
				t.Fatalf("accepted: %+v", got)
			}
			wantProblem(t, err, c.code, "Alice", "contoso", "Responder", "vernimp.example.net")
		})
	}
}

func TestVerifyRefusesAReplayedResponseForAnotherRequest(t *testing.T) {
	f := setup(t)
	response := f.idp.Response(t, f.login())
	if _, err := f.verify(t, response, false); err != nil {
		t.Fatal(err)
	}
	_, err := f.cfg.Verify(context.Background(), response, "_"+strings.Repeat("B", 30), t0, false)
	wantProblem(t, err, entraid.TokenNonce)
}

func TestVerifyFollowsTheInjectedClockOnly(t *testing.T) {
	// The same response, checked by two configurations whose clocks differ
	// by a day, concurrently: each uses its own clock, and nothing global is
	// changed between them.
	f := setup(t)
	response := f.idp.Response(t, f.login())
	late := f.cfg
	lateClock := clock.NewFake(t0.Add(24 * time.Hour))
	late.Clock = lateClock
	done := make(chan error, 2)
	go func() {
		_, err := f.cfg.Verify(context.Background(), response, reqID, t0, false)
		done <- err
	}()
	go func() {
		_, err := late.Verify(context.Background(), response, reqID, t0, false)
		done <- err
	}()
	var ok, refused int
	for range 2 {
		if err := <-done; err == nil {
			ok++
		} else {
			wantProblem(t, err, entraid.ClockSkew)
			refused++
		}
	}
	if ok != 1 || refused != 1 {
		t.Fatalf("ok %d refused %d", ok, refused)
	}
}

func TestVerifyFreshAcceptsASignInDuringTheFlow(t *testing.T) {
	f := setup(t)
	l := f.login()
	l.AuthnInstant = f.clk.Now().Add(time.Second)
	if _, err := f.verify(t, f.idp.Response(t, l), true); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyStopsWhenTheRequestIsGone(t *testing.T) {
	f := setup(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := f.cfg.Verify(ctx, f.idp.Response(t, f.login()), reqID, t0, false)
	wantProblem(t, err, entraid.Expired)
}
