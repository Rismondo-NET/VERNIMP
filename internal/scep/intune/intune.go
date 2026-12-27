// Package intune asks Microsoft Intune whether it issued the challenge in a
// SCEP request, and reports the outcome back. It speaks the protocol of the
// SCEP validation library Microsoft publishes for third-party CAs: service
// discovery through Microsoft Graph, then the ScepRequestValidationFEService.
//
// Only the public cloud is reached. An administrator enters IDs, never an
// address, and the address Graph names must belong to Intune. Nothing here logs
// or returns a token, a challenge or a certificate request.
package intune

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authn/clientassert"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	loginHost = "login.microsoftonline.com"
	graphHost = "graph.microsoft.com"
	// serviceDomain holds every Intune service address.
	serviceDomain = ".manage.microsoft.com"

	graphScope  = "https://graph.microsoft.com/.default"
	intuneScope = "https://api.manage.microsoft.com//.default" // the double slash is part of the documented scope

	// endpointsPath lists the services of the application that stands for Intune.
	endpointsPath  = "/v1.0/servicePrincipals/appId=0000000a-0000-0000-c000-000000000000/endpoints"
	serviceName    = "ScepRequestValidationFEService"
	serviceVersion = "2018-02-20"
	caller         = "VERNIMP"

	validatePath = "ScepActions/validateRequest"
	successPath  = "ScepActions/successNotification"
	failurePath  = "ScepActions/failureNotification"

	maxDocument     = 512 << 10
	requestTimeout  = 10 * time.Second
	endpointsMaxAge = time.Hour
)

// Win32 error codes of a failure report.
const (
	RefusedByPolicy = 1260 // ERROR_ACCESS_DISABLED_BY_POLICY
	IssuanceFailed  = 31   // ERROR_GEN_FAILURE
)

// TestNetwork stands in for the public cloud in tests. It is set by code only,
// never from configuration, and has to be on this machine.
type TestNetwork struct {
	Origin string
	Roots  *x509.CertPool
}

// Client talks to Entra ID, Graph and Intune.
type Client struct {
	Guard *netguard.Guard
	Clock clock.Clock
	Test  *TestNetwork

	mu       sync.Mutex
	tokens   map[string]token
	services map[string]service
}

type token struct {
	value   vault.Secret
	refresh time.Time
}

type service struct {
	address *url.URL
	read    time.Time
}

// App is an app registration with its certificate credential.
type App struct {
	Tenant, ClientID, CertificatePEM string
	Key                              vault.Secret
}

func (a App) id() string {
	return a.Tenant + "|" + a.ClientID + "|" + a.CertificatePEM
}

// Rejected is a definite answer of Intune against a request or a report.
type Rejected struct{ Code string }

func (e *Rejected) Error() string { return "intune: refused with " + e.Code }

// Steps of a call, for the operator.
const (
	StepSignIn    = "sign_in"   // Entra ID issues the token
	StepDiscovery = "discovery" // Graph names the service
	StepService   = "service"   // Intune answers
)

// Unavailable is everything without a definite answer. Setup says that Microsoft
// answered, but refuses the app registration, so repeating does not help.
type Unavailable struct {
	Step   string
	Setup  bool
	Status int
	// Code is the AADSTS number of a refused sign-in.
	Code string
	err  error
}

func (e *Unavailable) Error() string {
	text := "intune: no answer in step " + e.Step
	if e.Status != 0 {
		text += fmt.Sprintf(", HTTP %d", e.Status)
	}
	if e.Code != "" {
		text += ", AADSTS" + e.Code
	}
	if errors.Is(e.err, netguard.ErrRefused) {
		text += ", destination refused locally"
	}
	return text
}

func (e *Unavailable) Unwrap() error { return e.err }

// Codes are the answers Microsoft documents. Any other text is reported as
// Unknown, because it comes from outside.
var Codes = []string{"CertificateRequestDecodingFailed", "ChallengePasswordMissing", "ChallengeDeserializationError", "ChallengeDecryptionError",
	"ChallengeDecodingError", "ChallengeInvalidTimestamp", "ChallengeExpired", "SubjectNameMissing", "SubjectNameMismatch", "SubjectAltNameMissing",
	"SubjectAltNameMismatch", "KeyUsageMismatch", "KeyLengthMismatch", "EnhancedKeyUsageMissing", "EnhancedKeyUsageMismatch", "AadKeyIdentifierListMissing",
	"RegisteredKeyMismatch", "SigningCertThumbprintMismatch", "ScepProfileNoLongerTargetedToTheClient", "SignatureValidationFailed",
	"BadCertificateRequestIdInChallenge", "BadDeviceIdInChallenge", "BadUserIdInChallenge"}

var aadsts = regexp.MustCompile(`AADSTS([0-9]{4,9})`)

// Validate asks whether Intune gave this device the challenge for exactly this
// request. nil means yes.
func (c *Client) Validate(ctx context.Context, app App, transaction string, csr []byte) error {
	return c.post(ctx, app, validatePath, map[string]any{"request": map[string]any{
		"transactionId": transaction, "certificateRequest": base64.StdEncoding.EncodeToString(csr), "callerInfo": caller}})
}

// ReportSuccess tells Intune which certificate the device gets. Microsoft
// requires the server to keep the certificate back when this fails.
func (c *Client) ReportSuccess(ctx context.Context, app App, transaction string, csr []byte, cert *x509.Certificate) error {
	thumb := sha1.Sum(cert.Raw) // the documented format of the report, not a security property
	return c.post(ctx, app, successPath, map[string]any{"notification": map[string]any{
		"transactionId": transaction, "certificateRequest": base64.StdEncoding.EncodeToString(csr), "callerInfo": caller,
		"certificateThumbprint":        strings.ToUpper(hex.EncodeToString(thumb[:])),
		"certificateSerialNumber":      strings.ToUpper(hex.EncodeToString(cert.SerialNumber.Bytes())),
		"certificateExpirationDateUtc": cert.NotAfter.UTC().Format("2006-01-02T15:04:05.000Z"),
		"issuingCertificateAuthority":  cert.Issuer.String()}})
}

// ReportFailure tells Intune that a request with a valid challenge got nothing.
func (c *Client) ReportFailure(ctx context.Context, app App, transaction string, csr []byte, code int, description string) error {
	if len(description) > 255 {
		description = description[:255]
	}
	return c.post(ctx, app, failurePath, map[string]any{"notification": map[string]any{
		"transactionId": transaction, "certificateRequest": base64.StdEncoding.EncodeToString(csr), "callerInfo": caller,
		"hResult": code, "errorDescription": description}})
}

// Check signs in, finds the service and signs in to it. It sends no request and
// changes nothing.
func (c *Client) Check(ctx context.Context, app App) error {
	c.forget(app)
	if _, err := c.service(ctx, app); err != nil {
		return err
	}
	_, err := c.token(ctx, app, intuneScope)
	return err
}

func (c *Client) forget(app App) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.services, app.id())
	for _, scope := range []string{graphScope, intuneScope} {
		delete(c.tokens, app.id()+"|"+scope)
	}
}

func (c *Client) post(ctx context.Context, app App, path string, body map[string]any) error {
	address, err := c.service(ctx, app)
	if err != nil {
		return err
	}
	bearer, err := c.token(ctx, app, intuneScope)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	status, data, err := c.do(ctx, http.MethodPost, address.JoinPath(path), bearer, "application/json", raw)
	if err != nil || status < 200 || status > 299 {
		// The service may have moved, or the token may no longer be accepted.
		c.forget(app)
		return &Unavailable{Step: StepService, Setup: status == http.StatusUnauthorized || status == http.StatusForbidden, Status: status, err: err}
	}
	var answer struct {
		Code string `json:"code"`
	}
	if json.Unmarshal(data, &answer) != nil || answer.Code == "" {
		return &Unavailable{Step: StepService, Status: status}
	}
	switch {
	case answer.Code == "Success":
		return nil
	case slices.Contains(Codes, answer.Code):
		return &Rejected{answer.Code}
	}
	return &Rejected{"Unknown"}
}

// service returns the address of the validation service, as Graph names it for
// this tenant.
func (c *Client) service(ctx context.Context, app App) (*url.URL, error) {
	now := c.Clock.Now()
	c.mu.Lock()
	known, ok := c.services[app.id()]
	c.mu.Unlock()
	if ok && now.Sub(known.read) < endpointsMaxAge {
		return known.address, nil
	}
	bearer, err := c.token(ctx, app, graphScope)
	if err != nil {
		return nil, err
	}
	status, data, err := c.do(ctx, http.MethodGet, &url.URL{Scheme: "https", Host: graphHost, Path: endpointsPath}, bearer, "", nil)
	if err != nil || status != http.StatusOK {
		return nil, &Unavailable{Step: StepDiscovery, Setup: status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusNotFound, Status: status, err: err}
	}
	var answer struct {
		Value []struct {
			Name string `json:"providerName"`
			URI  string `json:"uri"`
		} `json:"value"`
	}
	if json.Unmarshal(data, &answer) != nil {
		return nil, &Unavailable{Step: StepDiscovery, Status: status}
	}
	for _, e := range answer.Value {
		if !strings.EqualFold(e.Name, serviceName) {
			continue
		}
		address, err := serviceAddress(e.URI)
		if err != nil {
			return nil, &Unavailable{Step: StepDiscovery, Status: status, err: err}
		}
		c.mu.Lock()
		if c.services == nil {
			c.services = map[string]service{}
		}
		c.services[app.id()] = service{address, now}
		c.mu.Unlock()
		return address, nil
	}
	return nil, &Unavailable{Step: StepDiscovery, Setup: true, Status: status}
}

// serviceAddress keeps the bearer token and the requests inside Intune, whatever
// the directory says.
func serviceAddress(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Port() != "" && u.Port() != "443") ||
		!strings.HasSuffix(strings.ToLower(u.Hostname()), serviceDomain) {
		return nil, errors.New("intune: the directory named an address outside Intune")
	}
	return u, nil
}

func (c *Client) token(ctx context.Context, app App, scope string) (vault.Secret, error) {
	now, key := c.Clock.Now(), app.id()+"|"+scope
	c.mu.Lock()
	held, ok := c.tokens[key]
	c.mu.Unlock()
	if ok && now.Before(held.refresh) {
		return held.value, nil
	}
	held, err := c.signIn(ctx, app, scope)
	if err != nil {
		return vault.Secret{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tokens == nil {
		c.tokens = map[string]token{}
	}
	for id, old := range c.tokens {
		if !now.Before(old.refresh) {
			delete(c.tokens, id)
		}
	}
	c.tokens[key] = held
	return held.value, nil
}

// signIn gets a new token and keeps it nowhere.
func (c *Client) signIn(ctx context.Context, app App, scope string) (token, error) {
	now := c.Clock.Now()
	address := &url.URL{Scheme: "https", Host: loginHost, Path: "/" + app.Tenant + "/oauth2/v2.0/token"}
	assertion, err := clientassert.Mint(app.CertificatePEM, app.Key, app.ClientID, address.String(), now)
	if err != nil {
		return token{}, &Unavailable{Step: StepSignIn, Setup: errors.Is(err, clientassert.ErrUnusable), err: err}
	}
	form := url.Values{"client_id": {app.ClientID}, "grant_type": {"client_credentials"}, "scope": {scope},
		"client_assertion_type": {clientassert.Type}, "client_assertion": {assertion}}
	status, data, err := c.do(ctx, http.MethodPost, address, vault.Secret{}, "application/x-www-form-urlencoded", []byte(form.Encode()))
	defer clear(data)
	if err != nil || status != http.StatusOK {
		var refusal struct {
			Description string `json:"error_description"`
		}
		_ = json.Unmarshal(data, &refusal)
		out := &Unavailable{Step: StepSignIn, Setup: status >= 400 && status < 500 && status != http.StatusTooManyRequests, Status: status, err: err}
		// Only the number is kept: the text may quote the request.
		if m := aadsts.FindStringSubmatch(refusal.Description); m != nil {
			out.Code = m[1]
		}
		return token{}, out
	}
	var answer struct {
		Type    string `json:"token_type"`
		Access  string `json:"access_token"`
		Expires int64  `json:"expires_in"`
	}
	if json.Unmarshal(data, &answer) != nil || !strings.EqualFold(answer.Type, "Bearer") || answer.Access == "" || answer.Expires < 1 || answer.Expires > 86400 ||
		strings.ContainsFunc(answer.Access, func(r rune) bool { return r < 33 || r > 126 }) {
		return token{}, &Unavailable{Step: StepSignIn, Status: status}
	}
	life := time.Duration(answer.Expires) * time.Second
	return token{vault.SecretString(answer.Access), now.Add(life - min(5*time.Minute, life/5))}, nil
}

// requestID lets Microsoft support find a call. It has the form of a UUID.
func requestID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // never fails
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// do sends one request without following redirects and returns the bounded body.
func (c *Client) do(ctx context.Context, method string, to *url.URL, bearer vault.Secret, kind string, body []byte) (int, []byte, error) {
	return c.fetch(ctx, method, to, bearer, kind, body, maxDocument)
}

func (c *Client) fetch(ctx context.Context, method string, to *url.URL, bearer vault.Secret, kind string, body []byte, limit int) (int, []byte, error) {
	policy := netguard.Policy{Hosts: []string{to.Hostname()}, PublicOnly: true}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, Time: c.Clock.Now}
	if c.Test != nil {
		origin, err := url.Parse(c.Test.Origin)
		if err != nil || origin.Scheme != "https" {
			return 0, nil, errors.New("intune: the test origin is not an https origin")
		}
		if ip := net.ParseIP(origin.Hostname()); ip == nil || !ip.IsLoopback() {
			return 0, nil, errors.New("intune: the test origin is not on this machine")
		}
		loopback, err := netguard.ParseAddressList([]string{"127.0.0.0/8", "::1"})
		if err != nil {
			return 0, nil, err
		}
		policy, cfg.RootCAs = netguard.Policy{AllowLoopback: true, Within: &loopback}, c.Test.Roots
		moved := *to
		moved.Host = origin.Host
		to = &moved
	}
	client := c.Guard.Client(policy, netguard.Options{TLS: cfg, Timeout: requestTimeout, DisableKeepAlives: true})
	// A token or a request is never replayed to wherever a redirect says.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequestWithContext(ctx, method, to.String(), bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.GetBody = nil
	req.Header.Set("Accept", "application/json")
	if kind != "" {
		req.Header.Set("Content-Type", kind)
	}
	if !bearer.IsZero() {
		req.Header.Set("Authorization", "Bearer "+string(bearer.Reveal()))
		req.Header.Set("client-request-id", requestID())
		if method == http.MethodPost {
			req.Header.Set("api-version", serviceVersion)
			req.Header.Set("UserAgent", caller) // the name Microsoft's library uses
		}
	}
	res, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, int64(limit)+1))
	if err != nil {
		return 0, nil, fmt.Errorf("intune: the answer was interrupted: %w", err)
	}
	if len(data) > limit {
		return 0, nil, ErrTooLarge
	}
	return res.StatusCode, data, nil
}
