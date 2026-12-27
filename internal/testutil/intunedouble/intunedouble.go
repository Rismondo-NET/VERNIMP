// Package intunedouble plays the Entra ID token endpoint, the service discovery
// of Microsoft Graph and the Intune SCEP validation service on one loopback
// server. It follows the published validation library, not a live tenant.
package intunedouble

import (
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/smallstep/scep/x509util"

	"github.com/Rismondo-NET/VERNIMP/internal/authn/clientassert"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/scep/intune"
)

// IDs of the only app registration.
const (
	Tenant = "11111111-2222-4333-8444-555555555555"
	Client = "66666666-7777-4888-8999-aaaaaaaaaaaa"

	base = "/StatelessScep/ScepRequestValidationFEService"
)

// Report is a notification the service received.
type Report struct {
	Success     bool
	Transaction string `json:"transactionId"`
	Request     string `json:"certificateRequest"`
	Thumbprint  string `json:"certificateThumbprint"`
	Serial      string `json:"certificateSerialNumber"`
	Expires     string `json:"certificateExpirationDateUtc"`
	Issuer      string `json:"issuingCertificateAuthority"`
	Result      int64  `json:"hResult"`
	Description string `json:"errorDescription"`
	Caller      string `json:"callerInfo"`
}

// Double is the running service.
type Double struct {
	// Address is what Graph names for the validation service.
	Address string

	t      testing.TB
	clk    clock.Clock
	server *httptest.Server

	mu         sync.Mutex
	registered []*x509.Certificate
	challenges map[string]expected
	answers    map[string]string // forced code by operation
	status     map[string]int    // forced HTTP status by operation
	calls      map[string]int
	reports    []Report
	problems   []string
	held       chan struct{}
	waiting    chan struct{} // one entry once a request is held
	pages      [][]any       // the configuration profiles; nil without the permission
	last       string        // the next link after the last page
	assigned   map[string][]any
}

// Start runs the double until the test ends. An unexpected request fails the
// test.
func Start(t testing.TB, clk clock.Clock) *Double {
	t.Helper()
	d := &Double{t: t, clk: clk, Address: "https://fef.unit01.manage.microsoft.com" + base, challenges: map[string]expected{},
		answers: map[string]string{}, status: map[string]int{}, calls: map[string]int{}}
	d.server = httptest.NewTLSServer(http.HandlerFunc(d.serve))
	t.Cleanup(func() {
		d.server.Close()
		d.mu.Lock()
		defer d.mu.Unlock()
		for _, p := range d.problems {
			t.Errorf("intune double: %s", p)
		}
	})
	return d
}

// Network is what the client gets instead of the public cloud.
func (d *Double) Network() *intune.TestNetwork {
	n := &intune.TestNetwork{Origin: d.server.URL, Roots: x509.NewCertPool()}
	n.Roots.AddCert(d.server.Certificate())
	return n
}

// Register makes certificates in PEM the only credentials of the app.
func (d *Double) Register(certificates ...string) {
	d.t.Helper()
	d.mu.Lock()
	defer d.mu.Unlock()
	d.registered = nil
	for _, c := range certificates {
		certs, err := pki.ParseCertificatesPEM([]byte(c))
		if err != nil {
			d.t.Fatal(err)
		}
		d.registered = append(d.registered, certs...)
	}
}

// Names are what the SCEP profile of Intune resolves to for one device.
type Names struct {
	// Subject holds the fields in their order, such as CN=device or OU=Sales.
	Subject []string
	// SANs hold DNS:, EMAIL:, UPN: or URI: and the value, in any order.
	SANs []string
}

type expected struct {
	Names
	commonNameOnly bool
}

// Issue makes a challenge for a device with this common name. It is for tests
// that are not about names: nothing else in the request is compared.
func (d *Double) Issue(challenge, commonName string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.challenges[challenge] = expected{Names{Subject: []string{"CN=" + commonName}}, true}
}

// Expect makes a challenge that holds all names of a device. The request must
// have the same subject and the same alternative names. Microsoft documents that
// both are compared, but not how it treats order, case and additional names, so
// this double is strict there. It does not look at any other extension, because
// the real service let an added account identifier (SID) pass.
func (d *Double) Expect(challenge string, names Names) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.challenges[challenge] = expected{Names: names}
}

// Answer forces the result code of an operation: validateRequest,
// successNotification or failureNotification. An empty code ends that.
func (d *Double) Answer(operation, code string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.answers[operation] = code
}

// Fail forces the HTTP status of an operation, of token or of endpoints. An
// operation followed by a space and a transaction ID fails only that one. Zero
// ends that.
func (d *Double) Fail(operation string, status int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.status[operation] = status
}

// Hold keeps every request waiting until release is called.
func (d *Double) Hold() (release func()) {
	d.mu.Lock()
	defer d.mu.Unlock()
	held := make(chan struct{})
	d.held, d.waiting = held, make(chan struct{}, 1)
	return sync.OnceFunc(func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.held = nil
		close(held)
	})
}

// Configurations gives the app the permission to read the configuration profiles
// of Intune and sets what Graph lists, page by page. Before that, Graph answers
// 403. The last page names the link last as its next one, if it is not empty.
func (d *Double) Configurations(last string, pages ...[]any) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.pages, d.last = append([][]any{}, pages...), last
}

// Assign sets the groups that a configuration profile is assigned to.
func (d *Double) Assign(profile string, groups ...string) {
	targets := []map[string]any{}
	for _, g := range groups {
		targets = append(targets, map[string]any{"@odata.type": "#microsoft.graph.groupAssignmentTarget", "groupId": g})
	}
	d.AssignTargets(profile, targets...)
}

// AssignTargets sets the assignments of a configuration profile as Graph sends
// them, for example with a filter.
func (d *Double) AssignTargets(profile string, targets ...map[string]any) {
	d.mu.Lock()
	defer d.mu.Unlock()
	list := []any{}
	for i, target := range targets {
		list = append(list, map[string]any{"id": fmt.Sprint(profile, "_", i), "target": target})
	}
	if d.assigned == nil {
		d.assigned = map[string][]any{}
	}
	d.assigned[profile] = list
}

// ConfigurationsLink is the address of a page.
func ConfigurationsLink(page int) string {
	return fmt.Sprintf("https://graph.microsoft.com/beta/deviceManagement/deviceConfigurations?$skiptoken=%d", page)
}

// Arrived returns once a request is held.
func (d *Double) Arrived() {
	d.mu.Lock()
	waiting := d.waiting
	d.mu.Unlock()
	<-waiting
}

// Calls counts the requests to an operation.
func (d *Double) Calls(operation string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.calls[operation]
}

// Reports returns the accepted notifications.
func (d *Double) Reports() []Report {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]Report(nil), d.reports...)
}

func answer(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (d *Double) serve(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	held, waiting := d.held, d.waiting
	d.mu.Unlock()
	if held != nil {
		select {
		case waiting <- struct{}{}:
		default:
		}
		<-held
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/"+Tenant+"/oauth2/v2.0/token":
		d.token(w, r)
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
		d.calls["other-tenant"]++
		answer(w, http.StatusBadRequest, map[string]string{"error": "invalid_request", "error_description": "AADSTS90002: the tenant does not exist"})
	case r.Method == http.MethodGet && r.URL.Path == "/v1.0/servicePrincipals/appId=0000000a-0000-0000-c000-000000000000/endpoints":
		if d.forced(w, "endpoints") || !d.bearer(w, r, "graph") {
			return
		}
		answer(w, http.StatusOK, map[string]any{"value": []map[string]string{
			{"providerName": "OtherService", "uri": "https://fef.unit01.manage.microsoft.com/other"},
			{"providerName": "ScepRequestValidationFEService", "uri": d.Address}}})
	case r.Method == http.MethodGet && r.URL.Path == "/beta/deviceManagement/deviceConfigurations":
		if !d.forced(w, "deviceConfigurations") && d.bearer(w, r, "graph") {
			d.configurations(w, r)
		}
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/beta/deviceManagement/deviceConfigurations/") && strings.HasSuffix(r.URL.Path, "/assignments"):
		if !d.forced(w, "assignments") && d.bearer(w, r, "graph") {
			list := d.assigned[strings.Split(r.URL.Path, "/")[4]]
			answer(w, http.StatusOK, map[string]any{"value": append([]any{}, list...)})
		}
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, base+"/ScepActions/"):
		operation := strings.TrimPrefix(r.URL.Path, base+"/ScepActions/")
		if d.forced(w, operation) || !d.bearer(w, r, "intune") {
			return
		}
		if r.Header.Get("api-version") != "2018-02-20" || len(r.Header.Get("client-request-id")) != 36 || r.Header.Get("Content-Type") != "application/json" {
			d.problems = append(d.problems, "missing headers of "+operation)
		}
		d.operation(w, r, operation)
	default:
		d.problems = append(d.problems, "unexpected "+r.Method+" "+r.URL.Path)
		answer(w, http.StatusNotFound, nil)
	}
}

func (d *Double) configurations(w http.ResponseWriter, r *http.Request) {
	if d.pages == nil {
		answer(w, http.StatusForbidden, map[string]any{"error": map[string]string{"code": "Forbidden", "message": "private detail"}})
		return
	}
	n, _ := strconv.Atoi(r.URL.Query().Get("$skiptoken"))
	page := map[string]any{"value": []any{}}
	if n < len(d.pages) && d.pages[n] != nil {
		page["value"] = d.pages[n]
	}
	if n+1 < len(d.pages) {
		page["@odata.nextLink"] = ConfigurationsLink(n + 1)
	} else if d.last != "" {
		page["@odata.nextLink"] = d.last
	}
	answer(w, http.StatusOK, page)
}

func (d *Double) forced(w http.ResponseWriter, operation string) bool {
	d.calls[operation]++
	status := d.status[operation]
	if status != 0 {
		answer(w, status, map[string]any{"error": "forced"})
	}
	return status != 0
}

func (d *Double) bearer(w http.ResponseWriter, r *http.Request, want string) bool {
	if r.Header.Get("Authorization") == "Bearer token-for-"+want {
		return true
	}
	answer(w, http.StatusUnauthorized, map[string]any{})
	return false
}

func (d *Double) token(w http.ResponseWriter, r *http.Request) {
	if d.forced(w, "token") {
		return
	}
	if err := r.ParseForm(); err != nil || r.PostForm.Get("grant_type") != "client_credentials" || r.PostForm.Get("client_id") != Client || r.PostForm.Get("client_assertion_type") != clientassert.Type {
		answer(w, http.StatusBadRequest, map[string]string{"error": "invalid_request", "error_description": "AADSTS900144: malformed"})
		return
	}
	if !d.accepts(r.PostForm.Get("client_assertion")) {
		answer(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client", "error_description": "AADSTS700027: the certificate is not registered"})
		return
	}
	names := map[string]string{"https://graph.microsoft.com/.default": "graph", "https://api.manage.microsoft.com//.default": "intune"}
	name := names[r.PostForm.Get("scope")]
	if name == "" {
		answer(w, http.StatusBadRequest, map[string]string{"error": "invalid_scope", "error_description": "AADSTS70011: scope"})
		return
	}
	answer(w, http.StatusOK, map[string]any{"token_type": "Bearer", "expires_in": 3599, "access_token": "token-for-" + name})
}

func (d *Double) accepts(raw string) bool {
	signed, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.PS256})
	if err != nil || len(signed.Headers) != 1 {
		return false
	}
	for _, c := range d.registered {
		thumb := sha256.Sum256(c.Raw)
		var claims jwt.Claims
		if signed.Headers[0].ExtraHeaders["x5t#S256"] != base64.RawURLEncoding.EncodeToString(thumb[:]) || signed.Claims(crypto.PublicKey(c.PublicKey), &claims) != nil {
			continue
		}
		return claims.Validate(jwt.Expected{Issuer: Client, Subject: Client, Time: d.clk.Now(),
			AnyAudience: jwt.Audience{"https://login.microsoftonline.com/" + Tenant + "/oauth2/v2.0/token"}}) == nil
	}
	return false
}

func (d *Double) operation(w http.ResponseWriter, r *http.Request, operation string) {
	var body struct {
		Request      Report `json:"request"`
		Notification Report `json:"notification"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		answer(w, http.StatusBadRequest, nil)
		return
	}
	code := "Success"
	got := body.Notification
	if operation == "validateRequest" {
		got = body.Request
		code = d.validate(got.Request)
	}
	if status := d.status[operation+" "+got.Transaction]; status != 0 {
		answer(w, status, nil)
		return
	}
	if got.Transaction == "" || got.Caller == "" || got.Request == "" {
		d.problems = append(d.problems, "incomplete body of "+operation)
	}
	if forced := d.answers[operation]; forced != "" {
		code = forced
	}
	if operation != "validateRequest" && code == "Success" {
		got.Success = operation == "successNotification"
		d.reports = append(d.reports, got)
	}
	answer(w, http.StatusOK, map[string]string{"code": code, "errorDescription": "private detail"})
}

func (d *Double) validate(request string) string {
	der, err := base64.StdEncoding.DecodeString(request)
	if err != nil {
		return "CertificateRequestDecodingFailed"
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return "CertificateRequestDecodingFailed"
	}
	challenge, err := x509util.ParseChallengePassword(der)
	if err != nil || challenge == "" {
		return "ChallengePasswordMissing"
	}
	want, ok := d.challenges[challenge]
	if !ok {
		return "ChallengeDecryptionError"
	}
	if want.commonNameOnly {
		if want.Subject[0] != "CN="+csr.Subject.CommonName {
			return "SubjectNameMismatch"
		}
		return "Success"
	}
	got, ok := namesOf(csr)
	slices.Sort(got.SANs)
	switch {
	case !ok:
		return "CertificateRequestDecodingFailed"
	case len(got.Subject) == 0 && len(want.Subject) != 0:
		return "SubjectNameMissing"
	case !slices.Equal(got.Subject, want.Subject):
		return "SubjectNameMismatch"
	case len(got.SANs) == 0 && len(want.SANs) != 0:
		return "SubjectAltNameMissing"
	case !slices.Equal(got.SANs, slices.Sorted(slices.Values(want.SANs))):
		return "SubjectAltNameMismatch"
	}
	return "Success"
}

// namesOf reads a request on its own, not with the parser under test.
func namesOf(csr *x509.CertificateRequest) (out Names, ok bool) {
	fields := map[string]string{"2.5.4.3": "CN", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.6": "C", "2.5.4.8": "ST", "2.5.4.7": "L",
		"2.5.4.5": "SERIALNUMBER", "1.2.840.113549.1.9.1": "E", "0.9.2342.19200300.100.1.25": "DC"}
	for _, n := range csr.Subject.Names {
		field := fields[n.Type.String()]
		if field == "" {
			field = n.Type.String()
		}
		out.Subject = append(out.Subject, fmt.Sprintf("%s=%v", field, n.Value))
	}
	for _, e := range csr.Extensions {
		if !e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
			continue
		}
		var names []asn1.RawValue
		if rest, err := asn1.Unmarshal(e.Value, &names); err != nil || len(rest) != 0 {
			return out, false
		}
		for _, n := range names {
			kind := map[int]string{1: "EMAIL:", 2: "DNS:", 6: "URI:"}[n.Tag]
			value := string(n.Bytes)
			if n.Tag == 0 {
				var user struct {
					Type  asn1.ObjectIdentifier
					Value string `asn1:"explicit,tag:0,utf8"`
				}
				if _, err := asn1.UnmarshalWithParams(n.FullBytes, &user, "tag:0"); err != nil {
					return out, false
				}
				kind, value = "UPN:", user.Value
			}
			if kind == "" {
				kind = fmt.Sprintf("%d:", n.Tag)
			}
			out.SANs = append(out.SANs, kind+value)
		}
	}
	return out, true
}
