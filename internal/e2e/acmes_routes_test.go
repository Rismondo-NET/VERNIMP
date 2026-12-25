package e2e_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/asn1"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/go-acme/lego/v4/acme"
	lego "github.com/go-acme/lego/v4/acme/api"
	jose "github.com/go-jose/go-jose/v4"

	"github.com/Rismondo-NET/VERNIMP/internal/acmeserver"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func init() {
	registerEndpointChecks(afterSignOut, "vernimp enrollment", func(w *world, _ *client) {
		exerciseACMESRoutes(w.t, w)
	})
	openapi3filter.RegisterBodyDecoder("application/jose+json", func(body io.Reader, _ http.Header, _ *openapi3.SchemaRef, _ openapi3filter.EncodingFn) (any, error) {
		var value any
		err := json.NewDecoder(body).Decode(&value)
		return value, err
	})
	openapi3filter.RegisterBodyDecoder("application/pem-certificate-chain", func(body io.Reader, _ http.Header, _ *openapi3.SchemaRef, _ openapi3filter.EncodingFn) (any, error) {
		raw, err := io.ReadAll(body)
		return string(raw), err
	})
}

type acmesWire struct {
	base  http.RoundTripper
	world *world
}

func (wire acmesWire) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := wire.base.RoundTrip(req)
	if err != nil || resp.StatusCode >= 300 {
		return resp, err
	}
	data, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return nil, err
	}
	checked := req.Clone(req.Context())
	if req.GetBody != nil {
		checked.Body, err = req.GetBody()
		if err != nil {
			return nil, err
		}
	}
	route, params, err := wire.world.spec.FindRoute(checked)
	if err != nil {
		return nil, err
	}
	in := &openapi3filter.RequestValidationInput{Request: checked, PathParams: params, Route: route, Options: &openapi3filter.Options{
		IncludeResponseStatus: true, AuthenticationFunc: openapi3filter.NoopAuthenticationFunc,
	}}
	if err := openapi3filter.ValidateRequest(req.Context(), in); err != nil {
		return nil, fmt.Errorf("%s %s request schema: %w", req.Method, route.Path, err)
	}
	out := &openapi3filter.ResponseValidationInput{RequestValidationInput: in, Status: resp.StatusCode, Header: resp.Header, Options: in.Options}
	out.SetBodyBytes(data)
	if err := openapi3filter.ValidateResponse(req.Context(), out); err != nil {
		return nil, fmt.Errorf("%s %s response schema: %w", req.Method, route.Path, err)
	}
	resp.Body = io.NopCloser(bytes.NewReader(data))
	wire.world.markExercised(req.Method + " " + route.Path)
	return resp, nil
}

func exerciseACMESRoutes(t *testing.T, w *world) {
	t.Helper()
	exerciseACMEProductionConsoleApprovals(t, w)
	const host = "route-enrollment.example.test"
	protocol := acmeserver.New(w.app.Service.IssuingCA, w.app.Engine, acmeserver.Options{
		Origin: w.srv.URL, Validate: func(_ context.Context, _ acmeserver.Profile, p acmeserver.Proof) error {
			if p.Identifier != host || p.Type != "dns-01" || !strings.HasPrefix(p.KeyAuthorization, p.Token+".") {
				return fmt.Errorf("unexpected validation proof")
			}
			return nil
		},
	})
	w.app.API.Enrollment, w.app.Service.Enrollment = protocol, protocol
	admin := w.admin()
	caID := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{
		"name": "Enrollment route CA", "environment": "lab", "issuerUrl": "http://pki.example.test/enrollment-routes.crt",
		"crlUrl": "http://pki.example.test/enrollment-routes.crl",
	}))
	const profiles = "/api/v1/acme-profiles"
	cfg := admin.must(201, "POST", profiles, map[string]any{"name": "Route enrollment", "caId": caID, "identifiers": []string{host},
		"keyTypes": []string{"ecdsa-p256"}, "challenges": []string{"dns-01"}, "validityDays": 30, "accountOrdersPerHour": 10,
		"profileOrdersPerHour": 20, "accountFailuresPerHour": 5, "profileFailuresPerHour": 10})
	admin.must(200, "GET", profiles, nil)
	scoped := profiles + "/" + cfg["id"].(string)
	admin.must(200, "POST", scoped+"/activate", nil)
	binding := admin.must(201, "POST", scoped+"/eab", map[string]any{"label": "Routes client"})
	admin.must(200, "GET", scoped+"/eab", nil)
	preview := admin.must(200, "POST", scoped+"/cert-manager", map[string]any{
		"namespace": "enrollment", "name": "route", "dnsName": host, "keyType": "ecdsa-p256",
		"accountSecret": "account", "tlsSecret": "route-tls", "eabId": binding["id"], "eabSecret": "binding", "systemTrust": true,
		"rfc2136": map[string]string{"serverIp": "10.20.30.53", "keyName": "update.example.test", "secret": "dns-update"},
	})
	if preview["issuer"] == nil || preview["certificate"] == nil {
		t.Fatal("missing cert-manager resources")
	}
	directory := cfg["directory"].(string)
	base := strings.TrimSuffix(directory, "/directory")
	client := *w.srv.Client()
	client.Transport = acmesWire{client.Transport, w}
	resp, err := client.Get(base + "/new-nonce")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 204 || resp.Header.Get("Replay-Nonce") == "" {
		t.Fatal("new-nonce GET did not return a nonce")
	}
	oldKey := acmesRouteKey(t)
	core, err := lego.New(&client, "vernimp-route-check", directory, "", oldKey)
	if err != nil {
		t.Fatal(err)
	}
	account, err := core.Accounts.NewEAB(acme.Account{}, binding["id"].(string), binding["hmacKey"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := core.Accounts.Get(account.Location); err != nil {
		t.Fatal(err)
	}
	accountID := account.Location[strings.LastIndex(account.Location, "/")+1:]
	acmesSignedRoute(t, &client, oldKey, base+"/orders/"+accountID, account.Location, base+"/new-nonce", nil)
	o := acmesFinalizeRouteOrder(t, w, core, host)
	next := acmesFinalizeRouteOrder(t, w, core, host)
	if o.Certificate == next.Certificate {
		t.Fatal("renewing must create a distinct order certificate URL")
	}
	inventory := objects(admin.must(200, "GET", "/api/v1/certificates", nil)["certificates"])
	var enrolled []map[string]any
	for _, entry := range inventory {
		if entry["acmeProfileId"] == cfg["id"] {
			enrolled = append(enrolled, entry)
		}
	}
	if len(enrolled) != 1 {
		t.Fatalf("same-scope orders produced %d inventory entries, want 1", len(enrolled))
	}
	entry := admin.must(200, "GET", "/api/v1/certificates/"+enrolled[0]["id"].(string), nil)
	history := objects(entry["versions"])
	if len(history) != 2 || history[0]["number"] != float64(2) || history[1]["number"] != float64(1) ||
		history[0]["id"] == history[1]["id"] {
		t.Fatal("certificate detail must show the two distinct versions, newest first")
	}
	chain, _, err := core.Certificates.Get(o.Certificate, true)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := pem.Decode(chain)
	if leaf == nil {
		t.Fatal("missing issued certificate")
	}
	if err := core.Certificates.Revoke(acme.RevokeCertMessage{Certificate: base64.RawURLEncoding.EncodeToString(leaf.Bytes)}); err != nil {
		t.Fatal(err)
	}
	inner, err := json.Marshal(map[string]any{"account": account.Location, "oldKey": jose.JSONWebKey{Key: oldKey.Public()}})
	if err != nil {
		t.Fatal(err)
	}
	rollover := base + "/key-change"
	nested := acmesRouteJWS(t, acmesRouteKey(t), rollover, "", "", inner)
	acmesSignedRoute(t, &client, oldKey, rollover, account.Location, base+"/new-nonce", []byte(nested))
	admin.must(200, "GET", scoped+"/accounts", nil)
	admin.must(200, "GET", scoped+"/orders", nil)
	admin.must(204, "POST", scoped+"/accounts/"+accountID+"/deactivate", nil)
	admin.must(204, "DELETE", scoped+"/eab/"+binding["id"].(string), nil)

	request := admin.must(201, "POST", "/api/v1/csr-requests", map[string]any{"caId": caID, "pem": acmesCSRPem(t, host), "validityDays": 7})
	csrPath := "/api/v1/csr-requests/" + request["certificateId"].(string)
	admin.must(200, "GET", csrPath, nil)
	admin.must(200, "POST", csrPath+"/sign", nil)
	admin.must(200, "GET", csrPath+"/certificate/pem", nil)
}

func TestACMEProductionConsoleApprovals(t *testing.T) {
	exerciseACMEProductionConsoleApprovals(t, newWorld(t))
}

func exerciseACMEProductionConsoleApprovals(t *testing.T, w *world) {
	t.Helper()
	w.askAgain("always")
	defer w.askAgain("1h")
	var workHeld atomic.Bool
	options := acmeserver.Options{
		Origin: w.srv.URL, Validate: func(context.Context, acmeserver.Profile, acmeserver.Proof) error { return nil },
		WorkHeld: func() (bool, error) { return workHeld.Load(), nil },
	}
	protocol := acmeserver.New(w.app.Service.IssuingCA, w.app.Engine, options)
	w.app.API.Enrollment, w.app.Service.Enrollment = protocol, protocol
	admin := w.admin()
	unconfirmed := w.newClient()
	unconfirmed.signIn("admin", adminPassword)
	caID := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{"name": "Enrollment Production CA", "environment": "production"}))
	caActivation, _ := approveRootActivation(w, admin, caID, map[string]any{})
	admin.must(200, "POST", issuingCAsPath+"/"+caID+"/activate", caActivation)
	cfg := admin.must(201, "POST", "/api/v1/acme-profiles", enrollmentProfileInput("Production enrollment profile", caID))
	profile := cfg["id"].(string)
	if cfg["activationPending"] != true || cfg["directory"] != nil {
		t.Fatal("production profile is available before approval")
	}
	path := "/api/v1/acme-profiles/" + profile
	checkApproval := func(action string) {
		t.Helper()
		preview := admin.must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": action, "acmeProfileId": profile})
		named := objects(preview["named"])
		if preview["required"] != "single_use" || len(named) != 1 || named[0]["id"] != profile || named[0]["type"] != "acme_profile" {
			t.Fatalf("approval preview: %v", preview)
		}
		unconfirmed.must(400, "POST", "/api/v1/approvals", map[string]any{
			"kind": "single_use", "action": action, "objects": named,
		})
		w.singleUse(admin, action, [2]string{"acme_profile", profile})
	}
	admin.must(403, "POST", path+"/activate", nil)
	checkApproval("acme_profile_activate")
	cfg = admin.must(200, "POST", path+"/activate", nil)
	payload := map[string]any{"label": "Enrollment client", "grantDays": 10}
	admin.must(403, "POST", path+"/eab", payload)
	checkApproval("acme_eab_create")
	credential := admin.must(201, "POST", path+"/eab", payload)
	grant := credential["grantId"].(string)
	a := w.approvals(admin)[grant]
	if a["kind"] != "standing" || a["action"] != "acme_enroll" || a["state"] != "active" {
		t.Fatalf("standing grant was not shown in Approvals: %v", a)
	}
	if refs := objects(a["objects"]); len(refs) != 1 || refs[0]["type"] != "acme_profile" || refs[0]["id"] != profile {
		t.Fatal("the enrollment grant lost its exact profile reference")
	}
	expires := a["expiresAt"]
	admin.must(400, "POST", approvals+"/"+grant+"/confirm", map[string]any{"removeEndDate": true, "password": adminPassword})
	w.expect(w.approvals(admin)[grant], "expiresAt", expires)
	core := newACMERouteClient(t, w, cfg["directory"].(string), credential)
	accounts := objects(admin.must(200, "GET", path+"/accounts", nil)["accounts"])
	accountID := accounts[0]["id"].(string)
	grantAlertOpen := func() bool {
		var count int
		if err := w.app.DB.SQL().QueryRow(`SELECT COUNT(*) FROM alerts WHERE object_id=? AND condition='acme_grant_expiring' AND state='open'`, profile+"/"+accountID).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count == 1
	}
	options.GrantWarningDays = 2
	customWarning := acmeserver.New(w.app.Service.IssuingCA, w.app.Engine, options)
	if err := customWarning.Sweep(w.ctx); err != nil || grantAlertOpen() {
		t.Fatalf("the two-day warning opened ten days ahead: %v", err)
	}
	if err := protocol.Sweep(w.ctx); err != nil {
		t.Fatal(err)
	}
	if !grantAlertOpen() {
		t.Fatal("expected an alert for the grant ending within 14 days")
	}
	if err := protocol.Sweep(w.ctx); err != nil {
		t.Fatal(err)
	}
	var alertID string
	var occurrences int
	alertDetails := `SELECT id,occurrences FROM alerts WHERE object_id=? AND condition='acme_grant_expiring' AND state='open'`
	if err := w.app.DB.SQL().QueryRow(alertDetails, profile+"/"+accountID).Scan(&alertID, &occurrences); err != nil || occurrences != 1 {
		t.Fatalf("an unchanged warning counted as another occurrence: %d, %v", occurrences, err)
	}
	w.clk.Advance(10 * 24 * time.Hour)
	if err := protocol.Sweep(w.ctx); err != nil {
		t.Fatal(err)
	}
	var expiredAlertID string
	if err := w.app.DB.SQL().QueryRow(alertDetails, profile+"/"+accountID).Scan(&expiredAlertID, &occurrences); err != nil || expiredAlertID != alertID || occurrences != 2 {
		t.Fatalf("expiry did not update the existing warning: %q, %d, %v", expiredAlertID, occurrences, err)
	}
	admin = w.admin()
	if _, err := core.Orders.New([]string{"route-enrollment.example.test"}); err == nil || !strings.Contains(err.Error(), "enrollment grant") {
		t.Fatalf("new order after grant expiration: %v", err)
	}
	expired := objects(admin.must(200, "GET", path+"/accounts", nil)["accounts"])[0]
	if expired["grantState"] != "expired" || expired["grantExpiresAt"] == nil {
		t.Fatalf("expired account grant is missing from inventory: %v", expired)
	}
	w.expect(objects(admin.must(200, "GET", path+"/eab", nil)["keys"])[0], "grantState", "expired")
	renewPath := path + "/accounts/" + accountID + "/renew-grant"
	admin.must(403, "POST", renewPath, map[string]any{"grantDays": 30})
	renew := "acme_grant_renew"
	refs := [][2]string{{"acme_profile", profile}, {"acme_account", accountID}}
	preview := admin.must(200, "POST", "/api/v1/approvals/preview", map[string]any{
		"action": renew, "acmeProfileId": profile, "acmeAccountId": accountID,
	})
	named := objects(preview["named"])
	if preview["required"] != "single_use" || len(named) != 2 ||
		named[0]["type"] != "acme_account" || named[0]["id"] != accountID || named[1]["type"] != "acme_profile" || named[1]["id"] != profile {
		t.Fatalf("renewal preview should name the profile and account: %v", preview)
	}
	admin.must(400, "POST", "/api/v1/approvals/preview", map[string]any{
		"action": renew, "acmeProfileId": profile, "acmeAccountId": accountID, "mcpPreview": true,
	})
	admin.must(400, "POST", "/api/v1/approvals", map[string]any{
		"password": adminPassword, "kind": "single_use", "action": renew,
		"objects": []map[string]string{{"type": "acme_profile", "id": profile}},
	})
	admin.must(400, "POST", "/api/v1/approvals", map[string]any{
		"kind": "single_use", "action": renew, "objects": named,
	})
	admin.must(400, "POST", "/api/v1/approvals", map[string]any{
		"password": adminPassword, "kind": "single_use", "action": renew,
		"objects": append(named, map[string]any{"type": "ca_profile", "id": caID}),
	})
	other := admin.must(201, "POST", "/api/v1/acme-profiles", enrollmentProfileInput("Other production profile", caID))
	admin.must(400, "POST", "/api/v1/approvals", map[string]any{
		"password": adminPassword, "kind": "single_use", "action": renew,
		"objects": []map[string]string{{"type": "acme_profile", "id": other["id"].(string)}, {"type": "acme_account", "id": accountID}},
	})
	w.singleUse(admin, renew, refs...)
	if _, err := protocol.RenewEnrollmentGrant(approval.WithMCPToken(w.ctx, "test-mcp-token", "admin"), "test", profile, accountID, 30); err == nil || !strings.Contains(err.Error(), "console session") {
		t.Fatalf("MCP renewal refusal: %v", err)
	}
	workHeld.Store(true)
	admin.must(409, "POST", renewPath, map[string]any{"grantDays": 30})
	workHeld.Store(false)
	renewed := admin.must(200, "POST", renewPath, map[string]any{"grantDays": 30})
	if renewed["id"] != accountID || renewed["grantId"] == grant || renewed["grantState"] != "active" || grantAlertOpen() {
		t.Fatalf("renewal did not replace the grant and close the alert: %v", renewed)
	}
	if _, err := core.Orders.New([]string{"route-enrollment.example.test"}); err != nil {
		t.Fatalf("existing account key could not order with the renewed grant: %v", err)
	}
	admin.must(403, "POST", renewPath, map[string]any{"grantDays": 30})
	var history int
	if err := w.app.DB.SQL().QueryRow("SELECT COUNT(*) FROM acmes_enrollment_grants WHERE eab_id=?", credential["id"]).Scan(&history); err != nil || history != 2 {
		t.Fatalf("grant history counts %d grants: %v", history, err)
	}
	acmesFinalizeRouteOrder(t, w, core, "route-enrollment.example.test")
	var used int
	if err := w.app.DB.SQL().QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action='approval.used' AND object_id=?
		AND json_extract(detail,'$.account')=? AND json_extract(detail,'$.version') IS NOT NULL`, renewed["grantId"], accountID).Scan(&used); err != nil || used != 1 {
		t.Fatalf("the replacement grant must authorize issuance: count=%d, error=%v", used, err)
	}
	// A year is named in its approval, and that approval covers no other length.
	year := admin.must(200, "POST", "/api/v1/approvals/preview", map[string]any{
		"action": renew, "acmeProfileId": profile, "acmeAccountId": accountID, "grantDays": 365,
	})
	if !slices.ContainsFunc(objects(year["named"]), func(o map[string]any) bool { return o["type"] == "enrollment_days" && o["id"] == "365" }) {
		t.Fatalf("the preview for a year does not name its length: %v", year["named"])
	}
	w.singleUse(admin, renew, append([][2]string{{"enrollment_days", "365"}}, refs...)...)
	admin.must(403, "POST", renewPath, map[string]any{})
	admin.must(403, "POST", renewPath, map[string]any{"grantDays": 366})
	long := admin.must(200, "POST", renewPath, map[string]any{"grantDays": 365})
	if ends, err := time.Parse(time.RFC3339Nano, long["grantExpiresAt"].(string)); err != nil || ends.Sub(w.clk.Now()).Round(time.Hour) != 365*24*time.Hour {
		t.Fatalf("a renewal for 365 days ends at %v: %v", long["grantExpiresAt"], err)
	}
	if w.approvals(admin)[renewed["grantId"].(string)]["state"] != "revoked" {
		t.Fatal("replacing an active grant left it active")
	}
	w.singleUse(admin, renew, refs...)
	replacement := admin.must(200, "POST", renewPath, map[string]any{})
	if w.approvals(admin)[long["grantId"].(string)]["state"] != "revoked" {
		t.Fatal("replacing a grant of a year left it active")
	}
	admin.must(204, "POST", path+"/accounts/"+accountID+"/deactivate", nil)
	if w.approvals(admin)[replacement["grantId"].(string)]["state"] != "revoked" {
		t.Fatal("deactivating the account left its grant active")
	}
	w.singleUse(admin, "acme_eab_create", [2]string{"acme_profile", profile})
	spare := admin.must(201, "POST", path+"/eab", map[string]any{"label": "Spare enrollment", "grantDays": 10})
	spareGrant := spare["grantId"].(string)
	revokePath := approvals + "/" + spareGrant + "/revoke"
	admin.must(400, "POST", revokePath, typedName(spareGrant))
	admin.must(200, "POST", revokePath, typedName("Production enrollment profile"))
}

func TestACMEAndCSRInventoryLifecycle(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	protocol := acmeserver.New(w.app.Service.IssuingCA, w.app.Engine, acmeserver.Options{
		Origin: w.srv.URL, Validate: func(context.Context, acmeserver.Profile, acmeserver.Proof) error { return nil },
	})
	w.app.API.Enrollment, w.app.Service.Enrollment = protocol, protocol
	admin := w.admin()
	caID := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{"name": "Inventory CA", "environment": "lab"}))
	cfg := admin.must(201, "POST", "/api/v1/acme-profiles", enrollmentProfileInput("Inventory ACME", caID))
	path := "/api/v1/acme-profiles/" + cfg["id"].(string)
	credential := admin.must(201, "POST", path+"/eab", map[string]any{"label": "Inventory client"})
	core := newACMERouteClient(t, w, cfg["directory"].(string), credential)
	contacts := objects(admin.must(200, "GET", path+"/accounts", nil)["accounts"])
	viewer := w.user("viewer")
	redacted := objects(viewer.must(200, "GET", path+"/accounts", nil)["accounts"])
	if len(contacts) != 1 || contacts[0]["contacts"] == nil || len(redacted) != 1 || redacted[0]["contacts"] != nil {
		t.Fatal("account contacts must be visible to administrators and hidden from viewers")
	}
	const host = "route-enrollment.example.test"
	signCSR := func(c *client) string {
		t.Helper()
		draft := c.must(201, "POST", "/api/v1/csr-requests", map[string]any{"caId": caID, "pem": acmesCSRPem(t, host), "validityDays": 30})
		requestURL := "/api/v1/csr-requests/" + draft["certificateId"].(string)
		signed := c.must(200, "POST", requestURL+"/sign", nil)
		c.must(200, "GET", requestURL+"/certificate/pem", nil)
		return signed["certificateId"].(string)
	}
	acmesFinalizeRouteOrder(t, w, core, host)
	csrCertID := signCSR(admin)
	acmeCertID := ""
	certificates := objects(viewer.must(200, "GET", "/api/v1/certificates", nil)["certificates"])
	for _, c := range certificates {
		if c["acmeProfileId"] == cfg["id"] {
			acmeCertID = c["id"].(string)
		}
	}
	if acmeCertID == "" {
		t.Fatal("missing ACME inventory entry")
	}
	report := objects(viewer.must(200, "GET", "/api/v1/reports/certificates", nil)["certificates"])
	csvData := m14Download(t, viewer, "/api/v1/reports/certificates?format=csv", "text/csv")
	records, err := csv.NewReader(bytes.NewReader(csvData)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	calendar := strings.ReplaceAll(string(m14Download(t, viewer, "/api/v1/reports/expiry.ics", "text/calendar")), "\r\n ", "")
	for _, certID := range []string{acmeCertID, csrCertID} {
		version, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), certID)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := pki.ParseCertificatesPEM([]byte(version.LeafPEM))
		if err != nil {
			t.Fatal(err)
		}
		for _, extension := range leaf[0].Extensions {
			if extension.Id.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 24}) {
				t.Fatal("the issuer copied the request's TLS feature extension")
			}
		}
		detail := viewer.must(200, "GET", "/api/v1/certificates/"+certID, nil)
		w.expect(detail, "state", "client_renewed")
		refused := admin.must(409, "PUT", "/api/v1/certificates/"+certID+"/name", map[string]any{"name": "Renamed", "currentName": detail["name"]})
		if msg, _ := refused["error"].(string); !strings.Contains(msg, "VERNIMP generates the name") {
			t.Fatalf("rename of a %v certificate: %v", detail["source"], refused)
		}
		for _, rows := range [][]map[string]any{certificates, report} {
			found := false
			for _, row := range rows {
				if row["id"] != certID {
					continue
				}
				found = true
				w.expect(row, "state", detail["state"])
				w.expect(row, "source", detail["source"])
				if row["renewalStartsAt"] != nil || row["renewal_start"] != nil {
					t.Fatalf("client-renewed certificate has a scheduled renewal: %v", row)
				}
			}
			if !found {
				t.Fatalf("client-renewed certificate %s missing from inventory", certID)
			}
		}
		if detail["renewalStartsAt"] != nil {
			t.Fatalf("client-renewed certificate detail has a scheduled renewal: %v", detail["renewalStartsAt"])
		}
		var fields []string
		for _, row := range records[1:] {
			if row[0] == certID {
				fields = row
				break
			}
		}
		if len(fields) == 0 || fields[7] != "" || fields[8] != "client_renewed" {
			t.Fatalf("CSV lifecycle or renewal start mismatch for %s: %v", certID, fields)
		}
		_, event, found := strings.Cut(calendar, "UID:"+certID+"-expiry@vernimp\r\n")
		event, _, _ = strings.Cut(event, "END:VEVENT")
		if !found || !strings.Contains(event, "X-VERNIMP-CERTIFICATE-STATE:client_renewed\r\n") ||
			strings.Contains(calendar, "UID:"+certID+"-renewal@vernimp") {
			t.Fatalf("calendar lifecycle or event mismatch for %s: %s", certID, event)
		}

		binding := map[string]any{"certificateId": certID, "kind": fortios.KindAdminServerCert}
		requireKeylessRefusal := func(path string, body map[string]any) {
			t.Helper()
			result := admin.must(400, "POST", path, body)
			if !strings.Contains(fmt.Sprint(result["error"]), "private key is held by its requester") {
				t.Fatalf("wrong refusal for %s: %v", path, result)
			}
		}
		requireKeylessRefusal("/api/v1/consumers/"+w.consumerID+"/bindings", binding)
		preview := map[string]any{"action": "pair", "certificateId": certID, "consumerId": w.consumerID, "bindingKind": fortios.KindAdminServerCert}
		requireKeylessRefusal("/api/v1/approvals/preview", preview)
	}
	w.clk.Advance(20 * 24 * time.Hour)
	admin = w.admin()
	if err := w.app.Service.Schedule(w.ctx); err != nil {
		t.Fatal(err)
	}
	assertExpiry := func(want bool) {
		t.Helper()
		for _, certID := range []string{acmeCertID, csrCertID} {
			var open bool
			err := w.app.DB.SQL().QueryRow("SELECT EXISTS(SELECT 1 FROM alerts WHERE object_id=? AND condition=? AND state='open')",
				certID, lifecycle.ConditionExpiring).Scan(&open)
			if err != nil || open != want {
				t.Fatalf("certificate %s open expiry alert = %v, want %v, error %v", certID, open, want, err)
			}
		}
	}
	assertExpiry(true)
	acmesFinalizeRouteOrder(t, w, core, host)
	if next := signCSR(admin); next != csrCertID {
		t.Fatalf("renewal returned CSR inventory ID %s, expected %s", next, csrCertID)
	}
	if err := w.app.Service.Schedule(w.ctx); err != nil {
		t.Fatal(err)
	}
	assertExpiry(false)
}

func enrollmentProfileInput(name, caID string) map[string]any {
	return map[string]any{"name": name, "caId": caID, "identifiers": []string{"route-enrollment.example.test"},
		"keyTypes": []string{"ecdsa-p256"}, "challenges": []string{"dns-01"}, "validityDays": 30, "accountOrdersPerHour": 10,
		"profileOrdersPerHour": 20, "accountFailuresPerHour": 5, "profileFailuresPerHour": 10}
}

func newACMERouteClient(t *testing.T, w *world, directory string, credential map[string]any) *lego.Core {
	t.Helper()
	core, err := lego.New(w.srv.Client(), "vernimp-inventory-check", directory, "", acmesRouteKey(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := core.Accounts.NewEAB(acme.Account{Contact: []string{"mailto:client@example.test"}}, credential["id"].(string), credential["hmacKey"].(string)); err != nil {
		t.Fatal(err)
	}
	return core
}

func acmesFinalizeRouteOrder(t *testing.T, w *world, core *lego.Core, host string) acme.ExtendedOrder {
	t.Helper()
	order, err := core.Orders.New([]string{host})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := core.Orders.Get(order.Location); err != nil {
		t.Fatal(err)
	}
	auth, err := core.Authorizations.Get(order.Authorizations[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := core.Challenges.New(auth.Challenges[0].URL); err != nil {
		t.Fatal(err)
	}
	if err := w.driveUntil(func() bool {
		ch, err := core.Challenges.Get(auth.Challenges[0].URL)
		if err != nil || ch.Status == "invalid" {
			t.Fatalf("challenge route status %s: %v", ch.Status, err)
		}
		return ch.Status == "valid"
	}); err != nil {
		t.Fatal(err)
	}
	csr := acmesMustStapleCSR(t, host)
	issued, err := core.Orders.UpdateForCSR(order.Finalize, csr)
	if err != nil {
		t.Fatal(err)
	}
	return issued
}

func acmesRouteKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func acmesRouteJWS(t *testing.T, key *ecdsa.PrivateKey, target, account, nonce string, payload []byte) string {
	t.Helper()
	if payload == nil {
		payload = []byte{}
	}
	options := (&jose.SignerOptions{}).WithHeader("url", target)
	if account == "" {
		options.EmbedJWK = true
	} else {
		options.WithHeader("kid", account)
	}
	if nonce != "" {
		options.WithHeader("nonce", nonce)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, options)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	return sig.FullSerialize()
}

func acmesSignedRoute(t *testing.T, client *http.Client, key *ecdsa.PrivateKey, target, account, nonceURL string, payload []byte) {
	t.Helper()
	nonce, err := client.Head(nonceURL)
	if err != nil {
		t.Fatal(err)
	}
	_ = nonce.Body.Close()
	signed := acmesRouteJWS(t, key, target, account, nonce.Header.Get("Replay-Nonce"), payload)
	resp, err := client.Post(target, "application/jose+json", strings.NewReader(signed))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("%s status %d, want 200", target, resp.StatusCode)
	}
}
