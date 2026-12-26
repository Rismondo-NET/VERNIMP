package httpapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/mcp"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type mcpTool struct {
	mcp.Tool
	// needs is the permission a token must have to use the tool.
	needs   string
	scope   routeScope
	via     routeSource
	route   string
	idArg   string
	mutates bool
	run     func(*call, func(*call) (int, any, error), mcp.Arguments) (int, any, error)
}

func (t mcpTool) routeFor(args mcp.Arguments) string {
	if t.Name == "deliver" && args.Int("versionNumber") != 0 {
		return "POST /api/v1/consumers/{id}/redeploy"
	}
	return t.route
}

func (s *Server) mcpTools() []mcpTool {
	str := func(description string, maxLength int) mcp.Property {
		return mcp.Property{Type: "string", MinLength: 1, MaxLength: maxLength, Description: description}
	}
	tool := func(scope routeScope, via routeSource, needs, name, description, route, idArg string, properties map[string]mcp.Property, required ...string) mcpTool {
		if properties == nil {
			properties = map[string]mcp.Property{}
		}
		return mcpTool{needs: needs, Tool: mcp.Tool{Name: name, Description: description, InputSchema: mcp.InputSchema{
			Type: "object", Properties: properties, Required: required}},
			route: route, idArg: idArg, scope: scope, via: via}
	}
	certID := str("Certificate ID from list_certificates", 128)
	consumerID := str("Consumer ID from list_consumers", 128)
	jobID := str("Job ID from list_jobs", 128)
	key := str("Reuse the same key when repeating a request after an interrupted response", 128)

	cert := tool(scopeTenant, viaMCPToken, "certificates:read", "get_certificate", "Get one certificate by exact name or ID, including its versions, bindings, delivery state and renewal plan.",
		"GET /api/v1/certificates/{id}", "id", map[string]mcp.Property{"id": certID, "name": str("Exact certificate name", 256)})
	cert.run = s.mcpGetCertificate
	alerts := tool(scopeTenant, viaMCPToken, "work:read", "list_alerts", "List alerts. Returns open alerts unless state is set to closed.",
		"GET /api/v1/alerts", "", map[string]mcp.Property{"state": {Type: "string", Enum: []string{"open", "closed"}}})
	alerts.run = mcpListAlerts
	renew := tool(scopeTenant, viaMCPToken, "certificates:renew", "renew_certificate", "Queue a forced renewal. Requires administrator privileges and follows the MCP approval policy.",
		"POST /api/v1/certificates/{id}/force-renew", "certificateId", map[string]mcp.Property{
			"certificateId": certID, "idempotencyKey": key}, "certificateId")
	renew.mutates = true
	deliver := tool(scopeTenant, viaMCPToken, "delivery:deliver", "deliver", "Queue delivery of a certificate to every binding of that certificate on the consumer. The optional binding selects the certificate without narrowing the delivery. Returns the bindings in scope at submission.",
		"POST /api/v1/consumers/{id}/deploy", "consumerId", map[string]mcp.Property{
			"consumerId": consumerID, "certificateId": certID, "bindingId": str("Optional binding of this certificate on the consumer", 128),
			"versionNumber":  {Type: "integer", Minimum: 1, Description: "Certificate version number, defaults to newest"},
			"idempotencyKey": key,
		}, "consumerId", "certificateId")
	deliver.mutates, deliver.run = true, s.mcpDeliver
	retry := tool(scopeTenant, viaMCPToken, "work:retry", "retry_job", "Retry a failed or parked job. The original job's role and the MCP approval policy apply.",
		"POST /api/v1/jobs/{id}/retry", "id", map[string]mcp.Property{"id": jobID}, "id")
	retry.mutates = true
	host := tool(scopeTenant, viaMCPToken, "systems:add_computer", "add_host", "Start host enrollment and return its one-time enrollment code and expiry.",
		"POST /api/v1/hosts/enrolments", "", map[string]mcp.Property{
			"hostname": str("Host name", 253), "address": str("Address from which the host connects", 253),
			"environment": {Type: "string", Enum: []string{"lab", "staging", "production"}},
		}, "hostname", "address", "environment")
	host.mutates, host.run = true, mcpAddHost

	certs := tool(scopeTenant, viaMCPToken, "certificates:read", "list_certificates", "List certificate names, expiry, renewal start, environment, CA profile and verified and total binding counts.",
		"GET /api/v1/certificates", "", map[string]mcp.Property{"category": {Type: "string", Enum: []string{string(store.Services), string(store.Devices)},
			Description: "Only the servers and services, or only the certificates that clients and devices got through SCEP or EST. Defaults to all."}})
	certs.run = mcpListCertificates
	return []mcpTool{
		certs,
		cert,
		tool(scopeTenant, viaMCPToken, "systems:read", "list_consumers", "List certificate consumers.", "GET /api/v1/consumers", "", nil),
		tool(scopeTenant, viaMCPToken, "systems:read", "get_consumer", "Get a consumer, its bindings and delivery state.",
			"GET /api/v1/consumers/{id}", "id", map[string]mcp.Property{"id": consumerID}, "id"),
		tool(scopeTenant, viaMCPToken, "systems:read", "list_hosts", "List enrolled worker hosts and enrollment state.", "GET /api/v1/hosts", "", nil),
		alerts,
		tool(scopeTenant, viaMCPToken, "work:read", "list_jobs", "List recent jobs, newest first.", "GET /api/v1/jobs", "", nil),
		tool(scopeTenant, viaMCPToken, "work:read", "get_job", "Get a job and its steps.", "GET /api/v1/jobs/{id}", "id", map[string]mcp.Property{"id": jobID}, "id"),
		renew, deliver, retry, host,
	}
}

// mcpScopes lists the permissions a token can be given here: those that a tool
// needs. The tools that change something are not offered in a tenant.
func (s *Server) mcpScopes() []string {
	var scopes []string
	for _, tool := range s.mcpTools() {
		if s.CellID == "" || !tool.mutates {
			scopes = append(scopes, tool.needs)
		}
	}
	slices.Sort(scopes)
	return slices.Compact(scopes)
}

func mcpListAlerts(c *call, handle func(*call) (int, any, error), args mcp.Arguments) (int, any, error) {
	state := args.String("state")
	if state == "" {
		state = "open"
	}
	c.r.URL.RawQuery = url.Values{"state": {state}}.Encode()
	return handle(c)
}

func mcpListCertificates(c *call, handle func(*call) (int, any, error), args mcp.Arguments) (int, any, error) {
	if category := args.String("category"); category != "" {
		c.r.URL.RawQuery = url.Values{"category": {category}}.Encode()
	}
	return handle(c)
}

type mcpBinding struct {
	ID             string `json:"id"`
	Kind           string `json:"kind"`
	ConsumerID     string `json:"consumerId"`
	DeliveryState  string `json:"deliveryState,omitempty"`
	LastDeliveryID string `json:"lastDeliveryId,omitempty"`
}

func (s *Server) mcpGetCertificate(c *call, handle func(*call) (int, any, error), args mcp.Arguments) (int, any, error) {
	id, name := c.id(), args.String("name")
	if (id == "") == (name == "") {
		return failed(fmt.Errorf("%w: provide either id or name", errBadRequest))
	}
	ctx := c.r.Context()
	if name != "" {
		cert, err := store.FindCertificateByName(ctx, s.db(), name)
		if err != nil {
			return failed(err)
		}
		id = cert.ID
		c.r.SetPathValue("id", id)
	}
	status, body, err := handle(c)
	if err != nil {
		return failed(err)
	}
	detail := body.(certificateDetail)
	all, err := store.ListCertificateBindings(ctx, s.db(), id)
	if err != nil {
		return failed(err)
	}
	bindings := make([]mcpBinding, 0, len(all))
	for _, b := range all {
		visible, err := s.visibleTeamResource(c, "binding", b.ID)
		if err != nil {
			return failed(err)
		}
		if !visible {
			continue
		}
		out := mcpBinding{ID: b.ID, Kind: b.Kind, ConsumerID: b.ConsumerID, DeliveryState: "pending"}
		for _, d := range detail.Deployments {
			if i := slices.IndexFunc(d.Bindings, func(p placeView) bool { return p.BindingID == b.ID }); i >= 0 {
				out.DeliveryState, out.LastDeliveryID = d.Bindings[i].State, d.ID
				break
			}
		}
		bindings = append(bindings, out)
	}
	plan := map[string]any{"startsAt": detail.RenewalStartsAt, "source": detail.RenewalSource, "window": detail.RenewalWindow,
		"problem": detail.RenewalProblem, "approvalNeededBy": detail.ApprovalNeededBy, "renewBeforeDays": detail.RenewBeforeDays,
		"standingApproval": nil}
	grants, err := s.Service.Approvals.StandingFor(ctx, s.db(), id)
	if err != nil {
		return failed(err)
	}
	if len(grants) != 0 {
		end := stamp(grants[0].Expires)
		ends := "No end date"
		if end != nil {
			ends = *end
		}
		plan["standingApproval"] = map[string]any{"id": grants[0].ID, "expiresAt": end, "ends": ends}
	}
	return status, struct {
		certificateDetail
		Bindings []mcpBinding   `json:"bindings"`
		Plan     map[string]any `json:"plan"`
	}{detail, bindings, plan}, nil
}

func (s *Server) mcpDeliver(c *call, handle func(*call) (int, any, error), args mcp.Arguments) (int, any, error) {
	certID := args.String("certificateId")
	bindings, err := store.ListBindings(c.r.Context(), s.db(), c.id(), certID)
	if err != nil {
		return failed(err)
	}
	bindingID := args.String("bindingId")
	if len(bindings) == 0 {
		return failed(store.ErrNotFound)
	}
	if bindingID == "" {
		bindingID = bindings[0].ID
	}
	if !slices.ContainsFunc(bindings, func(b store.Binding) bool { return b.ID == bindingID }) {
		return failed(store.ErrNotFound)
	}
	mcpRequestBody(c, bindingRequest{BindingID: bindingID, VersionNumber: args.Int("versionNumber")})
	status, body, err := handle(c)
	if err != nil {
		return failed(err)
	}
	out := make([]mcpBinding, 0, len(bindings))
	for _, b := range bindings {
		out = append(out, mcpBinding{ID: b.ID, Kind: b.Kind, ConsumerID: b.ConsumerID})
	}
	return status, struct {
		jobAccepted
		CertificateID string       `json:"certificateId"`
		ConsumerID    string       `json:"consumerId"`
		Bindings      []mcpBinding `json:"bindings"`
		Scope         string       `json:"scope"`
	}{body.(jobAccepted), certID, c.id(), out, "All bindings of this certificate on the consumer at submission."}, nil
}

func mcpAddHost(c *call, handle func(*call) (int, any, error), args mcp.Arguments) (int, any, error) {
	mcpRequestBody(c, lifecycle.WorkerEnrolmentInput{
		Hostname: args.String("hostname"), Address: args.String("address"), Environment: args.String("environment"),
	})
	status, body, err := handle(c)
	if enrolment, ok := body.(workerEnrolmentView); ok {
		body = map[string]any{"enrolmentCode": enrolment.Code, "expires_at": enrolment.ExpiresAt}
	}
	return status, body, err
}

func mcpRequestBody(c *call, body any) {
	// All callers use structs of strings and integers already checked against
	// the input schema. The original RPC body is never sent to the API handler.
	data, _ := json.Marshal(body)
	c.r.Body = io.NopCloser(bytes.NewReader(data))
	c.r.ContentLength = int64(len(data))
	c.r.Header.Set("Content-Type", "application/json")
}
