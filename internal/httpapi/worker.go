package httpapi

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/agentproof"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/linuxsteps"
	"github.com/Rismondo-NET/VERNIMP/internal/ratelimit"
	"github.com/Rismondo-NET/VERNIMP/internal/requesttrack"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

// Reuse the edge's live registry check, never a session, tenant header or
// body field. Only the installation index can supply id here.
func (s *Server) agentCell(ctx context.Context, id string) *Server {
	if id == "" || s.SessionCell == nil || s.AgentIndex == nil || s.CellID != "" {
		return nil
	}
	cell := s.SessionCell(ctx, id)
	if cell == nil || cell.CellID != id || cell.Auth != s.Auth || cell.Service == nil || cell.WorkerPort == "" {
		return nil
	}
	return cell
}

func (s *Server) workerAdminRoutes() []route {
	return []route{
		{http.MethodGet, agentPackagePath, false, authz.Manage, s.agentPackage, scopePlatform, viaNone},
		{http.MethodGet, "/api/v1/hosts", false, authz.Read, s.workerHosts, scopeTenant, viaSession},
		{http.MethodGet, "/api/v1/hosts/{id}", false, authz.Read, s.workerHost, scopeTenant, viaSession},
		{http.MethodGet, "/api/v1/hosts/{id}/inventory", false, authz.Read, s.workerInventory, scopeTenant, viaSession},
		{http.MethodPost, "/api/v1/hosts/{id}/inspect", false, authz.Deploy, s.workerInspect, scopeTenant, viaSession},
		{http.MethodGet, "/api/v1/hosts/{id}/adcs-directory", false, authz.Manage, s.adcsDirectory, scopeTenant, viaSession},
		{http.MethodPost, "/api/v1/hosts/{id}/adcs-directory", false, authz.Manage, s.readADCSDirectory, scopeTenant, viaSession},
		{http.MethodPut, "/api/v1/hosts/{id}/display-name", false, authz.Manage, s.renameHost, scopeTenant, viaSession},
		{http.MethodGet, "/api/v1/hosts/{id}/certificates-elsewhere", false, authz.Read, s.certificateElsewhereOptions, scopeTenant, viaSession},
		{http.MethodGet, "/api/v1/certificates-elsewhere", false, authz.Read, s.certificatesElsewhere, scopeTenant, viaSession},
		{http.MethodPut, "/api/v1/certificates-elsewhere", false, authz.Manage, s.setCertificatesElsewhere, scopeTenant, viaSession},
		{http.MethodPost, "/api/v1/hosts/{id}/windows-roles", false, authz.Manage, s.workerRoles, scopeTenant, viaSession},
		{http.MethodPost, "/api/v1/hosts/{id}/mode", false, authz.Deploy, s.workerMode, scopeTenant, viaSession},
		{http.MethodPost, "/api/v1/hosts/{id}/agent-update-policy", false, authz.Manage, s.workerAgentUpdatePolicy, scopeTenant, viaSession},
		{http.MethodPost, "/api/v1/hosts/{id}/agent-update", false, authz.Manage, s.workerAgentUpdate, scopeTenant, viaSession},
		{http.MethodPost, "/api/v1/hosts/{id}/pkcs12-passwords", false, authz.Manage, s.workerLinuxPassword, scopeTenant, viaSession},
		{http.MethodPost, "/api/v1/hosts/automatic-agent-updates", false, authz.Manage, s.workerAutomaticAgentUpdates, scopeTenant, viaSession},
		{http.MethodGet, "/api/v1/settings/production-agent-updates", false, authz.Read, s.productionAgentUpdateSettings, scopeTenant, viaSession},
		{http.MethodPost, "/api/v1/settings/production-agent-updates", false, authz.Manage, s.setProductionAgentUpdatePolicy, scopeTenant, viaSession},
		{http.MethodPost, "/api/v1/settings/production-agent-updates/clear-halt", false, authz.Manage, s.clearProductionAgentReleaseHalt, scopeTenant, viaSession},
		{http.MethodPost, "/api/v1/settings/production-agent-updates/release-slot", false, authz.Manage, s.releaseProductionAgentSlot, scopeTenant, viaSession},
		{http.MethodPost, "/api/v1/hosts/enrolments", false, authz.Manage, s.workerEnrolment, scopeTenant, viaSession},
		{http.MethodGet, "/api/v1/hosts/enrollment-codes", false, authz.Manage, s.workerBulkCodes, scopeTenant, viaSession},
		{http.MethodPost, "/api/v1/hosts/enrollment-codes", false, authz.Manage, s.workerCreateBulkCode, scopeTenant, viaSession},
		{http.MethodDelete, "/api/v1/hosts/enrollment-codes/{id}", false, authz.Manage, s.workerRevokeBulkCode, scopeTenant, viaSession},
		{http.MethodDelete, "/api/v1/hosts/enrollment-codes/{id}/record", false, authz.Manage, s.workerDeleteBulkCode, scopeTenant, viaSession},
		{http.MethodPost, "/api/v1/hosts/{id}/confirm", false, authz.Manage, s.workerConfirm, scopeTenant, viaSession},
		{http.MethodPost, "/api/v1/hosts/{id}/reject", false, authz.Manage, s.workerReject, scopeTenant, viaSession},
		{http.MethodPost, "/api/v1/hosts/{id}/revoke", false, authz.Manage, s.workerRevoke, scopeTenant, viaSession},
		{http.MethodPost, "/api/v1/hosts/{id}/delete", false, authz.Manage, s.workerDelete, scopeTenant, viaSession},
		{http.MethodPost, "/api/v1/hosts/{id}/reinstate", false, authz.Manage, s.workerReinstate, scopeTenant, viaSession},
	}
}

func (s *Server) workerLinuxPassword(c *call) (int, any, error) {
	var in struct {
		Password secretField `json:"password"`
	}
	defer in.Password.value.Zero()
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	id, err := s.as(c).StoreWorkerLinuxPassword(c.r.Context(), c.id(), in.Password.value)
	if err != nil {
		return workerAdminStatus(err)
	}
	return http.StatusCreated, map[string]string{"password_secret_id": id}, nil
}

func workerAdminStatus(err error) (int, any, error) {
	if errors.Is(err, workerchan.ErrUnavailable) {
		return http.StatusServiceUnavailable, map[string]string{"error": "the worker channel is unavailable"}, nil
	}
	return 0, nil, err
}

// Use the same capability for the console and the preflight operation.
// Hosts without a preflight may still rotate an existing selection.
type consoleWorkerHost struct {
	workerchan.Host
	SupportsInitialization bool `json:"supportsBindingInitialization"`
	SeparatesHeld          bool `json:"separatesHeldServices"`
	// Trouble: what to do something about first, see workerchan.Channel.Trouble.
	Trouble string `json:"trouble,omitempty"`
	// IdentityEnded: the agent cannot connect, whatever Trouble comes first.
	IdentityEnded bool `json:"identity_ended,omitempty"`
	// AgentRootLeft: why the agent does not use its tenant's root yet.
	AgentRootLeft string `json:"agent_root_left,omitempty"`
	// ClockOffset: how many seconds the host's clock is ahead of the server's,
	// negative when it is behind. Left out while that does not matter.
	ClockOffset int64 `json:"clock_offset_seconds,omitempty"`
}

func (s *Server) consoleWorker(h workerchan.Host) consoleWorkerHost {
	now := s.Service.Clock.Now()
	view := consoleWorkerHost{Host: h, SupportsInitialization: h.SupportsBindingInitialization(), SeparatesHeld: h.SeparatesHeldServices(), IdentityEnded: h.IdentityEnded(now), ClockOffset: int64(h.ClockOff / time.Second)}
	if s.Service.Workers != nil {
		view.Trouble = s.Service.Workers.Trouble(h)
	}
	if s.CellID != "" {
		view.AgentRootLeft = h.AgentRootLeft()
	}
	return view
}

func (s *Server) workerHosts(c *call) (int, any, error) {
	if !authz.VisibleOwner(c.r.Context(), "") {
		return s.teamHosts(c)
	}
	h, err := s.Service.As(lifecycle.Actor{ID: c.user.ID, Role: authz.Role(c.user.Role)}).ListWorkerHosts(c.r.Context())
	if err != nil {
		return failed(err)
	}
	update, err := s.as(c).WorkerAgentUpdates(c.r.Context(), "")
	if err != nil {
		return workerAdminStatus(err)
	}
	var names []string
	var root string
	var linuxSetups, windowsSetups map[string]string
	if authz.Allow(authz.Role(c.user.Role), authz.Manage) {
		if s.WorkerNames != nil {
			names = s.WorkerNames()
		}
		if ca := s.agentCA(); ca != nil {
			root = ca.Fingerprint()
			linuxSetups, windowsSetups = s.linuxSetups(names, ca), s.setupNames(names, ca)
		}
	}
	hosts := make([]consoleWorkerHost, len(h))
	for i := range h {
		hosts[i] = s.consoleWorker(h[i])
	}
	p, err := store.GetAccessPolicy(c.r.Context(), s.db())
	if err != nil {
		return failed(err)
	}
	disabled := s.WorkerAdoptionDisabled || p.AdoptionDisabled
	return http.StatusOK, struct {
		Hosts            []consoleWorkerHost          `json:"hosts"`
		Update           workerchan.AgentUpdateStatus `json:"agent_updates"`
		Packages         []agentPackageInfo           `json:"agent_packages,omitempty"`
		WorkerPort       string                       `json:"worker_port,omitempty"`
		WorkerNames      []string                     `json:"worker_names,omitempty"`
		RootSHA256       string                       `json:"agent_root_sha256,omitempty"`
		LinuxSetups      map[string]string            `json:"agent_linux_setup_sha256,omitempty"`
		WindowsSetups    map[string]string            `json:"agent_windows_setup_file,omitempty"`
		AdoptionDisabled bool                         `json:"adoptionDisabled,omitempty"`
		// UnassignedAdoptionDisabled: requests from networks in no configured
		// environment are refused, and pending ones cannot be adopted.
		UnassignedAdoptionDisabled bool `json:"unassignedAdoptionDisabled,omitempty"`
	}{hosts, update, s.availablePackages(c), s.WorkerPort, names, root, linuxSetups, windowsSetups, disabled, disabled || s.WorkerUnassignedAdoptionDisabled || p.UnassignedDisabled}, nil
}

type waitingComputerKey struct {
	ID    string    `json:"id"`
	Name  string    `json:"name"`
	Since time.Time `json:"since"`
}

// Show only the current request accepted for a visible certificate. A computer
// can still have other, abandoned keys which it has never reported to us.
func (s *Server) waitingComputerKeys(ctx context.Context, h workerchan.Host) ([]waitingComputerKey, error) {
	if h.ConnectionID == "" || h.BindingPlatform() != "windows" {
		return nil, nil
	}
	rows, err := s.db().QueryContext(ctx, `SELECT c.id,c.name,COALESCE(c.owner_team_id,''),k.outcome_ms
		FROM certificate_local_keys l JOIN certificates c ON c.id=l.certificate_id
		JOIN steps k ON k.job_id=l.request_job_id AND k.name='key' AND k.state='succeeded'
		WHERE l.connection_profile_id=?1 AND c.archived=0 AND k.outcome_ms>?2
		AND NOT EXISTS (SELECT 1 FROM versions v JOIN deployments d ON d.version_id=v.id
			WHERE v.certificate_id=c.id AND (v.order_id=k.job_id OR v.order_id IN (SELECT id FROM acme_orders WHERE job_id=k.job_id))
			AND (d.state='succeeded' OR d.stage IN ('imported','bound','verified')))
		ORDER BY k.outcome_ms,c.id`, h.ConnectionID, store.Ms(s.Service.Clock.Now().Add(-90*24*time.Hour)))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []waitingComputerKey
	for rows.Next() {
		var item waitingComputerKey
		var owner string
		var since int64
		if err := rows.Scan(&item.ID, &item.Name, &owner, &since); err != nil {
			return nil, err
		}
		if authz.VisibleOwner(ctx, owner) {
			item.Since = store.T(since)
			out = append(out, item)
		}
	}
	return out, rows.Err()
}

func (s *Server) workerHost(c *call) (int, any, error) {
	h, err := s.as(c).GetWorkerHost(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	v, err := s.as(c).WorkerInventory(c.r.Context(), h.ID)
	if err != nil {
		return failed(err)
	}
	update, err := s.as(c).WorkerAgentUpdates(c.r.Context(), h.ID)
	if err != nil {
		return workerAdminStatus(err)
	}
	p, err := store.GetAccessPolicy(c.r.Context(), s.db())
	if err != nil {
		return failed(err)
	}
	disabled := s.WorkerAdoptionDisabled || p.AdoptionDisabled
	var destination *store.WindowsDestinationPolicy
	if authz.Allow(authz.Role(c.user.Role), authz.Manage) && h.State == "active" && h.BindingPlatform() == "windows" {
		policy, err := s.as(c).WindowsDestinationPolicy(c.r.Context(), h.ID)
		if err != nil {
			return failed(err)
		}
		destination = &policy
	}
	var matches *map[string][]string
	if c.r.URL.Query().Get("include") == "certificate_matches" {
		// Only fingerprints already reported for this authorized host enter
		// the lookup. An empty map distinguishes no matches from an older API.
		byFingerprint := map[string][]string{}
		matches = &byFingerprint
		if v.Inventory != nil {
			var inventory workerchan.InventoryResult
			if err := json.Unmarshal(v.Inventory.Result, &inventory); err != nil {
				return failed(err)
			}
			fingerprints := make([]string, 0, len(inventory.Certificates))
			for _, cert := range inventory.Certificates {
				fingerprints = append(fingerprints, cert.Fingerprint)
			}
			versions, err := store.InstalledVersions(c.r.Context(), s.db(), fingerprints)
			if err != nil {
				return failed(err)
			}
			for _, match := range versions {
				if authz.VisibleOwner(c.r.Context(), match.OwnerTeamID) {
					byFingerprint[match.Fingerprint] = append(byFingerprint[match.Fingerprint], match.CertificateID)
				}
			}
		}
	}
	var steps *[]linuxsteps.Plan
	if c.r.URL.Query().Get("include") == "service_steps" && h.BindingPlatform() == "linux" {
		// Text for the host administrator, filled in from the stored report.
		var inventory workerchan.InventoryResult
		if v.Inventory != nil {
			if err := json.Unmarshal(v.Inventory.Result, &inventory); err != nil {
				return failed(err)
			}
		}
		plans := linuxsteps.Build(inventory, h.Linux)
		steps = &plans
	}
	elsewhere, err := s.hostCertificatesElsewhere(c.r.Context(), h.ID)
	if err != nil {
		return failed(err)
	}
	states, err := s.Service.HostCertificateStates(c.r.Context(), h.ID)
	if err != nil {
		return failed(err)
	}
	waiting, err := s.waitingComputerKeys(c.r.Context(), h)
	if err != nil {
		return failed(err)
	}
	selfRenewing := []hostSelfRenewing{}
	if v.Inventory != nil {
		// A report that cannot be read names no services. The page still opens.
		var inventory workerchan.InventoryResult
		if json.Unmarshal(v.Inventory.Result, &inventory) != nil {
			inventory = workerchan.InventoryResult{}
		}
		services, err := s.Service.SelfRenewingServices(c.r.Context(), h.ID, inventory)
		if err != nil {
			return failed(err)
		}
		for _, x := range services {
			selfRenewing = append(selfRenewing, hostSelfRenewing{x, blockViews(x.Blocks)})
		}
	}
	return ok(struct {
		consoleWorkerHost
		ServiceSteps               *[]linuxsteps.Plan               `json:"serviceSteps,omitempty"`
		CertificateMatches         *map[string][]string             `json:"certificateMatches,omitempty"`
		Destination                *store.WindowsDestinationPolicy  `json:"destinationPolicy,omitempty"`
		Observations               workerchan.InspectionView        `json:"observations"`
		CertificatesElsewhere      []certificateElsewhereView       `json:"certificatesElsewhere"`
		CertificateStates          []lifecycle.HostCertificateState `json:"certificateStates"`
		WaitingKeys                []waitingComputerKey             `json:"waitingKeys,omitempty"`
		SelfRenewing               []hostSelfRenewing               `json:"selfRenewing"`
		Update                     workerchan.AgentUpdateStatus     `json:"agent_updates"`
		AdoptionDisabled           bool                             `json:"adoptionDisabled,omitempty"`
		UnassignedAdoptionDisabled bool                             `json:"unassignedAdoptionDisabled,omitempty"`
	}{s.consoleWorker(h), steps, matches, destination, v, elsewhere, states, waiting, selfRenewing, update, disabled, disabled || s.WorkerUnassignedAdoptionDisabled || p.UnassignedDisabled})
}

func (s *Server) workerInventory(c *call) (int, any, error) {
	v, err := s.as(c).WorkerInventory(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	return ok(v)
}

func (s *Server) workerInspect(c *call) (int, any, error) {
	if c.r.ContentLength != 0 {
		if err := decode(c, &struct{}{}); err != nil {
			return failed(err)
		}
	}
	key, err := c.key()
	if err != nil {
		return failed(err)
	}
	j, created, err := s.as(c).InspectWorkerHost(c.r.Context(), c.id(), key)
	if err != nil {
		return workerAdminStatus(err)
	}
	return accepted(j, "", created)
}

func (s *Server) workerRoles(c *call) (int, any, error) {
	var in struct {
		Roles    string  `json:"roles"`
		Previous *string `json:"previous"`
		Report   *string `json:"report"`
	}
	if err := decode(c, &in); err != nil || in.Previous == nil || in.Report == nil {
		return failed(errBadRequest)
	}
	h, err := s.as(c).SetWorkerHostRoles(c.r.Context(), c.id(), in.Roles, *in.Previous, *in.Report)
	if err != nil {
		return workerAdminStatus(err)
	}
	return ok(h)
}

func (s *Server) workerMode(c *call) (int, any, error) {
	var in struct {
		Mode string `json:"mode"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	h, err := s.as(c).SetWorkerHostMode(c.r.Context(), c.id(), in.Mode)
	if err != nil {
		return workerAdminStatus(err)
	}
	return ok(h)
}

type workerEnrolmentView struct {
	Code      string    `json:"code"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (s *Server) workerEnrolment(c *call) (int, any, error) {
	var in lifecycle.WorkerEnrolmentInput
	if err := decode(c, &in); err != nil {
		return 0, nil, err
	}
	code, until, err := s.Service.As(lifecycle.Actor{ID: c.user.ID, Role: authz.Role(c.user.Role)}).CreateWorkerEnrolment(c.r.Context(), in)
	if err != nil {
		return workerAdminStatus(err)
	}
	defer code.Zero()
	// One deliberate secret response. This endpoint is not in idempotentCreates.
	return http.StatusCreated, workerEnrolmentView{string(code.Reveal()), until}, nil
}

func (s *Server) workerBulkCodes(c *call) (int, any, error) {
	items, err := s.as(c).WorkerBulkCodes(c.r.Context())
	if err != nil {
		return workerAdminStatus(err)
	}
	return ok(struct {
		Items []workerchan.BulkCode `json:"items"`
	}{items})
}

func (s *Server) workerCreateBulkCode(c *call) (int, any, error) {
	var body struct {
		Name        string          `json:"name"`
		Environment string          `json:"environment"`
		Expires     json.RawMessage `json:"expiresAt"`
	}
	if err := decode(c, &body); err != nil {
		return failed(err)
	}
	in := lifecycle.WorkerBulkCodeInput{Name: body.Name, Environment: body.Environment}
	// Only omission selects an unlimited lifetime. Reject a supplied null
	// just like any other invalid deadline.
	if body.Expires != nil && (json.Unmarshal(body.Expires, &in.Expires) != nil || in.Expires == nil) {
		return failed(errBadRequest)
	}
	b, code, err := s.as(c).CreateWorkerBulkCode(c.r.Context(), in)
	if err != nil {
		return workerAdminStatus(err)
	}
	defer code.Zero()
	c.w.Header().Set("Cache-Control", "no-store")
	return http.StatusCreated, struct {
		workerchan.BulkCode
		Code string `json:"code"`
	}{b, string(code.Reveal())}, nil
}

func (s *Server) workerRevokeBulkCode(c *call) (int, any, error) {
	if c.r.ContentLength != 0 {
		if err := decode(c, &struct{}{}); err != nil {
			return failed(err)
		}
	}
	return http.StatusNoContent, nil, s.as(c).RevokeWorkerBulkCode(c.r.Context(), c.id())
}

// workerDeleteBulkCode keeps the older DELETE on the code itself as revocation
// and deletes the record on its own path.
func (s *Server) workerDeleteBulkCode(c *call) (int, any, error) {
	if c.r.ContentLength != 0 {
		if err := decode(c, &struct{}{}); err != nil {
			return failed(err)
		}
	}
	return http.StatusNoContent, nil, s.as(c).DeleteWorkerBulkCode(c.r.Context(), c.id())
}

func (s *Server) workerConfirm(c *call) (int, any, error) {
	var in struct {
		Fingerprint string  `json:"fingerprint"`
		Environment *string `json:"environment"`
	}
	if err := decode(c, &in); err != nil {
		return 0, nil, err
	}
	var h workerchan.Host
	var err error
	if in.Environment != nil {
		h, err = s.as(c).AdoptWorkerHost(c.r.Context(), c.id(), in.Fingerprint, *in.Environment)
	} else {
		h, err = s.as(c).ConfirmWorkerHost(c.r.Context(), c.id(), in.Fingerprint)
	}
	if err != nil {
		return workerAdminStatus(err)
	}
	return http.StatusOK, h, nil
}

func (s *Server) workerReject(c *call) (int, any, error) {
	if c.r.ContentLength != 0 {
		if err := decode(c, &struct{}{}); err != nil {
			return 0, nil, err
		}
	}
	return http.StatusNoContent, nil, s.Service.As(lifecycle.Actor{ID: c.user.ID, Role: authz.Role(c.user.Role)}).RejectWorkerHost(c.r.Context(), c.r.PathValue("id"))
}

func (s *Server) workerRevoke(c *call) (int, any, error) {
	var in typedConfirmation
	if c.r.ContentLength != 0 {
		if err := decode(c, &in); err != nil {
			return 0, nil, err
		}
	}
	h, err := s.as(c).GetWorkerHost(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	if err := requireTypedName("revoke", in.TypedName, h.Hostname); err != nil {
		return failed(err)
	}
	return http.StatusNoContent, nil, s.as(c).RevokeWorkerHost(c.r.Context(), c.id())
}

func (s *Server) workerDelete(c *call) (int, any, error) {
	if c.r.ContentLength != 0 {
		if err := decode(c, &struct{}{}); err != nil {
			return 0, nil, err
		}
	}
	if err := s.as(c).DeleteWorkerHost(c.r.Context(), c.id()); err != nil {
		return failed(err)
	}
	return nothing()
}

func (s *Server) workerReinstate(c *call) (int, any, error) {
	var in struct {
		Fingerprint string `json:"fingerprint"`
	}
	if err := decode(c, &in); err != nil {
		return 0, nil, err
	}
	h, err := s.Service.As(lifecycle.Actor{ID: c.user.ID, Role: authz.Role(c.user.Role)}).ReinstateWorkerHost(c.r.Context(), c.r.PathValue("id"), in.Fingerprint)
	if err != nil {
		return workerAdminStatus(err)
	}
	return http.StatusOK, h, nil
}

const (
	workerPrefix         = "/worker/v1/"
	workerBootstrapBurst = 6
	workerBootstrapEvery = 10 * time.Second
	workerRequestsBurst  = 120
	workerRequestsEvery  = 500 * time.Millisecond
	workerJSONDepth      = workerchan.ReportJSONDepth
	maxWorkerLease       = 32 << 10
	maxEnrollmentLease   = 48 << 10
	// An agent that receives the allowed names accepts a larger lease.
	maxNamedEnrollmentLease = 80 << 10
)

// agentRootHeader carries what an agent says about its tenant's root (see
// workerchan.ValidAgentRoot) and, in the answer to an idle poll, that root.
const agentRootHeader = "Vernimp-Agent-Root"

type workerRoute struct {
	action string
	max    int64
	scope  routeScope
	via    routeSource
}

var workerRoutes = []workerRoute{
	{"enrol", 16 << 10, scopeTenant, viaEnrollmentCode},
	{"claim", 1024, scopeTenant, viaEnrollmentReceipt},
	{"poll", 4 << 10, scopeTenant, viaAgentCertificate},
	{"certificate-requests", 512, scopeTenant, viaAgentCertificate},
	{"artifact", 1024, scopeTenant, viaAgentCertificate},
	{"report", workerchan.MaxReport, scopeTenant, viaAgentCertificate},
	{"renew", 1024, scopeTenant, viaAgentCertificate},
}

// workerDownload is a GET whose last path segment names what to send, unlike
// the POST actions above. Routes and WorkerHandler both
// read workerDownloads, so the inventory and the listener cannot drift.
type workerDownload struct {
	path  string // after workerPrefix, ending in "/"
	last  string // what the last segment names
	route workerRoute
}

var workerDownloads = []workerDownload{
	{workerAgentPath, "version", workerRoute{action: "agent", scope: scopeTenant, via: viaAgentCertificate}},
	{workerAgentProofPath, "version", workerRoute{action: "agent_proof", scope: scopeTenant, via: viaAgentCertificate}},
	{workerSetupPath, "root", workerRoute{action: "setup", scope: scopeTenant, via: viaAgentRoot}},
}

// WorkerHandler runs only on the separate TLS listener. Do not serve a console
// route or allow URL rewriting here, even for a worker with a valid certificate.
func (edge *Server) WorkerHandler() http.Handler {
	return edge.wrapRequest(edge.workerListener())
}

func (edge *Server) workerListener() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s := edge
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Vernimp-Worker-Versions", workerchan.Version)
		w.Header().Set("Vernimp-Worker-Features", workerchan.WorkerFeatures)
		if r.TLS == nil {
			writeError(w, http.StatusUnauthorized, "worker HTTPS is required")
			return
		}
		var route workerRoute
		var agentVersion string
		method := http.MethodPost
		for _, d := range workerDownloads {
			if version, ok := strings.CutPrefix(r.URL.EscapedPath(), workerPrefix+d.path); ok && version != "" && !strings.ContainsAny(version, "/%") {
				route, agentVersion, method = d.route, version, http.MethodGet
			}
		}
		for _, test := range workerRoutes {
			if r.URL.EscapedPath() == workerPrefix+test.action {
				route = test
				break
			}
		}
		if route.action == "" {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		if r.Method != method {
			w.Header().Set("Allow", method)
			writeError(w, http.StatusMethodNotAllowed, method+" required")
			return
		}
		// An agent that asked for its tenant's root in the handshake has to name
		// the same host here. Such a name is never one of the allowed hosts, so
		// it is worth nothing on a connection that was opened with another.
		agentRoot := s.AgentRoots.Tenant(r.TLS.ServerName)
		if agentRoot != "" && r.Host != r.TLS.ServerName || agentRoot == "" && !s.hostAllowed(r.Host) {
			writeError(w, http.StatusMisdirectedRequest, "this host name is not served here")
			return
		}
		// Setup loads the agent, so it does not speak its protocol yet.
		if r.Header.Get("Vernimp-Worker-Version") != workerchan.Version && route.action != "setup" {
			writeError(w, http.StatusUpgradeRequired, "unsupported worker protocol version")
			return
		}
		src := source(r)
		if ip, err := netip.ParseAddr(src); err == nil {
			src = ip.WithZone("").Unmap().String()
		}
		bootstrap := route.action == "enrol" || route.action == "claim"
		s.limiters()
		limiter, key := s.workerRequests, ratelimit.SourceKey(src)
		if bootstrap {
			limiter, key = s.workerBootstrap, src
		}
		if ok, wait := limiter.Allow(key); !ok {
			w.Header().Set("Retry-After", strconv.Itoa(int((wait+time.Second-1)/time.Second)))
			s.workerRefused(w, r, src, route.action, http.StatusTooManyRequests, "too many worker requests")
			return
		}
		if route.action == "setup" {
			s.serveSetup(w, r, agentVersion)
			return
		}
		// Consume bounded bytes before checking media type or identity, but do
		// not decode attacker-controlled fields before identity and quarantine.
		if r.ContentLength > route.max {
			writeError(w, http.StatusRequestEntityTooLarge, "the worker request is too large")
			return
		}
		raw, readErr := io.ReadAll(http.MaxBytesReader(w, r.Body, route.max))
		defer clear(raw)
		var size *http.MaxBytesError
		if errors.As(readErr, &size) {
			writeError(w, http.StatusRequestEntityTooLarge, "the worker request is too large")
			return
		}
		if method == http.MethodPost {
			mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || mt != "application/json" {
				writeError(w, http.StatusUnsupportedMediaType, "the request body must be application/json")
				return
			}
		}
		var leaf *x509.Certificate
		if len(r.TLS.PeerCertificates) != 0 {
			leaf = r.TLS.PeerCertificates[0]
		}
		decodeInput := func() (lifecycle.WorkerInput, error) {
			if readErr != nil || r.URL.RawQuery != "" || r.URL.ForceQuery {
				return lifecycle.WorkerInput{}, workerchan.ErrInvalid
			}
			if route.action == "agent" || route.action == "agent_proof" {
				ids := r.Header.Values("Vernimp-Agent-Lease")
				if len(ids) != 1 {
					return lifecycle.WorkerInput{}, workerchan.ErrInvalid
				}
				return lifecycle.WorkerInput{Version: agentVersion, Lease: ids[0]}, nil
			}
			if !workerchan.ValidReportJSON(raw) {
				return lifecycle.WorkerInput{}, workerchan.ErrInvalid
			}
			r.Body = io.NopCloser(bytes.NewReader(raw))
			return decodeWorker(&call{w: w, r: r}, route.action)
		}
		if s.CellID != "" || s.SessionCell != nil || s.AgentIndex != nil || (s.Auth != nil && s.Auth.PlatformOnly()) {
			refuse := func() {
				edge.workerRefused(w, r, src, route.action, http.StatusUnauthorized, "worker authentication required")
			}
			if s.CellID != "" || s.AgentIndex == nil || s.SessionCell == nil || route.scope != scopeTenant {
				refuse()
				return
			}
			var id string
			switch route.via {
			case viaAgentCertificate:
				id = s.AgentIndex.Host(r.Context(), leaf, agentRoot, route.action == "renew")
			case viaEnrollmentCode, viaEnrollmentReceipt:
				// Never let a presented host identity change cells by supplying
				// another bootstrap credential. Installed clients bootstrap without TLS client auth.
				if leaf != nil {
					refuse()
					return
				}
				in, err := decodeInput()
				defer in.Code.Zero()
				defer in.Receipt.Zero()
				if err != nil {
					refuse()
					return
				}
				if in.Adoption {
					id = s.AgentIndex.Adoption(r.Context(), src)
					if id == "" {
						s.workerRefused(w, r, src, route.action, http.StatusForbidden, "worker adoption is disabled")
						return
					}
				} else if route.via == viaEnrollmentCode {
					id = s.AgentIndex.Bootstrap(r.Context(), in.Code, false)
				} else {
					id = s.AgentIndex.Bootstrap(r.Context(), in.Receipt, true)
				}
				decodeInput = func() (lifecycle.WorkerInput, error) { return in, nil }
			}
			// Whoever trusts one tenant's root is served by that tenant alone.
			if agentRoot != "" && id != agentRoot {
				refuse()
				return
			}
			s = edge.agentCell(r.Context(), id)
			if s == nil {
				refuse()
				return
			}
			if bootstrap {
				// Successful bootstraps use the cell's budget instead of
				// depleting the shared source budget behind one address.
				s.limiters()
				if ok, _ := s.workerBootstrap.Allow(src); !ok {
					refuse()
					return
				}
			}
		}
		result, err := s.Service.As(lifecycle.WorkerActor()).WorkerRequest(r.Context(), route.action, src, agentRoot != "", leaf, decodeInput)
		if err != nil {
			if edge.AgentIndex != nil && bootstrap {
				s.workerBootstrap.Refund(src)
				edge.workerRefused(w, r, src, route.action, http.StatusUnauthorized, "worker authentication required")
				return
			}
			status, msg := http.StatusServiceUnavailable, "worker channel is unavailable"
			switch {
			case errors.Is(err, workerchan.ErrSuspended) && (route.action == "poll" || route.action == "renew"):
				status, msg = http.StatusConflict, "worker request does not match the required state"
				if route.action == "poll" { // a refused renewal writes, and an agent asks for one every few minutes
					limiter.Refund(key)
				}
			case errors.Is(err, workerchan.ErrAuth), errors.Is(err, workerchan.ErrSuspended):
				status, msg = http.StatusUnauthorized, "worker authentication required"
			case errors.Is(err, authz.ErrRole):
				status, msg = http.StatusForbidden, "certificate requests are disabled"
			case errors.Is(err, workerchan.ErrSource):
				status, msg = http.StatusForbidden, "worker source address is not approved"
			case route.action == "certificate-requests" && errors.Is(err, lifecycle.ErrConflict):
				// The request service's own sentences: they say what to do and
				// name no host.
				status, msg = http.StatusConflict, strings.TrimPrefix(err.Error(), lifecycle.ErrConflict.Error()+": ")
			case errors.Is(err, workerchan.ErrLease), errors.Is(err, workerchan.ErrConflict), errors.Is(err, lifecycle.ErrConflict),
				errors.Is(err, workerchan.ErrAgentProofMissing):
				status, msg = http.StatusConflict, "worker request does not match the required state"
			case errors.Is(err, workerchan.ErrInvalid):
				status, msg = http.StatusBadRequest, "invalid worker request"
			}
			s.workerRefused(w, r, src, route.action, status, msg)
			return
		}
		if !bootstrap || edge.AgentIndex != nil {
			limiter.Refund(key)
		}
		switch v := result.(type) {
		case workerchan.Certificate:
			status := http.StatusOK
			if v.State == "pending" {
				status = http.StatusAccepted
			}
			writeJSON(w, status, v)
		case lifecycle.WorkerPoll:
			defer v.RequestCode.Zero()
			setRequestHeaders := func() {
				if v.RequestDecisions != "" {
					w.Header().Set("Vernimp-Request-Decisions", v.RequestDecisions)
				}
				if v.RequestStatus != "" {
					w.Header().Set("Vernimp-Request-Status", v.RequestStatus)
				}
				if !v.RequestCode.IsZero() {
					w.Header().Set("Vernimp-Request-Code", string(v.RequestCode.Reveal()))
					if v.RequestScope != "" {
						w.Header().Set("Vernimp-Request-Inventory", v.RequestScope)
					}
					if len(v.RequestDestinations) > 0 {
						w.Header().Set("Vernimp-Request-Destinations", strings.Join(v.RequestDestinations, ","))
					}
				}
			}
			defer v.Password.Zero()
			defer v.ArtifactToken.Zero()
			for _, password := range v.BindingPasswords {
				defer password.Zero()
			}
			if v.WindowsRoles != "" {
				w.Header().Set("Vernimp-Windows-Roles", v.WindowsRoles)
			}
			w.Header().Set("Vernimp-Agent-Update-Policy", v.AgentPolicy)
			if len(v.LinuxRemovedReceipts) > 0 {
				w.Header().Set(workerchan.LinuxRemovedReceiptsHeader, strings.Join(v.LinuxRemovedReceipts, ","))
			} else if v.LinuxReceiptRetention {
				w.Header().Set(workerchan.LinuxRemovedReceiptsHeader, "-")
			}
			if v.AgentAck != "" {
				w.Header().Set("Vernimp-Agent-Update-Ack", v.AgentAck)
			}
			if v.AgentRollbackOverride != "" {
				w.Header().Set("Vernimp-Agent-Rollback-Override", v.AgentRollbackOverride)
			}
			if v.ID == "" {
				if len(v.AgentRoot) != 0 {
					w.Header().Set(agentRootHeader, base64.StdEncoding.EncodeToString(v.AgentRoot))
				}
				setRequestHeaders()
				s.setWorkerPollHeaders(r.Context(), w, v.Mode)
				if v.AskAgain {
					// An agent from before this release ignores it on this answer.
					w.Header().Set("Retry-After", "1")
				}
				w.WriteHeader(http.StatusNoContent)
				return
			}
			answer := leaseAnswer(v.Lease)
			defer clear(answer.Operation)
			payload, err := json.Marshal(answer)
			defer clear(payload)
			limit := maxWorkerLease
			if v.Operation.Enrollment != nil {
				limit = maxEnrollmentLease
				if len(v.Operation.Enrollment.AllowedNames)+len(v.Operation.Enrollment.AllowedSuffixes) != 0 {
					limit = maxNamedEnrollmentLease
				}
			}
			if err != nil || len(payload) > limit {
				writeError(w, http.StatusServiceUnavailable, "worker channel is unavailable")
				return
			}
			if v.Operation.Enrollment != nil {
				w.Header().Set("Vernimp-Agent-Enrollment", "1")
			}
			setRequestHeaders()
			s.setWorkerPollHeaders(r.Context(), w, v.Mode)
			// Only this lease's response names the features it may use, for
			// example certificate details for an explicit inspection.
			w.Header().Set("Vernimp-Worker-Features", v.Lease.Features())
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			_, _ = w.Write(payload)
		case agentproof.Proof:
			writeJSON(w, http.StatusOK, v)
		case lifecycle.WorkerAgentBinary:
			defer v.File.Close()
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", strconv.FormatInt(v.File.Size, 10))
			w.Header().Set("Vernimp-Agent-SHA256", v.SHA256)
			// The file may take as long as the lease lasts, all other answers
			// have the listener's WriteTimeout. Recorders have no deadline.
			_ = http.NewResponseController(w).SetWriteDeadline(s.Service.Clock.Now().Add(workerchan.AgentUpdateLeaseDuration))
			if _, err := io.CopyN(w, v.File, v.File.Size); err != nil {
				// If this is not recorded, the outcome stays unknown.
				_ = v.CutOff(context.WithoutCancel(r.Context()))
			}
		case []byte:
			defer clear(v)
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", strconv.Itoa(len(v)))
			_, _ = w.Write(v)
		default:
			if route.action == "certificate-requests" {
				w.WriteHeader(http.StatusAccepted)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}
	})
}

func (s *Server) setWorkerPollHeaders(ctx context.Context, w http.ResponseWriter, mode string) {
	w.Header().Set("Vernimp-Worker-Mode", mode)
	if origin := s.Service.AgentConsoleURL(ctx); origin != "" {
		w.Header().Set("Vernimp-Console-URL", origin)
	}
}

func (s *Server) workerRefused(w http.ResponseWriter, r *http.Request, src, action string, status int, msg string) {
	_ = s.Audit.Aggregate(r.Context(), audit.Event{Actor: "worker_channel", Action: "worker.request_refused", Outcome: audit.OutcomeDenied,
		Detail: map[string]any{"source": src, "operation": action, "status": status}})
	writeError(w, status, msg)
}

func decodeWorker(c *call, action string) (lifecycle.WorkerInput, error) {
	var out lifecycle.WorkerInput
	var err error
	if values := c.r.Header.Values("Vernimp-Request-Tags"); len(values) != 0 {
		if len(values) != 1 || (action != "poll" && action != "certificate-requests") ||
			requesttrack.Tags(values[0]) == nil || (action == "certificate-requests" && !requesttrack.Valid(values[0])) {
			return out, workerchan.ErrInvalid
		}
		out.RequestTags = values[0]
	}
	switch action {
	case "certificate-requests":
		var body struct {
			Destination string          `json:"destination"`
			Proposal    json.RawMessage `json:"proposal"`
		}
		err = decode(c, &body)
		out.Destination = body.Destination
		if err == nil && body.Proposal != nil {
			var p requesttrack.Proposal
			dec := json.NewDecoder(bytes.NewReader(body.Proposal))
			dec.DisallowUnknownFields()
			if dec.Decode(&p) != nil || !p.Valid(out.Destination) || out.RequestTags == "" {
				return out, workerchan.ErrInvalid
			}
			out.Proposal = &p
		}
	case "enrol":
		var b struct {
			Hostname string          `json:"hostname"`
			Code     json.RawMessage `json:"code"`
			Adoption json.RawMessage `json:"adoption"`
			Receipt  secretField     `json:"receipt"`
			CSR      string          `json:"csr"`
		}
		err = decode(c, &b)
		out.Hostname, out.Receipt = b.Hostname, b.Receipt.value
		defer clear(b.Code)
		if err == nil && b.Adoption != nil {
			if b.Code != nil || !bytes.Equal(b.Adoption, []byte("true")) {
				return out, workerchan.ErrInvalid
			}
			out.Adoption = true
		} else if err == nil && b.Code != nil {
			var code secretField
			err = code.UnmarshalJSON(b.Code)
			out.Code = code.value
		}
		if err == nil {
			out.CSR, err = base64.StdEncoding.Strict().DecodeString(b.CSR)
			if err == nil && base64.StdEncoding.EncodeToString(out.CSR) != b.CSR {
				err = workerchan.ErrInvalid
			}
		}
	case "claim":
		var b struct {
			Receipt secretField `json:"receipt"`
		}
		err = decode(c, &b)
		out.Receipt = b.Receipt.value
	case "poll":
		var b struct {
			Version                 string                  `json:"agent_version"`
			LegacyMode              string                  `json:"legacy_mode"`
			Linux                   *linuxbinding.HostScope `json:"linux"`
			LinuxReceiptKeys        []string                `json:"linux_receipt_keys"`
			LinuxReceiptQuarantined bool                    `json:"linux_receipt_quarantined"`
		}
		err = decode(c, &b)
		out.Version = b.Version
		out.LegacyMode = b.LegacyMode
		if err == nil {
			out.AgentPoll, err = workerAgentPoll(c.r, b.Linux != nil)
			out.AgentPoll.Linux = b.Linux
			out.AgentPoll.LinuxReceiptKeys = b.LinuxReceiptKeys
			out.AgentPoll.LinuxReceiptQuarantined = b.LinuxReceiptQuarantined
		}
	case "artifact":
		var b struct {
			ID    string      `json:"id"`
			Lease string      `json:"lease"`
			Token secretField `json:"token"`
		}
		err = decode(c, &b)
		out.ID, out.Lease, out.ArtifactToken = b.ID, b.Lease, b.Token.value
	case "report":
		err = decode(c, &out.Report)
	case "renew":
		err = decode(c, &struct{}{})
		out.AgentPoll.Time = agentTime(c.r)
	}
	return out, err
}

type workerLeaseAnswer struct {
	ID        string          `json:"id"`
	Lease     string          `json:"lease"`
	Seconds   int             `json:"lease_seconds"`
	Operation json.RawMessage `json:"operation"`
}

func leaseAnswer(v workerchan.Lease) workerLeaseAnswer {
	// Secret fields exist only in the worker wire response, never in the
	// generic operation/result types or the kept API answer store.
	type op struct {
		workerchan.Operation
		Password         string            `json:"password,omitempty"`
		Token            string            `json:"artifact_token,omitempty"`
		Unbind           *string           `json:"fingerprint,omitempty"`
		Replaces         *string           `json:"replaces,omitempty"`
		BindingPasswords map[string]string `json:"binding_passwords,omitempty"`
	}
	body := workerLeaseAnswer{ID: v.ID, Lease: v.Lease, Seconds: v.Seconds}
	o := op{Operation: v.Operation, Password: string(v.Password.Reveal()), Token: string(v.ArtifactToken.Reveal()), Replaces: v.Replaces}
	if len(v.BindingPasswords) != 0 {
		o.BindingPasswords = make(map[string]string, len(v.BindingPasswords))
		for id, password := range v.BindingPasswords {
			o.BindingPasswords[id] = string(password.Reveal())
		}
	}
	// An embedded and explicit field of the same name does not fall through
	// when empty; always set it when the operation specifies the fingerprint.
	if v.Operation.Fingerprint != "" || v.Operation.Kind == workerchan.Bind {
		o.Unbind = &v.Operation.Fingerprint
	}
	body.Operation, _ = json.Marshal(o)
	return body
}

func (s *Server) renameHost(c *call) (int, any, error) {
	var in struct {
		Name        *string `json:"name"`
		CurrentName *string `json:"currentName"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if in.Name == nil || in.CurrentName == nil {
		return failed(errBadRequest)
	}
	if err := s.as(c).RenameWorkerHost(c.r.Context(), c.id(), *in.CurrentName, *in.Name); err != nil {
		return failed(err)
	}
	return nothing()
}
