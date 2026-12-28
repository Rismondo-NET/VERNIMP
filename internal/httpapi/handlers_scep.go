package httpapi

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/scep"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const scepProfilesPath = "/api/v1/scep-profiles"

func (s *Server) scepRoutes() []route {
	const profile = scepProfilesPath + "/{id}"
	return []route{
		{http.MethodPost, "/api/v1/alerts/{id}/resume-enrollment", false, authz.ManageEnrollment, s.resumeDeviceEnrollment, scopeTenant, viaSession},
		{http.MethodGet, scepProfilesPath, false, authz.Read, s.scepProfiles, scopeTenant, viaSession},
		{http.MethodPost, scepProfilesPath, false, authz.ManageEnrollment, s.createSCEPProfile, scopeTenant, viaSession},
		{http.MethodGet, profile, false, authz.Read, s.scepProfile, scopeTenant, viaSession},
		{http.MethodPut, profile, false, authz.ManageEnrollment, s.updateSCEPProfile, scopeTenant, viaSession},
		{http.MethodDelete, profile, false, authz.ManageEnrollment, s.deleteSCEPProfile, scopeTenant, viaSession},
		{http.MethodPost, profile + "/grant", false, authz.ManageEnrollment, s.grantSCEPProfile, scopeTenant, viaSession},
		{http.MethodDelete, profile + "/grant", false, authz.ManageEnrollment, s.revokeSCEPGrant, scopeTenant, viaSession},
		{http.MethodPost, profile + "/resume", false, authz.ManageEnrollment, s.resumeSCEPProfile, scopeTenant, viaSession},
		{http.MethodPut, profile + "/without-label", false, authz.ManageEnrollment, s.setSCEPWithoutLabel, scopeTenant, viaSession},
		{http.MethodPost, profile + "/challenge", false, authz.ManageEnrollment, s.rotateSCEPChallenge, scopeTenant, viaSession},
		{http.MethodPost, profile + "/intune-certificate", false, authz.ManageEnrollment, s.replaceSCEPIntuneCertificate, scopeTenant, viaSession},
		{http.MethodGet, profile + "/intune-script", false, authz.ManageEnrollment, s.scepIntuneScript, scopeTenant, viaSession},
		{http.MethodPut, profile + "/intune-connection", false, authz.ManageEnrollment, s.connectSCEPIntune, scopeTenant, viaSession},
		{http.MethodPost, profile + "/intune-check", false, authz.ManageEnrollment, s.checkSCEPIntune, scopeTenant, viaSession},
		{http.MethodPost, profile + "/intune-profiles", false, authz.ManageEnrollment, s.readSCEPIntuneProfiles, scopeTenant, viaSession},
		{http.MethodPost, profile + "/intune-mark", false, authz.ManageEnrollment, s.newSCEPIntuneMark, scopeTenant, viaSession},
		{http.MethodPost, profile + "/intune-assignments", false, authz.ManageEnrollment, s.confirmSCEPIntuneAssignments, scopeTenant, viaSession},
		{http.MethodGet, profile + "/challenges", false, authz.ManageEnrollment, s.scepChallenges, scopeTenant, viaSession},
		{http.MethodPost, profile + "/challenges", false, authz.ManageEnrollment, s.createSCEPChallenge, scopeTenant, viaSession},
		{http.MethodDelete, profile + "/challenges/{challenge}", false, authz.ManageEnrollment, s.revokeSCEPChallenge, scopeTenant, viaSession},
		{http.MethodGet, profile + "/requests", false, authz.Read, s.scepRequests, scopeTenant, viaSession},
		{http.MethodPost, profile + "/requests/{request}/approve", false, authz.ManageEnrollment, s.approveSCEPRequest, scopeTenant, viaSession},
		{http.MethodPost, profile + "/requests/{request}/deny", false, authz.ManageEnrollment, s.denySCEPRequest, scopeTenant, viaSession},
		{http.MethodPost, profile + "/requests/{request}/revoked", false, authz.ManageEnrollment, s.recordSCEPRevocation, scopeTenant, viaSession},
		{http.MethodGet, "/api/v1/ca-profiles/{id}/registration-certificates", false, authz.ManageEnrollment, s.scepRegistrationCertificates, scopeTenant, viaSession},
	}
}

// scepProfileResult carries a challenge only in the one answer that shows it.
type scepProfileResult struct {
	scep.Profile
	Challenge string `json:"challenge,omitempty"`
}

func scepResult(c *call, p scep.Profile, secret vault.Secret) scepProfileResult {
	defer secret.Zero()
	c.w.Header().Set("Cache-Control", "no-store")
	return scepProfileResult{p, string(secret.Reveal())}
}

func (s *Server) scepProfiles(c *call) (int, any, error) {
	items, err := s.as(c).SCEPProfiles(c.r.Context())
	if err != nil {
		return failed(err)
	}
	rows := s.SCEP.Attempts.Recent()
	rows = slices.DeleteFunc(rows, func(row scep.DeviceAttempt) bool {
		return !slices.ContainsFunc(items, func(p scep.Profile) bool { return p.ID == row.ProfileID })
	})
	out := map[string]any{"profiles": items, "estAvailable": s.SCEP.ESTAddress("") != "", "serverAddressSet": s.SCEP.HasAddress(), "intuneNames": s.SCEP.OffersIntuneNames(), "attempts": rows}
	if unmatched := s.unmatchedAttempts(c); unmatched != nil {
		out["unmatchedAttempts"] = unmatched.Recent()
	}
	return ok(out)
}

// Only the listener knows about connections that never named a profile.
// Never infer platform access from the role in the selected tenant.
func (s *Server) unmatchedAttempts(c *call) *scep.Attempts {
	if c.edge != nil && c.platformAdmin() {
		return &c.edge.Unmatched
	}
	if c.tenant.ActiveTenantID == "" && s.CellID == "" && s.settingsAdmin(c) == nil {
		return &s.Unmatched
	}
	return nil
}

func (s *Server) scepProfile(c *call) (int, any, error) {
	p, err := s.as(c).SCEPProfile(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	if p.Protocol != scep.ProtocolEST {
		return ok(p)
	}
	out := estProfileDetail{Profile: p, WithoutLabelOffered: s.withoutLabelOffered()}
	if out.WithoutLabelOffered {
		out.WithoutLabelURL = s.SCEP.ESTWithoutLabel()
	}
	if out.WithoutLabelNow, err = p.WithoutLabelNow(); err != nil {
		return failed(err)
	}
	return ok(out)
}

// estProfileDetail says who has the EST address without a label.
// WithoutLabelOffered is false where tenants share the EST listener: there the
// label alone says which tenant a device means.
type estProfileDetail struct {
	scep.Profile
	WithoutLabelOffered bool                      `json:"withoutLabelOffered"`
	WithoutLabelNow     *scep.WithoutLabelProfile `json:"withoutLabelNow,omitempty"`
}

// withoutLabelOffered says that one tenant has the EST listener to itself.
func (s *Server) withoutLabelOffered() bool { return s.SessionCell == nil && s.CellID == "" }

func (s *Server) setSCEPWithoutLabel(c *call) (int, any, error) {
	if c.token == "" {
		return failed(errForbidden)
	}
	var in struct {
		On      *bool   `json:"on"`
		Current *string `json:"current"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if in.On == nil || in.Current == nil {
		return failed(errBadRequest)
	}
	if *in.On && !s.withoutLabelOffered() {
		return failed(fmt.Errorf("%w: tenants share the EST address of this server, so a device needs the address with the label", lifecycle.ErrConflict))
	}
	if err := s.as(c).SetSCEPWithoutLabel(c.r.Context(), c.id(), *in.On, *in.Current); err != nil {
		return failed(err)
	}
	return http.StatusNoContent, nil, nil
}

// scepRegistrationCertificates lists what a new or changed SCEP profile of an
// AD CS CA can answer Windows devices with.
func (s *Server) scepRegistrationCertificates(c *call) (int, any, error) {
	items, err := s.as(c).SCEPRegistrationCertificates(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	return ok(map[string]any{"certificates": items})
}

func (s *Server) createSCEPProfile(c *call) (int, any, error) {
	if c.token == "" {
		return failed(errForbidden)
	}
	var in scep.ProfileInput
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	p, secret, err := s.as(c).CreateSCEPProfile(c.r.Context(), in)
	if err != nil {
		return failed(err)
	}
	return made(scepResult(c, p, secret))
}

func (s *Server) updateSCEPProfile(c *call) (int, any, error) {
	if c.token == "" {
		return failed(errForbidden)
	}
	var in scep.ProfileInput
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	p, secret, err := s.as(c).UpdateSCEPProfile(c.r.Context(), c.id(), in)
	if errors.Is(err, scep.ErrProfileChanged) {
		return http.StatusConflict, map[string]string{"code": "scep_profile_changed", "error": scep.ErrProfileChanged.Error()}, nil
	}
	if err != nil {
		return failed(err)
	}
	return ok(scepResult(c, p, secret))
}

func (s *Server) deleteSCEPProfile(c *call) (int, any, error) {
	if c.token == "" {
		return failed(errForbidden)
	}
	if err := s.as(c).DeleteSCEPProfile(c.r.Context(), c.id()); err != nil {
		return failed(err)
	}
	return http.StatusNoContent, nil, nil
}

func (s *Server) grantSCEPProfile(c *call) (int, any, error) {
	if c.token == "" {
		return failed(errForbidden)
	}
	var in struct {
		GrantDays int `json:"grantDays"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	p, err := s.as(c).GrantSCEPProfile(c.r.Context(), c.id(), in.GrantDays)
	if err != nil {
		return failed(err)
	}
	return ok(p)
}

func (s *Server) revokeSCEPGrant(c *call) (int, any, error) {
	if err := s.as(c).RevokeSCEPGrant(c.r.Context(), c.id()); err != nil {
		return failed(err)
	}
	return http.StatusNoContent, nil, nil
}

func (s *Server) rotateSCEPChallenge(c *call) (int, any, error) {
	if c.token == "" {
		return failed(errForbidden)
	}
	secret, err := s.as(c).RotateSCEPChallenge(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	defer secret.Zero()
	c.w.Header().Set("Cache-Control", "no-store")
	return ok(map[string]string{"challenge": string(secret.Reveal())})
}

func (s *Server) replaceSCEPIntuneCertificate(c *call) (int, any, error) {
	if c.token == "" {
		return failed(errForbidden)
	}
	p, err := s.as(c).ReplaceSCEPIntuneCertificate(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	return ok(p)
}

func (s *Server) checkSCEPIntune(c *call) (int, any, error) {
	if c.token == "" {
		return failed(errForbidden)
	}
	result, err := s.as(c).CheckSCEPIntune(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	return ok(result)
}

func (s *Server) readSCEPIntuneProfiles(c *call) (int, any, error) {
	if c.token == "" {
		return failed(errForbidden)
	}
	result, err := s.as(c).ReadSCEPIntuneProfiles(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	c.w.Header().Set("Cache-Control", "no-store")
	return ok(result)
}

func (s *Server) newSCEPIntuneMark(c *call) (int, any, error) {
	if c.token == "" {
		return failed(errForbidden)
	}
	p, err := s.as(c).NewSCEPIntuneMark(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	return ok(p)
}

func (s *Server) confirmSCEPIntuneAssignments(c *call) (int, any, error) {
	if c.token == "" {
		return failed(errForbidden)
	}
	var in struct {
		Revision string `json:"revision"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	p, err := s.as(c).ConfirmSCEPIntuneAssignments(c.r.Context(), c.id(), in.Revision)
	if err != nil {
		return failed(err)
	}
	return ok(p)
}

func (s *Server) connectSCEPIntune(c *call) (int, any, error) {
	if c.token == "" {
		return failed(errForbidden)
	}
	var in scep.Intune
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	p, err := s.as(c).ConnectSCEPIntune(c.r.Context(), c.id(), in)
	if err != nil {
		return failed(err)
	}
	return ok(p)
}

func (s *Server) scepIntuneScript(c *call) (int, any, error) {
	write := s.as(c).SCEPIntuneScript
	switch c.r.URL.Query().Get("for") {
	case "":
	case "reading":
		write = s.as(c).SCEPIntuneReadScript
	default:
		return failed(fmt.Errorf("%w: for is reading or empty", errBadRequest))
	}
	script, err := write(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	return ok(script)
}

func (s *Server) scepChallenges(c *call) (int, any, error) {
	items, err := s.as(c).SCEPChallenges(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	return ok(map[string]any{"challenges": items})
}

func (s *Server) createSCEPChallenge(c *call) (int, any, error) {
	if c.token == "" {
		return failed(errForbidden)
	}
	var in struct {
		Names        []string `json:"names"`
		MaxUses      int      `json:"maxUses"`
		ValidMinutes int      `json:"validMinutes"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if in.ValidMinutes < 0 || in.ValidMinutes > 60*24*30 {
		return failed(errBadRequest)
	}
	challenge, secret, err := s.as(c).CreateSCEPChallenge(c.r.Context(), c.id(), in.Names, in.MaxUses, time.Duration(in.ValidMinutes)*time.Minute)
	if err != nil {
		return failed(err)
	}
	defer secret.Zero()
	c.w.Header().Set("Cache-Control", "no-store")
	return made(struct {
		scep.Challenge
		Value string `json:"challenge"`
	}{challenge, string(secret.Reveal())})
}

func (s *Server) revokeSCEPChallenge(c *call) (int, any, error) {
	if err := s.as(c).RevokeSCEPChallenge(c.r.Context(), c.id(), c.r.PathValue("challenge")); err != nil {
		return failed(err)
	}
	return http.StatusNoContent, nil, nil
}

func (s *Server) scepRequests(c *call) (int, any, error) {
	items, err := s.as(c).SCEPRequests(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	rows := slices.DeleteFunc(s.SCEP.Attempts.Recent(), func(row scep.DeviceAttempt) bool { return row.ProfileID != c.id() })
	return ok(map[string]any{"requests": items, "attempts": rows})
}

func (s *Server) approveSCEPRequest(c *call) (int, any, error) { return s.decideSCEPRequest(c, true) }
func (s *Server) denySCEPRequest(c *call) (int, any, error)    { return s.decideSCEPRequest(c, false) }

func (s *Server) recordSCEPRevocation(c *call) (int, any, error) {
	if c.token == "" {
		return failed(errForbidden)
	}
	if err := s.as(c).RecordSCEPRevocation(c.r.Context(), c.id(), c.r.PathValue("request")); err != nil {
		return failed(err)
	}
	return http.StatusNoContent, nil, nil
}

func (s *Server) resumeDeviceEnrollment(c *call) (int, any, error) {
	if c.token == "" {
		return failed(errForbidden)
	}
	var input struct {
		ClearToken string `json:"clearToken"`
	}
	if err := decode(c, &input); err != nil {
		return failed(err)
	}
	if err := s.as(c).ResumeDeviceEnrollment(c.r.Context(), c.id(), input.ClearToken); err != nil {
		return failed(err)
	}
	return nothing()
}

func (s *Server) resumeSCEPProfile(c *call) (int, any, error) {
	if c.token == "" {
		return failed(errForbidden)
	}
	if err := s.as(c).ResumeSCEPProfile(c.r.Context(), c.id()); err != nil {
		return failed(err)
	}
	return http.StatusNoContent, nil, nil
}

func (s *Server) decideSCEPRequest(c *call, approve bool) (int, any, error) {
	if c.token == "" {
		return failed(errForbidden)
	}
	if err := s.as(c).DecideSCEPRequest(c.r.Context(), c.id(), c.r.PathValue("request"), approve); err != nil {
		return failed(err)
	}
	return http.StatusNoContent, nil, nil
}
