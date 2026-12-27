package httpapi

import (
	"fmt"
	"net/http"
	"reflect"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The routes of "Secure a system". Each step behind them is the ordinary action
// with its own checks; see lifecycle/system_setup.go.

type setupInput struct {
	ConnectionProfileID string              `json:"connectionProfileId"`
	OwnerTeamID         string              `json:"ownerTeamId"`
	Plan                lifecycle.SetupPlan `json:"plan"`
	Version             string              `json:"version"` // for a save of a draft
}

func (in setupInput) input() lifecycle.SetupInput {
	return lifecycle.SetupInput{ConnectionProfileID: in.ConnectionProfileID, OwnerTeamID: in.OwnerTeamID, Plan: in.Plan, Version: in.Version}
}

type setupView struct {
	ID                  string                 `json:"id"`
	State               string                 `json:"state"`
	Version             string                 `json:"version"`
	ConnectionProfileID string                 `json:"connectionProfileId"`
	ConnectionName      string                 `json:"connectionName"`
	Adapter             string                 `json:"adapter"`
	OwnerTeamID         string                 `json:"ownerTeamId"`
	CertificateID       string                 `json:"certificateId"`
	CertificateName     string                 `json:"certificateName"`
	Plan                lifecycle.SetupPlan    `json:"plan"`
	Steps               []lifecycle.SetupStep  `json:"steps"`
	Needs               string                 `json:"needs"`
	Author              string                 `json:"author"`
	CreatedAt           *string                `json:"createdAt"`
	UpdatedAt           *string                `json:"updatedAt"`
	MayManage           bool                   `json:"mayManage"`
	MayApprove          bool                   `json:"mayApprove"`
	Review              *lifecycle.SetupReview `json:"review,omitempty"` // not in the list
}

func (s *Server) viewSetup(c *call, setup lifecycle.SetupStatus) setupView {
	team, err := c.scope().Authorize(authz.Manage, setup.OwnerTeamID)
	v := setupView{ID: setup.ID, State: setup.State, Version: setup.Version, ConnectionProfileID: setup.ConnectionProfileID, ConnectionName: setup.Connection.Name, Adapter: setup.Connection.Adapter,
		OwnerTeamID: setup.OwnerTeamID, CertificateID: setup.CertificateID, CertificateName: setup.CertificateName, Plan: setup.Plan, Steps: list(setup.Steps), Needs: setup.Needs,
		CreatedAt: stamp(setup.Created), UpdatedAt: stamp(setup.Updated), Review: setup.Review,
		MayManage: err == nil, MayApprove: err == nil && team == "" && authz.Allow(authz.Role(c.user.Role), authz.Manage)}
	// The review says what a place loses. The plan keeps it for the server.
	v.Plan.Places = slices.Clone(v.Plan.Places)
	for i := range v.Plan.Places {
		v.Plan.Places[i].Replaced, v.Plan.Places[i].KeepsKey, v.Plan.Places[i].Before, v.Plan.Places[i].Window = nil, "", nil, ""
	}
	if u, err := store.GetUser(c.r.Context(), s.db(), setup.AuthorID); err == nil {
		v.Author = u.Name()
	}
	return v
}

func (s *Server) systemSetups(c *call) (int, any, error) {
	all, err := s.as(c).SystemSetups(c.r.Context(), s.schedules(c))
	if err != nil {
		return failed(err)
	}
	out := []setupView{}
	for _, setup := range all {
		out = append(out, s.viewSetup(c, setup))
	}
	return ok(map[string]any{"systemSetups": out})
}

func (s *Server) systemSetup(c *call) (int, any, error) {
	status, err := s.as(c).SystemSetup(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	return ok(s.viewSetup(c, status))
}

func (s *Server) checkSystemSetup(c *call) (int, any, error) {
	var in struct {
		setupInput
		DNSChoices map[string]string `json:"dnsChoices"` // provider by zone
		PlaceKinds []string          `json:"placeKinds"` // selected services before their addresses are complete
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	plan := in.input()
	plan.DNSChoices = in.DNSChoices
	plan.PlaceKinds = in.PlaceKinds
	check, err := s.as(c).CheckSystemSetup(c.r.Context(), plan)
	if err != nil {
		return failed(err)
	}
	return ok(check)
}

// savedSetup is a stored draft and the version its next save has to name.
type savedSetup struct {
	ID      string `json:"id"`
	Version string `json:"version"`
}

func (s *Server) createSystemSetup(c *call) (int, any, error) {
	var in setupInput
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	id, version, err := s.as(c).SaveSystemSetup(c.r.Context(), "", in.input())
	if err != nil {
		return failed(err)
	}
	return made(savedSetup{id, version})
}

func (s *Server) updateSystemSetup(c *call) (int, any, error) {
	var in setupInput
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	id, version, err := s.as(c).SaveSystemSetup(c.r.Context(), c.id(), in.input())
	if err != nil {
		return failed(err)
	}
	return ok(savedSetup{id, version})
}

// continueSystemSetup answers with the state it reached. A missing approval and
// a refused step are part of that state, not an error of the request.
func (s *Server) continueSystemSetup(c *call) (int, any, error) {
	var in struct {
		Revision string `json:"revision"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	status, err := s.as(c).ContinueSystemSetup(c.r.Context(), c.id(), in.Revision)
	if err != nil {
		return failed(err)
	}
	return ok(s.viewSetup(c, status))
}

func (s *Server) removeSystemSetup(c *call) (int, any, error) {
	if err := s.as(c).RemoveSystemSetup(c.r.Context(), c.id()); err != nil {
		return failed(err)
	}
	return http.StatusNoContent, nil, nil
}

// fromSetup lets the server write the approval a setup waits for. The caller
// names the review only, so what is confirmed is what that review showed.
func (s *Server) fromSetup(c *call, r *approvalRequest) error {
	if r.SetupID == "" && r.Revision == "" {
		return nil
	}
	if !reflect.DeepEqual(*r, approvalRequest{SetupID: r.SetupID, Revision: r.Revision}) {
		return fmt.Errorf("%w: the approval of a setup is named by setupId and revision only", errBadRequest)
	}
	in, err := s.as(c).SetupApprovalInput(c.r.Context(), r.SetupID, r.Revision)
	if err != nil {
		return err
	}
	r.Kind, r.Action, r.Objects, r.CertificateID, r.ScopeHash, r.BindingIDs, r.Actions, r.Reason = in.Kind, in.Action, in.Objects, in.CertificateID, in.ScopeHash, in.BindingIDs, in.Actions, in.Reason
	r.PolicyVersion = in.PolicyVersion
	if !in.End.IsZero() {
		r.ExpiresAt = &in.End
	}
	return nil
}
