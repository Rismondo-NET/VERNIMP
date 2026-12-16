package httpapi

import (
	"fmt"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
)

// certificateRenameRequest is a new display name. currentName is required, so
// a name set by another administrator is never overwritten unseen.
type certificateRenameRequest struct {
	Name              *string `json:"name"`
	CurrentName       *string `json:"currentName"`
	ApprovalScopeHash string  `json:"approvalScopeHash"`
}

func (in certificateRenameRequest) change(id string) (lifecycle.CertificateRename, error) {
	if in.Name == nil || in.CurrentName == nil {
		return lifecycle.CertificateRename{}, errBadRequest
	}
	return lifecycle.CertificateRename{CertificateID: id, Current: *in.CurrentName, Name: *in.Name, ApprovalScopeHash: in.ApprovalScopeHash}, nil
}

// renameCertificate changes the display name of a certificate. With
// approvalScopeHash it also gives the standing approval again under the new
// name, and then takes the confirmation that giving one takes.
func (s *Server) renameCertificate(c *call) (int, any, error) {
	var in struct {
		certificateRenameRequest
		Password           secretField `json:"password"`
		ReauthID           string      `json:"reauthId"`
		ConfirmWithSession bool        `json:"confirmWithSession"`
	}
	defer in.Password.value.Zero()
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	change, err := in.change(c.id())
	if err != nil {
		return failed(err)
	}
	ctx := c.r.Context()
	if change.ApprovalScopeHash == "" {
		if !in.Password.value.IsZero() || in.ReauthID != "" || in.ConfirmWithSession {
			return failed(fmt.Errorf("%w: preview the standing approval and include approvalScopeHash to confirm it", errBadRequest))
		}
	} else {
		if err := s.as(c).CheckCertificateRename(ctx, change); err != nil {
			return failed(err)
		}
		if in.ConfirmWithSession {
			ctx, err = s.loginConfirmationContext(c, in.Password, in.ReauthID, s.Auth.RenewalConfirmation)
		} else {
			ctx, err = s.actionConfirmation(c, in.Password, in.ReauthID, authn.PurposeApproval, approval.Standing, change)
		}
		if err != nil {
			return failed(err)
		}
	}
	if err := s.as(c).RenameCertificate(ctx, change); err != nil {
		return failed(err)
	}
	return nothing()
}

// reauthCertificateRename starts the directory sign-in that confirms one
// rename together with the standing approval it gives again.
func (s *Server) reauthCertificateRename(c *call) (int, any, error) {
	if c.token == "" {
		return failed(errForbidden)
	}
	f, err := s.federation()
	if err != nil {
		return failed(err)
	}
	var in certificateRenameRequest
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	change, err := in.change(c.id())
	if err != nil {
		return failed(err)
	}
	if change.ApprovalScopeHash == "" {
		return failed(fmt.Errorf("%w: only a rename that gives a standing approval again is confirmed", errBadRequest))
	}
	if err := s.atRegisteredAddress(c); err != nil {
		return failed(err)
	}
	if err := s.as(c).CheckCertificateRename(c.r.Context(), change); err != nil {
		return failed(err)
	}
	departure, err := f.StartConfirmation(c.r.Context(), authn.PurposeApproval, c.user, c.token, change)
	return s.leaveToConfirm(c, departure, err)
}
