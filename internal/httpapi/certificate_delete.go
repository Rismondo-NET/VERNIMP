package httpapi

import (
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// certificateDeletionRequest is the permanent deletion of one archived
// certificate as it was reviewed.
type certificateDeletionRequest struct {
	Review string `json:"review"`
	typedConfirmation
}

// certificateDeletionProof is what a directory sign-in confirms: this
// certificate with exactly these versions and keys, and nothing else.
type certificateDeletionProof struct {
	Action        string `json:"action"`
	CertificateID string `json:"certificateId"`
	Review        string `json:"review"`
}

func (in certificateDeletionRequest) proof(c *call) certificateDeletionProof {
	return certificateDeletionProof{approval.ActionCertificateDelete, c.id(), in.Review}
}

func (s *Server) certificateDeletion(c *call) (int, any, error) {
	plan, err := s.as(c).CertificateDeletion(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	return ok(plan)
}

// checkDeletion refuses before anybody confirms: the rights and whatever holds
// the certificate first, then the typed name.
func (s *Server) checkDeletion(c *call, in certificateDeletionRequest) error {
	ctx := c.r.Context()
	if c.token == "" || approval.IsMCP(ctx) {
		return errForbidden
	}
	if err := s.as(c).CheckCertificateDeletion(ctx, c.id(), in.Review); err != nil {
		return err
	}
	cert, err := store.GetCertificate(ctx, s.db(), c.id())
	if err != nil {
		return err
	}
	return requireTypedName(approval.ActionCertificateDelete, in.TypedName, cert.Name)
}

func (s *Server) reauthCertificateDeletion(c *call) (int, any, error) {
	var in certificateDeletionRequest
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if err := s.checkDeletion(c, in); err != nil {
		return failed(err)
	}
	if err := s.atRegisteredAddress(c); err != nil {
		return failed(err)
	}
	f, err := s.federation()
	if err != nil {
		return failed(err)
	}
	departure, err := f.StartConfirmation(c.r.Context(), authn.PurposeAdministration, c.user, c.token, in.proof(c))
	return s.leaveToConfirm(c, departure, err)
}

func (s *Server) deleteCertificate(c *call) (int, any, error) {
	var in struct {
		certificateDeletionRequest
		Password secretField `json:"password"`
		ReauthID string      `json:"reauthId"`
	}
	defer in.Password.value.Zero()
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if err := s.checkDeletion(c, in.certificateDeletionRequest); err != nil {
		return failed(err)
	}
	ctx, err := s.actionConfirmation(c, in.Password, in.ReauthID, authn.PurposeAdministration, approval.ActionCertificateDelete, in.proof(c))
	if err != nil {
		return failed(err)
	}
	if err := s.as(c).DeleteCertificate(ctx, c.id(), in.Review); err != nil {
		return failed(err)
	}
	return nothing()
}
