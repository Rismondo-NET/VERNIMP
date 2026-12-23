package httpapi

import (
	"context"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// certificateElsewhereView is one choice not to be warned. Without a
// fingerprint it stands for every certificate of the host.
type certificateElsewhereView struct {
	Fingerprint string  `json:"fingerprint,omitempty"`
	By          string  `json:"by"`
	At          *string `json:"at"`
}

func (s *Server) hostCertificatesElsewhere(ctx context.Context, host string) ([]certificateElsewhereView, error) {
	choices, err := store.HostCertificateChoices(ctx, s.db(), host)
	out := make([]certificateElsewhereView, 0, len(choices))
	for _, c := range choices {
		out = append(out, certificateElsewhereView{c.Fingerprint, c.ActorName, stamp(c.Created)})
	}
	return out, err
}

func (s *Server) setHostCertificatesElsewhere(c *call) (int, any, error) {
	var in struct {
		Fingerprint string `json:"fingerprint"`
		Elsewhere   *bool  `json:"elsewhere"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if in.Elsewhere == nil {
		return failed(errBadRequest)
	}
	if err := s.as(c).SetHostCertificatesElsewhere(c.r.Context(), c.id(), in.Fingerprint, *in.Elsewhere); err != nil {
		return workerAdminStatus(err)
	}
	return nothing()
}

// unmanagedCause adds what the latest inspection says to the text of the alert,
// so that the console can offer the right way on.
func (s *Server) unmanagedCause(ctx context.Context, a store.Alert, fingerprint string) *causeView {
	view := &causeView{Code: cause.UnmanagedExpiring, Summary: a.Message, Severity: "warning",
		Evidence: map[string]any{"hostId": a.ObjectID, "fingerprint": fingerprint}}
	if found, err := s.Service.UnmanagedHostCertificate(ctx, a.ObjectID, fingerprint); err == nil {
		view.Evidence["inspection"] = found.Inspection
		view.Evidence["certificateName"], view.Evidence["notAfter"] = found.Name, stamp(found.NotAfter)
		view.Evidence["observedAt"], view.Evidence["places"], view.Evidence["canManage"] = stamp(found.ObservedAt), found.Places, found.CanManage
		view.Evidence["connection"] = found.Connection
	}
	return view
}
