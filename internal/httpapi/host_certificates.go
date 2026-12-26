package httpapi

import (
	"context"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// certificateElsewhereView is one choice not to be warned, or with Watched the
// choice to watch a service that renews its certificate by itself.
type certificateElsewhereView struct {
	// HostID and Host name the computer. Without them it stands for all of them.
	HostID string  `json:"hostId,omitempty"`
	Host   string  `json:"host,omitempty"`
	Covers string  `json:"covers"`
	Value  string  `json:"value"`
	Name   string  `json:"name,omitempty"`
	By     string  `json:"by"`
	At     *string `json:"at"`
	// Count is how many certificates it covers now. The page of a computer
	// leaves it out.
	Count   *int `json:"count,omitempty"`
	Watched bool `json:"watched,omitempty"`
}

func elsewhereView(c store.HostCertificateChoice, name string, count *int) certificateElsewhereView {
	return certificateElsewhereView{c.HostID, c.Hostname, c.Covers, c.Value, name, c.ActorName, stamp(c.Created), count, c.Watch}
}

// selfRenewingView is a service that renews its certificate by itself. On the
// computers in QuietOn VERNIMP does not warn about it, also not if somebody turns
// the warnings on for all.
type selfRenewingView struct {
	nameRef
	QuietOn []quietComputerView `json:"quietOn"`
}

type quietComputerView struct {
	HostID    string                     `json:"hostId"`
	Host      string                     `json:"host"`
	BlockedBy []certificateElsewhereView `json:"blockedBy"`
}

func blockViews(blocks []store.HostCertificateChoice) []certificateElsewhereView {
	out := []certificateElsewhereView{}
	for _, c := range blocks {
		out = append(out, elsewhereView(c, lifecycle.WarningChoiceName(c), nil))
	}
	return out
}

// hostSelfRenewing is such a service on one computer.
type hostSelfRenewing struct {
	lifecycle.SelfRenewingService
	BlockedBy []certificateElsewhereView `json:"blockedBy"`
}

// hostCertificatesElsewhere are the choices that count for one computer.
func (s *Server) hostCertificatesElsewhere(ctx context.Context, host string) ([]certificateElsewhereView, error) {
	choices, err := store.HostCertificateChoices(ctx, s.db())
	out := []certificateElsewhereView{}
	for _, c := range choices {
		if c.HostID == "" || c.HostID == host {
			out = append(out, elsewhereView(c, lifecycle.WarningChoiceName(c), nil))
		}
	}
	return out, err
}

// certificatesElsewhere lists the choices, and the services that renew their
// certificate by themselves, about which VERNIMP warns only by choice.
func (s *Server) certificatesElsewhere(c *call) (int, any, error) {
	entries, err := s.Service.CertificateWarnings(c.r.Context())
	if err != nil {
		return failed(err)
	}
	choices := []certificateElsewhereView{}
	for _, e := range entries {
		choices = append(choices, elsewhereView(e.HostCertificateChoice, e.Name, &e.Count))
	}
	services := []selfRenewingView{}
	for _, service := range workerchan.SelfRenewing() {
		quiet, err := s.Service.QuietComputers(c.r.Context(), service)
		if err != nil {
			return failed(err)
		}
		v := selfRenewingView{nameRef{service, workerchan.ServiceLabel(service)}, []quietComputerView{}}
		for _, h := range quiet {
			v.QuietOn = append(v.QuietOn, quietComputerView{h.HostID, h.Hostname, blockViews(h.Blocks)})
		}
		services = append(services, v)
	}
	return ok(map[string]any{"choices": choices, "selfRenewing": services})
}

// certificateElsewhereOptions are the ways not to be warned about one
// certificate, with what each covers now.
func (s *Server) certificateElsewhereOptions(c *call) (int, any, error) {
	options, err := s.Service.WarningOptions(c.r.Context(), c.id(), c.r.URL.Query().Get("fingerprint"))
	if err != nil {
		return failed(err)
	}
	return ok(map[string]any{"options": options})
}

func (s *Server) setCertificatesElsewhere(c *call) (int, any, error) {
	var in struct {
		HostID    string `json:"hostId"`
		Covers    string `json:"covers"`
		Value     string `json:"value"`
		Elsewhere *bool  `json:"elsewhere"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if in.Elsewhere == nil {
		return failed(errBadRequest)
	}
	if err := s.as(c).SetCertificateWarnings(c.r.Context(), store.HostCertificateChoice{HostID: in.HostID, Covers: in.Covers, Value: in.Value}, *in.Elsewhere); err != nil {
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
