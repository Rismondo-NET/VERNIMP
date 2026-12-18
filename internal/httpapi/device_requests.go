package httpapi

import (
	"errors"
	"net/http"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func (s *Server) deviceCell(c *call, code secretField) *Server {
	if s.SessionCell == nil {
		return s
	}
	if s.AgentIndex == nil || (c.r.TLS != nil && len(c.r.TLS.PeerCertificates) != 0) {
		return nil
	}
	return s.agentCell(c.r.Context(), s.AgentIndex.Device(c.r.Context(), code.value))
}

func (s *Server) deviceRequestOptions(c *call) (int, any, error) {
	var body struct {
		Hostname string      `json:"hostname"`
		Code     secretField `json:"code"`
	}
	c.r.Body = http.MaxBytesReader(c.w, c.r.Body, 1024)
	defer body.Code.value.Zero()
	if err := decode(c, &body); err != nil {
		return 0, nil, err
	}
	s = s.deviceCell(c, body.Code)
	if s == nil {
		return 0, nil, authz.ErrRole
	}
	destinations, err := s.Service.As(lifecycle.DeviceRequestActor()).DeviceDestinations(c.r.Context(), body.Hostname, body.Code.value)
	if err != nil {
		return 0, nil, err
	}
	// Like a successful sign-in, a valid code gives back its token of the
	// shared anonymous budget. Refusals keep costing it.
	if c.refund != nil {
		c.refund()
	}
	return http.StatusOK, map[string]any{"destinations": destinations}, nil
}

func (s *Server) submitDeviceRequest(c *call) (int, any, error) {
	var body struct {
		Hostname    string      `json:"hostname"`
		Code        secretField `json:"code"`
		Destination string      `json:"destination"`
	}
	c.r.Body = http.MaxBytesReader(c.w, c.r.Body, 1024)
	defer body.Code.value.Zero()
	if err := decode(c, &body); err != nil {
		return 0, nil, err
	}
	s = s.deviceCell(c, body.Code)
	if s == nil {
		return 0, nil, authz.ErrRole
	}
	err := s.Service.As(lifecycle.DeviceRequestActor()).RequestFromDevice(c.r.Context(), body.Hostname, body.Code.value, body.Destination, source(c.r))
	if errors.Is(err, workerchan.ErrInvalid) {
		return 0, nil, errBadRequest
	}
	if err != nil {
		return 0, nil, err
	}
	if c.refund != nil {
		c.refund()
	}
	return http.StatusAccepted, nil, nil
}

func (s *Server) listDeviceRequests(c *call) (int, any, error) {
	items, err := s.as(c).DeviceRequests(c.r.Context())
	pending, approved := []lifecycle.DeviceRequest{}, []lifecycle.DeviceRequest{}
	for _, d := range items {
		if d.Progress == "" {
			pending = append(pending, d)
		} else {
			approved = append(approved, d)
		}
	}
	return http.StatusOK, map[string]any{"items": pending, "approved": approved}, err
}

func (s *Server) decideDeviceRequest(c *call) (int, any, error) {
	var body struct {
		Decision string `json:"decision"`
	}
	if err := decode(c, &body); err != nil {
		return 0, nil, err
	}
	err := s.as(c).DecideDeviceRequest(c.r.Context(), c.r.PathValue("id"), body.Decision)
	return http.StatusNoContent, nil, err
}
