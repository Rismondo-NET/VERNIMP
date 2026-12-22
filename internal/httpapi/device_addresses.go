package httpapi

import (
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
)

func (s *Server) getDeviceAddresses(c *call) (int, any, error) {
	view, err := s.as(c).DeviceAddresses(c.r.Context())
	if err != nil {
		return failed(err)
	}
	return ok(view)
}

func (s *Server) checkDeviceAddress(c *call) (int, any, error) {
	var in lifecycle.DeviceAddressQuery
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	view, err := s.as(c).CheckDeviceAddress(c.r.Context(), in)
	if err != nil {
		return failed(err)
	}
	return ok(view)
}

func (s *Server) reviewDeviceAddresses(c *call) (int, any, error) {
	var in lifecycle.DeviceAddressReviewQuery
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	view, err := s.as(c).ReviewDeviceAddresses(c.r.Context(), in)
	if err != nil {
		return failed(err)
	}
	return ok(view)
}

func deviceConfirmation(in lifecycle.DeviceAddressChange) any {
	return struct {
		Purpose string `json:"purpose"`
		lifecycle.DeviceAddressChange
	}{"device_addresses.change", in}
}

func (s *Server) changeDeviceAddresses(c *call) (int, any, error) {
	var in struct {
		lifecycle.DeviceAddressChange
		confirmation
	}
	defer func() { in.OwnPassword.value.Zero() }()
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	ctx, err := s.actionConfirmation(c, in.OwnPassword, in.ReauthID, authn.PurposeAdministration, "device_addresses.change", deviceConfirmation(in.DeviceAddressChange))
	if err != nil {
		return failed(err)
	}
	view, err := s.as(c).ChangeDeviceAddresses(ctx, in.DeviceAddressChange)
	if err != nil {
		return failed(err)
	}
	return ok(view)
}

func (s *Server) reauthDeviceAddresses(c *call) (int, any, error) {
	var in lifecycle.DeviceAddressChange
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if err := s.atRegisteredAddress(c); err != nil {
		return failed(err)
	}
	f, err := s.federation()
	if err != nil {
		return failed(err)
	}
	departure, err := f.StartConfirmation(c.r.Context(), authn.PurposeAdministration, c.user, c.token, deviceConfirmation(in))
	return s.leaveToConfirm(c, departure, err)
}
