package devserver

import (
	"context"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
)

// useDirectory wires the bound local origin for stand-in sign-in and for ACME
// enrollment management. Network validation has no configured resolvers here.
func (s *Server) useDirectory(a *app.App, address string) {
	origin := "https://" + address
	a.API.Enrollment = a.Service.EnableEnrollment(origin, nil, 0)
	redirect := origin + authn.SignInCallbackPath
	a.API.SignIn.Provider.Test = s.directory.Network()
	a.API.SignIn.RedirectURI = redirect
	s.directory.RegisterRedirect(redirect)
}

// registerSignInCertificate does what an administrator does on the app
// registration: it adds the prepared certificate, or the active one.
func (s *Server) registerSignInCertificate(ctx context.Context) error {
	settings, err := s.app.API.SignIn.Settings(ctx)
	if err != nil {
		return err
	}
	certificate := settings.PendingCertificatePEM
	if certificate == "" {
		certificate = settings.CertificatePEM
	}
	if certificate == "" {
		return errors.New("there is no certificate to register; prepare one first")
	}
	return s.directory.RegisterCertificate([]byte(certificate))
}
