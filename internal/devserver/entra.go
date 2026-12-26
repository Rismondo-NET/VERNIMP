package devserver

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"reflect"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/graphdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/loopbackguard"
)

// EntraInfo is what the check needs to know about the stand-in for Microsoft Entra
// Application Proxy: the connection the fixture made.
type EntraInfo struct {
	ConnectionID string `json:"connectionId"`
	Name         string `json:"name"`
	Expiring     bool   `json:"expiring"`
}

// pastClock runs behind. It only exists so that a credential made by the real
// code looks like it was made a long time ago: nothing else is changed about it.
type pastClock struct {
	clock.Clock
	back time.Duration
}

func (c pastClock) Now() time.Time { return c.Clock.Now().Add(-c.back) }

// inThePast is a second service with the parts of svc and a clock that runs
// behind. The scheduler keeps svc: a clock moved there, even for one call, is
// remembered for every certificate as a clock that was set back.
func inThePast(svc *lifecycle.Service, back time.Duration) *lifecycle.Service {
	past := new(lifecycle.Service)
	from, to := reflect.ValueOf(svc).Elem(), reflect.ValueOf(past).Elem()
	for i := range from.NumField() {
		if from.Type().Field(i).IsExported() {
			to.Field(i).Set(from.Field(i))
		}
	}
	past.Clock = pastClock{Clock: svc.Clock, back: back}
	return past
}

// seedEntra stands up the Graph double, points the deployer at it, and has the
// real application create a fixed-host connection. When expiring is true the
// credential is made as of 340 days ago, so that the real expiry sweep, which
// reads the clock of the server, finds it ends within 30 days and opens its own
// alert.
func (s *Server) seedEntra(ctx context.Context, expiring bool) (info EntraInfo, err error) {
	s.fixtureMu.Lock()
	defer s.fixtureMu.Unlock()
	if s.graph != nil {
		return EntraInfo{}, errors.New("the Entra fixture is already set up")
	}
	defer func() {
		if r := recover(); r != nil {
			f, ok := r.(fatal)
			if !ok {
				panic(r)
			}
			err = fmt.Errorf("the Graph double failed: %s", f.message)
		}
	}()
	// The registry names the adapter that signs in with a generated certificate: this package does not import it.
	adapterType := ""
	for _, m := range s.app.Service.Adapters.Manifests() {
		if m.Connection != nil && m.Connection.CredentialKind == adapters.CertificateAssertion {
			adapterType = m.Type
		}
	}
	if adapterType == "" {
		return EntraInfo{}, errors.New("the adapter registry has no fixed-host adapter (the command registers it)")
	}
	d := graphdouble.Start(s.shim, s.clk, graphdouble.Options{})
	// The Graph double listens on loopback, and a fixed-host connection cannot carry the loopback allowance
	// that lab devices have. So from here on the deployer's own guard (nothing else's) lets its dialers reach
	// loopback. This is the one relaxation of this fixture, in the development binary only; it is why the
	// check runs the Entra walk after everything that asserts a production object is refused on loopback.
	s.app.Deployer.Guard = loopbackguard.New()
	s.app.Deployer.FixedTests = &deploy.FixedTestNetwork{Origins: d.Origins, Endpoints: d.Endpoints, Roots: d.Roots}
	svc := s.app.Service
	maker := svc
	if expiring {
		maker = inThePast(svc, 340*24*time.Hour)
	}
	profile, err := maker.As(fixtureAdmin).CreateConnectionProfile(ctx, lifecycle.ConnectionProfileInput{
		Name: "Application Proxy double", Adapter: adapterType,
		Config: map[string]string{"tenant_id": d.Tenant, "client_id": d.Client},
	})
	if err != nil {
		return EntraInfo{}, err
	}
	cert, err := certificateOf(profile.CredentialCertificatePEM)
	if err != nil {
		return EntraInfo{}, err
	}
	d.Register(cert)
	s.graph = d
	s.graphConnection = profile.ID
	if expiring {
		if err := svc.CheckConnectionCertificateExpiry(ctx); err != nil {
			return EntraInfo{}, err
		}
	}
	return EntraInfo{ConnectionID: profile.ID, Name: profile.Name, Expiring: expiring}, nil
}

// registerPrepared adds the prepared public certificate to the tenant, which is
// the step a person does in the Entra portal.
func (s *Server) registerPrepared(ctx context.Context) error {
	s.fixtureMu.Lock()
	defer s.fixtureMu.Unlock()
	if s.graph == nil {
		return errors.New("the Entra fixture is not set up")
	}
	pemText, err := s.app.Service.ConnectionPreparedCertificate(ctx, s.graphConnection)
	if err != nil {
		return err
	}
	cert, err := certificateOf(pemText)
	if err != nil {
		return err
	}
	s.graph.Register(cert)
	return nil
}

func certificateOf(pemText string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		return nil, errors.New("no certificate in the stored PEM")
	}
	return x509.ParseCertificate(block.Bytes)
}
