package lifecycle

import (
	"context"
	"errors"
	"net"

	"github.com/Rismondo-NET/VERNIMP/internal/acmeserver"
	"github.com/Rismondo-NET/VERNIMP/internal/adcs"
	causes "github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// checkIssuerNames refuses the names that a CA profile is known to refuse. The
// order asks the same question again: this only answers it before a person has
// approved and ordered something that cannot be issued. An ACME CA decides for
// itself, and a CA that is not set up completely has no rules to ask.
func (s *Service) checkIssuerNames(ctx context.Context, q store.Querier, ca store.CAProfile, c store.Certificate) error {
	var refused []string
	switch ca.Source {
	case store.CASourceADCS:
		p, err := store.GetADCSProfile(ctx, q, ca.ID)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		} else if err != nil {
			return err
		}
		for _, name := range c.Names {
			if !adcs.Profile(p).Allows(name) {
				refused = append(refused, name)
			}
		}
	case store.CASourceVernimp:
		names, ips := c.Names, []net.IP(nil)
		if c.Identity != nil { // Names lists the IP addresses among the DNS names
			fields, err := c.Identity.RequestFields()
			if err != nil {
				return invalid("%v", err)
			}
			names, ips = fields.DNSNames, fields.IPAddresses
		}
		ask := func(shown string, name []string, ip []net.IP) error {
			err := s.IssuingCA.CheckEnrollmentNames(ctx, q, ca.ID, "", name, ip)
			if errors.Is(err, issuingca.ErrCSRPolicy) {
				refused = append(refused, shown)
				return nil
			}
			return err
		}
		var err error
		for i := 0; err == nil && i < len(names); i++ {
			err = ask(names[i], names[i:i+1], nil)
		}
		for i := 0; err == nil && i < len(ips); i++ {
			err = ask(ips[i].String(), nil, ips[i:i+1])
		}
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
	}
	if len(refused) == 0 {
		return nil
	}
	return refusal(invalid, causes.CANamesNotAllowed, map[string]any{"names": refused, "caName": ca.Name, "caProfileId": ca.ID})
}

// CheckOrderNames says before an approval is asked for whether the CA profile
// would refuse the names of the certificate.
func (s *Service) CheckOrderNames(ctx context.Context, certificateID string) error {
	err := s.checkOrderNames(ctx, s.DB.SQL(), certificateID, "")
	if errors.Is(err, store.ErrNotFound) {
		return nil // the question itself answers that
	}
	return err
}

// checkOrderNames is checkIssuerNames for the certificate as a job orders it. The
// rules of its CA can have changed since it was added. What a device or client
// requested follows its enrollment profile instead.
func (s *Service) checkOrderNames(ctx context.Context, q store.Querier, certificateID, job string) error {
	src, err := acmeserver.CertificateSource(ctx, q, certificateID)
	if err != nil || src.Source != "" {
		return err
	}
	c, err := store.CertificateForJob(ctx, q, certificateID, job)
	if err != nil {
		return err
	}
	ca, err := store.GetCAProfile(ctx, q, c.CAProfileID)
	if err != nil {
		return err
	}
	return s.checkIssuerNames(ctx, q, ca, c)
}
