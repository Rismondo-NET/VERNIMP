package authz

import (
	"context"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// CheckKeyComputer refuses the orders of a certificate whose private keys are
// made on a computer that its team may not use.
func CheckKeyComputer(ctx context.Context, q store.Querier, teamID, certificateID string) error {
	custody, err := store.CertificateKeyCustody(ctx, q, certificateID)
	if err != nil || custody.ConnectionID == "" {
		return err
	}
	return CheckTeamConnection(ctx, q, teamID, custody.ConnectionID)
}

// AuthorizeCertificateOrder accounts for the consumers that the scheduler
// would deliver a newly issued version to, and for the computer that makes the
// private key of every order.
func (s Scope) AuthorizeCertificateOrder(ctx context.Context, q store.Querier, action Action, certificateID string) (string, error) {
	if Allow(s.Global, action) {
		return "", nil
	}
	certificate := OwnedResource{Type: "certificate", ID: certificateID}
	team, err := s.AuthorizeResources(ctx, q, action, certificate)
	if err != nil {
		return "", err
	}
	if err := CheckKeyComputer(ctx, q, team, certificateID); err != nil {
		return "", err
	}
	bindings, err := store.ListCertificateBindings(ctx, q, certificateID)
	if err != nil {
		return "", err
	}
	for _, binding := range bindings {
		if _, err := s.AuthorizeResources(ctx, q, action, certificate, OwnedResource{Type: "consumer", ID: binding.ConsumerID}); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return "", ErrRole
			}
			return "", err
		}
	}
	return team, nil
}

// OwnedResource identifies an object whose owners can be resolved without
// trusting request-supplied team identifiers.
type OwnedResource struct {
	Type string
	ID   string
}

// AuthorizeResources applies an action to the stored owners of each resource.
// An object outside the reader's scope is treated as absent.
func (s Scope) AuthorizeResources(ctx context.Context, q store.Querier, action Action, resources ...OwnedResource) (string, error) {
	if Allow(s.Global, action) {
		return "", nil
	}
	if !s.MayUseTeamAction(action) {
		return "", ErrRole
	}
	var owners, connections []string
	for _, resource := range resources {
		values, connection, err := resourceOwners(ctx, q, resource)
		if err != nil {
			return "", err
		}
		owners = append(owners, values...)
		if connection != "" {
			connections = append(connections, connection)
		}
	}
	if _, err := s.Authorize(Read, owners...); err != nil {
		return "", store.ErrNotFound
	}
	team, err := s.Authorize(action, owners...)
	if err != nil {
		return "", err
	}
	if action != Read {
		for _, id := range connections {
			if err := CheckTeamConnection(ctx, q, team, id); err != nil {
				return "", err
			}
		}
	}
	return team, nil
}

func resourceOwners(ctx context.Context, q store.Querier, resource OwnedResource) ([]string, string, error) {
	switch resource.Type {
	case "certificate":
		c, err := store.GetCertificate(ctx, q, resource.ID)
		return []string{c.OwnerTeamID}, "", err
	case "consumer":
		c, err := store.GetConsumer(ctx, q, resource.ID)
		return []string{c.OwnerTeamID}, c.ConnectionProfileID, err
	case "binding":
		b, err := store.GetBinding(ctx, q, resource.ID)
		if err != nil {
			return nil, "", err
		}
		return pairedOwners(ctx, q, b.CertificateID, b.ConsumerID)
	case "system_setup":
		s, err := store.GetSystemSetup(ctx, q, resource.ID)
		return []string{s.OwnerTeamID}, s.ConnectionProfileID, err
	case "deployment":
		d, err := store.GetDeployment(ctx, q, resource.ID)
		if err != nil {
			return nil, "", err
		}
		return pairedOwners(ctx, q, d.CertificateID, d.ConsumerID)
	default:
		return nil, "", store.ErrNotFound
	}
}

func pairedOwners(ctx context.Context, q store.Querier, certificateID, consumerID string) ([]string, string, error) {
	cert, err := store.GetCertificate(ctx, q, certificateID)
	if err != nil {
		return nil, "", err
	}
	consumer, err := store.GetConsumer(ctx, q, consumerID)
	if err != nil {
		return nil, "", err
	}
	return []string{cert.OwnerTeamID, consumer.OwnerTeamID}, consumer.ConnectionProfileID, nil
}
