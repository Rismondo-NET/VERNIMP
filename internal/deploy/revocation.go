package deploy

import (
	"context"

	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func (d *Deployer) checkVersionRevoked(ctx context.Context, versionID string) error {
	revoked, err := store.VersionDeliveryBlocked(ctx, d.DB.SQL(), versionID)
	if err != nil {
		return remote.New(remote.Retryable, "read the certificate version's revocation state", err)
	}
	if revoked {
		return remote.Errorf(remote.Terminal, "this certificate version has been revoked, is on hold for ACME revocation, or its private key leaked")
	}
	return nil
}

func (d *Deployer) checkRollbackRevoked(ctx context.Context, fingerprint string) error {
	if fingerprint == "" {
		return nil
	}
	revoked, err := store.FingerprintDeliveryBlocked(ctx, d.DB.SQL(), fingerprint)
	if err != nil {
		return remote.New(remote.Retryable, "read the previous certificate's revocation state", err)
	}
	if revoked {
		return remote.Errorf(remote.Terminal, "the previous certificate version has been revoked or is on hold for ACME revocation")
	}
	return nil
}
