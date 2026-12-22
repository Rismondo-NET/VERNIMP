package authn

import (
	"context"
	"database/sql"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// TenantConversionRequest binds the Microsoft prompt to this operation and name.
// The server accepts it only after the backup and snapshot warning was acknowledged.
func TenantConversionRequest(name string) any {
	return map[string]any{"action": "convert_tenants", "name": name, "acknowledged": true}
}

// SpendTenantConversion consumes the browser confirmation before the snapshot.
// The admission transaction records the proof in approval.created. Appending a
// separate reauthentication event here would move the reviewed login head.
func (s *Service) SpendTenantConversion(ctx context.Context, user store.User, token, name, id string) error {
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if name == "" {
			return ErrSession
		}
		return s.spendTenantProof(ctx, tx, user, token, id, TenantConversionRequest(name))
	})
}

func (s *Service) spendTenantProof(ctx context.Context, tx *sql.Tx, user store.User, token, id string, request any) error {
	if err := s.checkTenantConfirmation(ctx, tx, user, token, request, id, store.FlowConfirmed, s.Clock.Now()); err != nil {
		return err
	}
	_, hash, err := requestDigest(request)
	if err != nil {
		return err
	}
	ok, err := store.UseSignInFlow(ctx, tx, id, PurposeAdministration, user.ID, digest(token), hash, s.Clock.Now().Add(-ConfirmationLifetime))
	if err != nil || !ok {
		return ErrSession
	}
	return nil
}

// CheckSpentTenantConversion verifies the proof for the entire sealed order
// window, both before requesting downtime and again in the admission writer.
// A spent ID alone must never authorize a new submission.
func (s *Service) CheckSpentTenantConversion(ctx context.Context, tx *sql.Tx, user store.User, token, name, id string, deadline time.Time) error {
	if name == "" {
		return ErrSession
	}
	return s.checkTenantConfirmation(ctx, tx, user, token, TenantConversionRequest(name), id, store.FlowUsed, deadline)
}

func (s *Service) checkTenantConfirmation(ctx context.Context, tx *sql.Tx, user store.User, token string, change any, id, state string, through time.Time) error {
	if UserSource(user) != SourceDirectory || user.Role != string(authz.Admin) || user.Disabled || user.Retired || id == "" || s.CheckAccountSession(ctx, tx, user, token) != nil {
		return ErrSession
	}
	cfg, err := store.GetSignInSettings(ctx, tx)
	if err != nil || !cfg.Active || cfg.TenantID != user.IDPTenant {
		return ErrSession
	}
	request, hash, err := requestDigest(change)
	if err != nil {
		return ErrSession
	}
	credential, _ := activeCredential(cfg)
	f, err := store.GetSignInFlow(ctx, tx, id)
	now := s.Clock.Now()
	if err != nil || credential == "" || f.State != state || f.Purpose != PurposeAdministration || f.UserID != user.ID || f.SessionHash != digest(token) ||
		f.ConfigVersion != cfg.Version || f.CredentialID != credential || f.Request != request || f.RequestHash != hash ||
		f.Created.After(now) || !now.Before(f.Expires) || f.AuthTime.IsZero() || f.AuthTime.After(now) || now.Sub(f.AuthTime) > ConfirmationLifetime ||
		through.After(f.Expires) || through.Sub(f.AuthTime) > ConfirmationLifetime {
		return ErrSession
	}
	return nil
}
