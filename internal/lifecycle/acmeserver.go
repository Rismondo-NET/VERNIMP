package lifecycle

import (
	"context"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/acmeserver"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/listing"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func (s *Service) EnableEnrollment(origin string, resolvers []string, grantWarningDays int) *acmeserver.Server {
	opts := acmeserver.Options{
		ValidationConfigured: func() bool { return len(resolvers) > 0 },
		Origin:               origin, Validate: acmeserver.NewNetworkValidator(s.Clock, resolvers, s.DB.SQL(), s.Environments.TenantNetworks), WorkHeld: s.UpdatePending,
		Log: s.Log, GrantWarningDays: grantWarningDays, Addresses: s.Addresses,
	}
	if policy := s.issuanceSettings; policy != nil {
		opts.ValidationConfigured = func() bool { return len(policy.current.Load().Validation) > 0 }
		opts.CurrentGrantWarningDays = func() int { return policy.current.Load().GrantWarningDays }
		opts.Validate = func(ctx context.Context, p acmeserver.Profile, proof acmeserver.Proof) error {
			// One immutable resolver set for the entire challenge.
			selected := policy.current.Load().Validation
			return acmeserver.NewNetworkValidator(s.Clock, selected, s.DB.SQL(), s.Environments.TenantNetworks)(ctx, p, proof)
		}
	}
	s.Enrollment = acmeserver.New(s.IssuingCA, s.Engine, opts)
	return s.Enrollment
}

func (a Acting) acmeAccess(ctx context.Context, action authz.Action, work bool) error {
	if err := a.allow(action); err != nil {
		return err
	}
	if a.s.Enrollment == nil {
		return store.ErrNotFound
	}
	if work {
		return a.s.checkRestore(ctx)
	}
	return nil
}

func enrollmentError(err error) error {
	var problem *acmeserver.Problem
	switch {
	case errors.Is(err, acmeserver.ErrInput):
		return invalid("%v", err)
	case errors.Is(err, acmeserver.ErrConflict):
		return conflictf("%v", err)
	case errors.As(err, &problem) && problem.Status == 403:
		return authz.ErrEnvironment
	case errors.As(err, &problem) && problem.Status == 503:
		return conflictf("%v", err)
	default:
		return err
	}
}

// allowPairing refuses a new place for a certificate that belongs to devices. A
// place that it already has is delivered and renewed as before.
func allowPairing(ctx context.Context, q store.Querier, certificate string) error {
	src, err := acmeserver.CertificateSource(ctx, q, certificate)
	if err != nil {
		return err
	}
	if src.Source != "" {
		return invalid("this certificate's private key is held by its requester; it cannot be paired or deployed by VERNIMP")
	}
	why, err := store.RegistrationKeyStays(ctx, q, certificate)
	if err == nil && why != "" {
		err = conflictf("%s. Use another certificate for this system", why)
	}
	return err
}

func (a Acting) ACMEProfiles(ctx context.Context) ([]acmeserver.Profile, error) {
	if err := a.acmeAccess(ctx, authz.Read, false); err != nil {
		return nil, err
	}
	return a.s.Enrollment.Profiles(ctx)
}

func (a Acting) CreateACMEProfile(ctx context.Context, p acmeserver.Profile) (acmeserver.Profile, error) {
	if err := a.acmeAccess(ctx, authz.ManageEnrollment, true); err != nil {
		return acmeserver.Profile{}, err
	}
	profile, err := a.s.Enrollment.CreateProfile(ctx, a.who.ID, p)
	return profile, enrollmentError(err)
}

func (a Acting) ActivateACMEProfile(ctx context.Context, profile string) (acmeserver.Profile, error) {
	if err := a.acmeAccess(ctx, authz.ManageEnrollment, true); err != nil {
		return acmeserver.Profile{}, err
	}
	p, err := a.s.Enrollment.ActivateProfile(ctx, a.who.ID, profile)
	return p, enrollmentError(err)
}

func (a Acting) ACMEKeys(ctx context.Context, profile string) ([]acmeserver.EABKey, error) {
	if err := a.acmeAccess(ctx, authz.ManageEnrollment, false); err != nil {
		return nil, err
	}
	return a.s.Enrollment.EABKeys(ctx, profile)
}

func (a Acting) CreateACMEKey(ctx context.Context, profile, label string, grantDays int) (acmeserver.EABKey, vault.Secret, error) {
	if err := a.acmeAccess(ctx, authz.ManageEnrollment, true); err != nil {
		return acmeserver.EABKey{}, vault.Secret{}, err
	}
	key, secret, err := a.s.Enrollment.CreateEABWithDuration(ctx, a.who.ID, profile, label, grantDays)
	return key, secret, enrollmentError(err)
}

func (a Acting) RevokeACMEKey(ctx context.Context, profile, id string) error {
	if err := a.acmeAccess(ctx, authz.ManageEnrollment, false); err != nil {
		return err
	}
	return a.s.Enrollment.RevokeEAB(ctx, a.who.ID, profile, id)
}

func (a Acting) ACMEAccounts(ctx context.Context, profile string) ([]acmeserver.Account, error) {
	if err := a.acmeAccess(ctx, authz.Read, false); err != nil {
		return nil, err
	}
	accounts, err := a.s.Enrollment.Accounts(ctx, profile)
	if a.who.Role == authz.Viewer {
		for i := range accounts {
			accounts[i].Contacts = nil
		}
	}
	return accounts, err
}

func (a Acting) DeactivateACMEAccount(ctx context.Context, profile, id string) error {
	if err := a.acmeAccess(ctx, authz.ManageEnrollment, false); err != nil {
		return err
	}
	return a.s.Enrollment.DeactivateAccount(ctx, a.who.ID, profile, id)
}

func (a Acting) RenewACMEGrant(ctx context.Context, profile, account string, days int) (acmeserver.Account, error) {
	if err := a.acmeAccess(ctx, authz.ManageEnrollment, true); err != nil {
		return acmeserver.Account{}, err
	}
	v, err := a.s.Enrollment.RenewEnrollmentGrant(ctx, a.who.ID, profile, account, days)
	return v, enrollmentError(err)
}

func (a Acting) ACMEOrders(ctx context.Context, profile string) ([]acmeserver.Order, error) {
	if err := a.acmeAccess(ctx, authz.Read, false); err != nil {
		return nil, err
	}
	return a.s.Enrollment.Orders(ctx, profile)
}

// ACMEAccountPage and ACMEOrderPage search and sort all of a profile's accounts and orders.
func (a Acting) ACMEAccountPage(ctx context.Context, profile, status string, ask listing.Query) (acmeserver.ListPage[acmeserver.Account], error) {
	if err := a.acmeAccess(ctx, authz.Read, false); err != nil {
		return acmeserver.ListPage[acmeserver.Account]{}, err
	}
	return a.s.Enrollment.AccountPage(ctx, profile, status, a.who.Role != authz.Viewer, ask)
}

func (a Acting) ACMEOrderPage(ctx context.Context, profile, status string, ask listing.Query) (acmeserver.ListPage[acmeserver.Order], error) {
	if err := a.acmeAccess(ctx, authz.Read, false); err != nil {
		return acmeserver.ListPage[acmeserver.Order]{}, err
	}
	return a.s.Enrollment.OrderPage(ctx, profile, status, ask)
}

func (a Acting) PrepareCSR(ctx context.Context, in acmeserver.CSRInput) (acmeserver.CSRPreview, error) {
	if err := a.acmeAccess(ctx, authz.SignCSR, true); err != nil {
		return acmeserver.CSRPreview{}, err
	}
	v, err := a.s.Enrollment.PrepareCSR(ctx, a.who.ID, in)
	return v, enrollmentError(err)
}

func (a Acting) SignCSR(ctx context.Context, id string) (acmeserver.CSRPreview, error) {
	if err := a.acmeAccess(ctx, authz.SignCSR, true); err != nil {
		return acmeserver.CSRPreview{}, err
	}
	v, err := a.s.Enrollment.SignCSR(ctx, a.who.ID, id)
	return v, enrollmentError(err)
}

func (a Acting) CSRRequest(ctx context.Context, id string) (acmeserver.CSRPreview, error) {
	if err := a.acmeAccess(ctx, authz.Read, false); err != nil {
		return acmeserver.CSRPreview{}, err
	}
	return a.s.Enrollment.CSRRequest(ctx, id)
}

func (a Acting) DownloadCSR(ctx context.Context, id, format string) ([]byte, string, error) {
	if err := a.acmeAccess(ctx, authz.Read, false); err != nil {
		return nil, "", err
	}
	data, mime, err := a.s.Enrollment.DownloadCSR(ctx, a.who.ID, id, format)
	return data, mime, enrollmentError(err)
}
