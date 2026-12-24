package app

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

func (a *App) child(match func(*App) bool) *App {
	for _, b := range a.cells() {
		if match(b) {
			return b
		}
	}
	return nil
}

func isDefault(b *App) bool { return b.Default }

func withID(id string) func(*App) bool {
	return func(b *App) bool { return string(b.ID) == id }
}

// openService admits a running tenant, or returns nil. release always works.
func openService(b *App) (svc *lifecycle.Service, release func()) {
	if b == nil || !b.admission.enter() {
		return nil, func() {}
	}
	if !b.Available() {
		b.admission.leave()
		return nil, func() {}
	}
	return b.Service, b.admission.leave
}

// reviewTenantNetworks reads the effect of an assignment. id is empty for a
// tenant that is about to be created. base is the saved assignment that the
// entries started from.
func (a *App) reviewTenantNetworks(ctx context.Context, id, base string, next store.TenantAssignment) (lifecycle.TenantNetworkReview, error) {
	if a.cells() == nil || a.chainAlert.Load() {
		return lifecycle.TenantNetworkReview{}, tenancy.ErrUnavailable
	}
	target, release := openService(a.child(withID(id)))
	defer release()
	first, release := openService(a.child(isDefault))
	defer release()
	return lifecycle.ReviewTenantNetworks(ctx, a.Platform.DB.SQL(), id, base, next, a.API.Installation.Service.Notifications, target, first)
}

// changeTenantNetworks commits a reviewed assignment and puts it into force at
// once. commit owns the only platform write transaction and checks the session
// in it. restart says that a running tenant could not take the change.
func (a *App) changeTenantNetworks(ctx context.Context, id, revision string, next store.TenantAssignment, commit func() error) (restart bool, err error) {
	if a.cells() == nil || commit == nil {
		return false, tenancy.ErrUnavailable
	}
	a.networkChange.Lock()
	defer a.networkChange.Unlock()
	// An opening, a suspension or a restore would go on with the networks that
	// it has read. The tenant need not be open yet.
	ids := []string{id}
	if first := a.child(isDefault); first != nil && string(first.ID) != id {
		ids = append(ids, string(first.ID))
	}
	unlock, err := a.lockTenants(ctx, ids...)
	if err != nil {
		return false, err
	}
	defer unlock()
	var running []*App
	for _, b := range a.cells() {
		if slices.Contains(ids, string(b.ID)) {
			running = append(running, b)
		}
	}
	review, err := a.reviewTenantNetworks(ctx, id, "", next)
	if err != nil {
		return false, err
	}
	if review.Revision != revision {
		return false, store.ErrConflict
	}
	commitErr := commit()
	// A failed response does not prove a rollback: read what is stored.
	ctx = context.WithoutCancel(ctx)
	for _, b := range running {
		if err := a.applyTenantNetworks(ctx, b); err != nil {
			b.Log.Error("the changed networks could not be applied completely; restart the service")
			restart = true
		}
	}
	return restart, lifecycle.TenantNetworkError(commitErr)
}

// applyTenantNetworks puts the stored networks of a tenant into force. The
// memory of a tenant that is closed for the moment changes as well: it can
// open again without a start.
func (a *App) applyTenantNetworks(ctx context.Context, b *App) error {
	networks, err := a.setStoredNetworks(ctx, b)
	if err != nil {
		return err
	}
	svc, release := openService(b)
	defer release()
	if svc != nil {
		return a.finishTenantNetworks(ctx, b, networks)
	}
	if b.admission.open() && !b.chainAlert.Load() {
		return tenancy.ErrUnavailable // Neither suspended nor quarantined: nobody would apply the rest.
	}
	// A start applies the rest, and restoreTenant does before it reopens.
	return nil
}

// setStoredNetworks makes the stored assignment the one that every dialer and
// agent of the tenant checks. It changes memory only. Rows that cannot be read
// allow an added tenant nothing.
func (a *App) setStoredNetworks(ctx context.Context, b *App) (netguard.TenantNetworks, error) {
	networks, err := store.LoadTenantNetworks(ctx, a.Platform.DB.SQL(), string(b.ID))
	if err == nil && networks.Unrestricted() != b.Default {
		err = tenancy.ErrUnavailable
	}
	scope := b.Service.Environments.TenantNetworks
	switch {
	case err == nil:
		scope.Set(networks)
	case !b.Default:
		scope.Set(netguard.TenantNetworks{})
	}
	return networks, err
}

// finishTenantNetworks updates what depends on the networks in the database
// of the tenant. The caller keeps the tenant from closing.
func (a *App) finishTenantNetworks(ctx context.Context, b *App, networks netguard.TenantNetworks) error {
	return errors.Join(b.Service.ApplyTenantNetworks(ctx, networks), b.Audit.ReplayTenantNetworks(ctx, a.Platform.DB.SQL(), string(b.ID)))
}

// refuseDamagedNetworks stops a running tenant from using networks whose
// stored rows were damaged since. A new assignment puts it into force again.
func (a *App) refuseDamagedNetworks(ctx context.Context) {
	if !a.networkChange.TryLock() {
		return
	}
	defer a.networkChange.Unlock()
	for _, b := range a.cells() {
		if b.Default || b.Service.Environments.TenantNetworks.Networks().Empty() {
			continue
		}
		if _, err := store.LoadTenantNetworks(ctx, a.Platform.DB.SQL(), string(b.ID)); errors.Is(err, store.ErrDamagedNetworks) {
			b.Service.Environments.TenantNetworks.Set(netguard.TenantNetworks{})
			b.Log.Error("the saved networks of the tenant are damaged; none is in force until they are assigned again")
		}
	}
}

// claimRecordedDevices claims every device that the tenant identified earlier.
// A conversion, or a version before it, left the devices of the first tenant
// without a claim until their next delivery. A device that another tenant
// claimed meanwhile raises the alert for the platform and stays refused.
func (a *App) claimRecordedDevices(ctx context.Context) error {
	profiles, err := store.ListConnectionProfiles(ctx, a.DB.SQL())
	if err != nil {
		return err
	}
	for _, p := range profiles {
		identity, ok := strings.CutPrefix(p.DeviceIdentity, p.Adapter+":")
		ns, claims := a.Deployer.Adapters.ClaimNamespace(p.Adapter)
		if !ok || identity == "" || !claims {
			continue
		}
		if err := a.Deployer.ClaimDevice(ctx, ns, identity); err != nil && !errors.Is(err, store.ErrConflict) {
			// Every delivery claims again and is refused without a claim.
			a.Log.Error("the known devices of the tenant could not be recorded for it")
			return ctx.Err()
		}
	}
	return ctx.Err()
}

// adoptionTenant finds the only tenant whose networks hold the address of a
// host that asks without a code. The networks of a suspended or closed tenant
// count, so that its host is never offered to another one.
func (a *App) adoptionTenant(ctx context.Context, address string) string {
	addr, err := netip.ParseAddr(address)
	if err != nil || a.Config.DisableWorkerAdoption {
		return ""
	}
	found, err := store.AgentNetworkTenants(ctx, a.Platform.DB.SQL(), addr)
	if err != nil {
		return ""
	}
	first := a.child(isDefault)
	svc, release := openService(first)
	defer release()
	if svc == nil || svc.Workers == nil {
		return ""
	}
	for _, env := range []string{store.EnvLab, store.EnvStaging, store.EnvProduction} {
		if svc.Workers.CheckAddress(env, address) == nil {
			found = append(found, string(first.ID))
			break
		}
	}
	if len(found) != 1 {
		return ""
	}
	return found[0]
}
