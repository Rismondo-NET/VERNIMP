package authn

import (
	"context"
	"database/sql"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// TenantPreparer initializes a new, unpublished generation. It must not run
// workers or open another platform transaction. Only commit publishes the row.
type TenantPreparer func(context.Context, *sql.Tx, store.Tenant) error

func (s *Service) CreateTenant(ctx context.Context, token, active, name, username string, days int, networks store.TenantAssignment, prepare TenantPreparer) (store.Tenant, error) {
	if !s.PlatformOnly() || prepare == nil {
		return store.Tenant{}, store.ErrNotFound
	}
	var row store.Tenant
	err := s.registryChange(ctx, token, active, func(tx *sql.Tx, actor string) error {
		if !userName.MatchString(username) || days < 0 || days > 36500 {
			return store.ErrConflict
		}
		u, err := store.GetUserByName(ctx, tx, username)
		if errors.Is(err, store.ErrNotFound) {
			return store.ErrConflict
		}
		if err != nil {
			return err
		}
		if u.External() || u.Disabled || u.Retired || u.Role != string(authz.Admin) {
			return store.ErrConflict
		}
		settings, err := signInSettings(ctx, tx)
		if err != nil {
			return err
		}
		allowed, err := s.localSessionAllowed(ctx, tx, u, localRestricted(settings))
		if err != nil {
			return err
		}
		if !allowed {
			return store.ErrConflict
		}
		version, err := store.LatestSchemaVersion()
		if err != nil {
			return err
		}
		now := s.Clock.Now()
		row = store.Tenant{ID: store.NewID("tenant"), Name: name, Generation: 1, SchemaVersion: version, State: "active", Created: now, StateSince: now, BackupRetentionDays: days}
		if err := store.CreateTenant(ctx, tx, row); err != nil {
			return err
		}
		if err := store.CreateTenantMember(ctx, tx, store.TenantMember{UserID: u.ID, Target: row.ID, Role: string(authz.Admin), Created: now}); err != nil {
			return err
		}
		if err := s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "tenant.created", ObjectType: "tenant", ObjectID: row.ID, Detail: map[string]any{"administratorId": u.ID, "backupRetentionDays": days, "correlationId": row.ID}}); err != nil {
			return err
		}
		assigned := len(networks.Networks) > 0
		if assigned {
			if err := store.SetTenantAssignment(ctx, tx, row.ID, networks, now); err != nil {
				return err
			}
		}
		// Perform filesystem work last, after all rejectable registry changes.
		if err := prepare(ctx, tx, row); err != nil {
			return errors.New("tenant preparation failed")
		}
		if assigned {
			// The preparation pins the creation as the head of the log.
			return s.Audit.AppendTx(ctx, tx, networksChanged(actor, row.ID, store.TenantAssignment{}, networks))
		}
		return nil
	})
	if err != nil {
		return store.Tenant{}, err
	}
	return row, nil
}
