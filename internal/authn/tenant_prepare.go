package authn

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// PrepareTenantAccess belongs to the offline platform copy, never startup of
// the original combined file. It owns creation of the default tenant: that
// immutable identity commits with the grants and is the completion marker.
// Retrying must not recreate a grant removed after the first successful run.
func (s *Service) PrepareTenantAccess(ctx context.Context, id, name string) error {
	return s.prepareTenantAccess(ctx, id, name, "", accessDefault)
}

// PrepareMigrationAccess is for a fresh offline platform copy only. The caller
// must bind administratorID to the approved actor. An existing projection
// requires reconciliation, never a retry or a change of administrator.
func (s *Service) PrepareMigrationAccess(ctx context.Context, id, name, administratorID string) error {
	if administratorID == "" {
		return store.ErrConflict
	}
	return s.prepareTenantAccess(ctx, id, name, administratorID, accessMigration)
}

// PrepareAccountMigration converts a multi-user installation on a fresh
// offline platform copy. Like PrepareMigrationAccess it is recorded under the
// named approved administrator, either local or from the active Entra tenant.
// Every enabled local administrator becomes a platform administrator, every
// non-retired local account keeps its role in the first tenant, and directory
// identities get no static membership: they are admitted only through the
// role mappings (including the platform administrator mappings) after a
// fresh verified sign-in. With a sign-in configuration present the audit row
// carries exactly {"directoryMigration":true}, which marks the converted
// directory profile for the live sign-in.
func (s *Service) PrepareAccountMigration(ctx context.Context, id, name, administratorID string) error {
	if administratorID == "" {
		return store.ErrConflict
	}
	return s.prepareTenantAccess(ctx, id, name, administratorID, accessAccounts)
}

type accessMode int

const (
	accessDefault accessMode = iota
	accessMigration
	accessAccounts
)

// DirectoryMigrationKey is the only detail of the access.prepared row of a
// converted multi-user installation with a sign-in configuration.
const DirectoryMigrationKey = "directoryMigration"

func (s *Service) prepareTenantAccess(ctx context.Context, id, name, administratorID string, mode accessMode) error {
	err := s.combinedTx(ctx, func(tx *sql.Tx) error {
		r, err := store.GetDatabaseRole(ctx, tx)
		if err != nil {
			return err
		}
		if r.Role != "platform" || !r.Preparing || id == "" {
			return store.ErrConflict
		}
		all, err := store.ListTenants(ctx, tx)
		if err != nil {
			return err
		}
		if mode != accessDefault {
			var occupied bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM tenant_members) OR EXISTS(SELECT 1 FROM tenant_role_mappings)`).Scan(&occupied); err != nil {
				return err
			}
			if occupied || len(all) != 0 {
				return store.ErrConflict
			}
		}
		if len(all) > 0 {
			for _, t := range all {
				if t.Default && t.ID == id && t.State == "active" {
					return fallback(ctx, tx)
				}
			}
			return store.ErrConflict
		}
		version, err := store.SchemaVersion(ctx, tx)
		if err != nil {
			return err
		}
		now := s.Clock.Now()
		if err := store.CreateTenant(ctx, tx, store.Tenant{ID: id, Name: name, Default: true, SchemaVersion: version, Created: now}); err != nil {
			return err
		}
		users, err := store.ListUsers(ctx, tx)
		if err != nil {
			return err
		}
		cfg, err := signInSettings(ctx, tx)
		if err != nil {
			return err
		}
		if mode == accessAccounts && !slices.ContainsFunc(users, func(u store.User) bool {
			return u.ID == administratorID && (UserSource(u) == SourceLocal || (UserSource(u) == SourceDirectory && cfg.Active && cfg.TenantID == u.IDPTenant)) && !u.Retired && !u.Disabled && u.Role == string(authz.Admin)
		}) {
			return store.ErrConflict
		}
		for _, u := range users {
			if u.External() || u.Retired {
				continue
			}
			if err := store.CreateTenantMember(ctx, tx, store.TenantMember{UserID: u.ID, Target: id, Role: u.Role, Created: now}); err != nil {
				return err
			}
			platform := administratorID == "" || (administratorID == u.ID && !u.Disabled)
			if mode == accessAccounts {
				platform = !u.Disabled
			}
			if u.Role == string(authz.Admin) && platform {
				if err := store.CreateTenantMember(ctx, tx, store.TenantMember{UserID: u.ID, Target: store.PlatformTarget, Role: u.Role, Created: now}); err != nil {
					return err
				}
			}
		}
		if err := fallback(ctx, tx); err != nil {
			return err
		}
		add := func(source, kind, value, label, role string) error {
			m := store.TenantRoleMapping{DirectoryClaim: store.DirectoryClaim{Source: source, Kind: kind, Value: value}, Target: id, DisplayName: strings.TrimSpace(label), Role: role, Created: now}
			if err := store.CreateTenantRoleMapping(ctx, tx, m); err != nil {
				return err
			}
			if mode != accessMigration && role == string(authz.Admin) {
				m.Target = store.PlatformTarget
				return store.CreateTenantRoleMapping(ctx, tx, m)
			}
			return nil
		}
		if cfg.TenantID != "" {
			policy := EntraRolePolicy(cfg)
			if policy.AppRoles {
				for _, app := range []string{entraid.RoleViewer, entraid.RoleOperator, entraid.RoleAdmin} {
					role, _ := entraid.Role([]string{app})
					if err := add(SourceDirectory, "app_role", app, app, string(role)); err != nil {
						return err
					}
				}
			}
			if policy.GroupMapping {
				for _, g := range policy.Groups {
					if err := add(SourceDirectory, "group", strings.ToLower(g.Group), g.DisplayName, g.Role); err != nil {
						return err
					}
				}
			}
		}
		row, err := store.GetLDAPSignIn(ctx, tx)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		l, err := readLDAPSettings(row)
		if err != nil {
			return err
		}
		for _, g := range l.Directory.Groups {
			pin := l.groupIDs[g.Group]
			if pin == "" {
				return store.ErrConflict
			}
			if err := add(SourceLDAP, "group", pin, g.DisplayName, g.Role); err != nil {
				return err
			}
		}
		actor := "system"
		if administratorID != "" {
			actor = administratorID
		}
		var detail map[string]any
		if mode == accessAccounts {
			if _, err := store.GetSignInSettings(ctx, tx); err == nil {
				detail = map[string]any{DirectoryMigrationKey: true}
			} else if !errors.Is(err, store.ErrNotFound) {
				return err
			}
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "access.prepared", ObjectType: "tenant", ObjectID: id, Detail: detail})
	})
	if err == nil {
		s.mu.Lock()
		s.preparedProjection = id
		s.mu.Unlock()
	}
	return err
}

// Provider configuration is the combined authority only. In the prepared
// copy it is input metadata (including the LDAP DN-to-pin enrollment), never
// a second way to write target grants.
func legacySettingsWrite(ctx context.Context, tx *sql.Tx) error {
	target, err := store.AccessTarget(ctx, tx)
	if err != nil {
		return err
	}
	if target != "" {
		return store.ErrConflict
	}
	return nil
}
