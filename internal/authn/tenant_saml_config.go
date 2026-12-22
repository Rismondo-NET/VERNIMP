package authn

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"strconv"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// A group can select one cell as viewer, or the platform as administrator.
// The role is derived here and never supplied by the browser.
type TenantSAMLGroup struct {
	Group  string `json:"group"`
	Target string `json:"target"`
}

type TenantSAMLConfig struct {
	UnlockSubject      TenantSAMLSubject `json:"unlockSubject,omitempty"`
	ExpectedVersion    int64             `json:"expectedVersion"`
	TenantID           string            `json:"tenantId"`
	EntityID           string            `json:"entityId"`
	SigningCertificate string            `json:"signingCertificate"`
	Groups             []TenantSAMLGroup `json:"groups"`
	Disable            bool              `json:"disable"`
}

// ConfigureTenantSAML is restricted to a local platform administrator who
// confirms the current password. A replacement revokes directory access in
// the same writer. Never carry grants from a previous policy into a session.
func (f *Federation) ConfigureTenantSAML(ctx context.Context, token, active, source string, password vault.Secret, in TenantSAMLConfig) error {
	if f == nil || f.Service == nil || !f.Service.PlatformOnly() || f.RedirectURI == "" || active == "" || token == "" {
		return ErrSession
	}
	s := f.Service
	caller, session, err := s.AuthenticateSession(ctx, token)
	if err != nil || session.ActiveTenantID != active || !session.PlatformAdmin || caller.External() {
		return ErrSession
	}
	local, err := store.GetUser(ctx, s.DB.SQL(), caller.ID)
	if err != nil || local.External() || local.PasswordHash == "" || local.Disabled || local.Retired || local.Role != string(authz.Admin) {
		return ErrSession
	}
	if err := s.Reauthenticate(ctx, local, password, source); err != nil {
		return err
	}
	var head audit.Head
	if in.UnlockSubject != "" {
		head, err = s.Audit.Head(ctx)
		if err != nil {
			return store.ErrConflict
		}
	}
	return s.registryChange(ctx, token, active, func(tx *sql.Tx, actor string) error {
		user, err := store.GetUser(ctx, tx, actor)
		if err != nil || !reflect.DeepEqual(local, user) {
			return ErrSession
		}
		// A converted provider owns its mappings. Never replace them with
		// the separate guest policy, including when disabling guest access.
		var converted bool
		if tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.audit_log WHERE seq=2 AND action='access.prepared'
			AND json_extract(detail,'$.directoryMigration')=1)`).Scan(&converted) != nil || converted {
			return store.ErrConflict
		}
		old, err := store.GetSignInSettings(ctx, tx)
		if errors.Is(err, store.ErrNotFound) {
			old = store.SignInSettings{}
		} else if err != nil || old.Protocol != store.SignInProtocolSAML || old.Version < 1 {
			return store.ErrConflict
		}
		if old.Version != in.ExpectedVersion || old.Version+1 <= 0 {
			return store.ErrConflict
		}
		now := store.T(store.Ms(s.Clock.Now()))
		if in.UnlockSubject != "" {
			return f.unlockTenantSAML(audit.WithoutActingTeam(ctx), tx, actor, old, in, head)
		}
		rows, err := store.AllRoleMappings(ctx, tx)
		if err != nil || old.Version == 0 && len(rows) != 0 {
			return store.ErrConflict
		}
		for _, row := range rows {
			if row.Source != SourceDirectory || row.Kind != "group" || store.RemoveTenantRoleMapping(ctx, tx, row.Target, row.DirectoryClaim) != nil {
				return store.ErrConflict
			}
		}
		cfg := old
		if in.Disable {
			if !old.Active || in.TenantID != "" || in.EntityID != "" || in.SigningCertificate != "" || len(in.Groups) != 0 {
				return store.ErrConflict
			}
			cfg.Active = false
		} else {
			if len(in.Groups) == 0 || len(in.Groups) > 32 {
				return store.ErrConflict
			}
			policy := &store.EntraRoles{GroupMapping: true}
			for i, assignment := range in.Groups {
				role := string(authz.Viewer)
				if assignment.Target == store.PlatformTarget {
					role = string(authz.Admin)
				} else {
					row, err := store.GetTenant(ctx, tx, assignment.Target)
					if err != nil || row.State != "active" {
						return store.ErrConflict
					}
				}
				label := "Assignment " + strconv.Itoa(i+1)
				policy.Groups = append(policy.Groups, store.GroupRole{Group: assignment.Group, Role: role, DisplayName: label})
				m := store.TenantRoleMapping{Target: assignment.Target, Role: role, DisplayName: label, Created: now, DirectoryClaim: store.DirectoryClaim{Source: SourceDirectory, Kind: "group", Value: assignment.Group}}
				if store.CreateTenantRoleMapping(ctx, tx, m) != nil {
					return store.ErrConflict
				}
			}
			normalized, err := normalizeEntraRoles(policy)
			if err != nil || !reflect.DeepEqual(policy, normalized) {
				return store.ErrConflict
			}
			cfg = store.SignInSettings{}
			opts := EntraOptions{Protocol: store.SignInProtocolSAML, SAMLEntityID: in.EntityID, SAMLSigningCertificate: in.SigningCertificate}
			if _, err = f.applySettings(&cfg, in.TenantID, "", store.LocalSignInAll, MinSessionMinutes, normalized, opts); err != nil {
				return store.ErrConflict
			}
			cfg.Active = true
		}
		cfg.Updated = now
		cfg.Version = old.Version + 1
		if err := f.saveTenantSAML(ctx, tx, cfg); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, platformSAMLConfigured(actor, cfg, len(in.Groups)))
	})
}

func (f *Federation) saveTenantSAML(ctx context.Context, tx *sql.Tx, cfg store.SignInSettings) error {
	s := f.Service
	now := cfg.Updated
	if cfg.Active && ValidateSplitSAMLSettings(cfg, f.RedirectURI, s.Clock) != nil {
		return store.ErrConflict
	}
	if store.DeleteDirectorySessions(ctx, tx) != nil || store.RevokeDirectoryMCPTokens(ctx, tx, now) != nil {
		return store.ErrConflict
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM main.platform_verified_groups WHERE source=?", SourceDirectory); err != nil {
		return store.ErrConflict
	}
	if _, err := tx.ExecContext(ctx, "UPDATE main.users SET directory_verified_ms=NULL WHERE idp_subject<>'' AND idp_tenant<>?", store.LDAPIdentityTenant); err != nil {
		return store.ErrConflict
	}
	if store.PutSignInSettings(ctx, tx, cfg) != nil {
		return store.ErrConflict
	}
	got, err := store.GetSignInSettings(ctx, tx)
	if err != nil || !reflect.DeepEqual(got, cfg) {
		return store.ErrConflict
	}
	return nil
}

func platformSAMLConfigured(actor string, cfg store.SignInSettings, assignments int) audit.Event {
	return audit.Event{Actor: actor, Action: "directory.saml_platform_configured", ObjectType: "platform", Outcome: audit.OutcomeOK,
		Detail: map[string]any{"version": cfg.Version, "active": cfg.Active, "assignments": assignments}}
}
