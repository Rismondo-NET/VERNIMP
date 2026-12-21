package app

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/splitpreflight"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// inspectCombined runs offline, not on a serving installation. It cannot
// authorize a migration. The caller must recheck under the migration hold;
// the locks and snapshot expire when this function returns.
func inspectCombined(ctx context.Context, cfg Config) (blockers []string, err error) {
	path := cfg.Database
	if !filepath.IsAbs(path) || !filepath.IsAbs(cfg.KEKFile) || ctx.Err() != nil {
		return nil, tenancy.ErrUnavailable
	}
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Size() == 0 {
		return nil, tenancy.ErrUnavailable
	}
	lock, err := instancelock.AcquireOffline(path+".lock", nil)
	if err != nil {
		return nil, tenancy.ErrUnavailable
	}
	defer func() {
		if lock.Release() != nil {
			err = tenancy.ErrUnavailable
		}
	}()
	if !splitDestinationVacant(filepath.Dir(path)) {
		return nil, tenancy.ErrUnavailable
	}
	for _, file := range []string{path + ".audit-anchor", cfg.KEKFile} {
		if st, err := os.Lstat(file); err != nil || !st.Mode().IsRegular() {
			return nil, tenancy.ErrUnavailable
		}
	}
	db, err := store.OpenReadOnly(ctx, path)
	if err != nil {
		return nil, tenancy.ErrUnavailable
	}
	defer func() {
		if db.Close() != nil {
			err = tenancy.ErrUnavailable
		}
	}()
	if cfg.KEKVersion == 0 {
		cfg.KEKVersion = 1
	}
	ring, err := vault.Load(cfg.KEKFile, cfg.KEKVersion)
	if err != nil {
		return nil, tenancy.ErrUnavailable
	}
	defer ring.Zero()
	keys := &keystore.Keystore{Vault: ring}
	err = db.Tx(ctx, func(tx *sql.Tx) error {
		source := inspectSplitDatabase(ctx, tx, path, keys)
		if !source.Verified || source.Role != (store.DatabaseRole{Role: "combined"}) || store.CheckNoSplitAttempt(ctx, tx, false) != nil {
			return tenancy.ErrUnavailable
		}
		blockers, err = combinedBlockers(ctx, tx, path, keys)
		if err != nil {
			return err
		}
		after, err := os.Lstat(path)
		if err != nil || !os.SameFile(before, after) || ctx.Err() != nil {
			return tenancy.ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return nil, tenancy.ErrUnavailable
	}
	return blockers, nil
}

func combinedBlockers(ctx context.Context, tx *sql.Tx, path string, keys *keystore.Keystore) ([]string, error) {
	blockers := splitpreflight.Check(ctx, tx)
	if err := store.CheckSplitInventory(ctx, tx); err != nil {
		blockers = append(blockers, "split_inventory_unverified")
	}
	// An absent console pair can be intentional, but the DB alone cannot
	// establish that an external TLS configuration will survive the split.
	authority, err := store.ReadSplitAuthority(ctx, tx)
	if err != nil {
		blockers = append(blockers, "platform_authority_unverified")
	} else if authority.ConsoleSecretID == "" {
		blockers = append(blockers, "external_tls_unverified")
	}
	// Scanning a blob into a string or a real into an integer can mask a
	// changed storage class. Require the original singleton before staging.
	if _, err := readSplitAddresses(ctx, tx); err != nil {
		blockers = append(blockers, "console_address_unverified")
	}
	// Disabled profiles can still own mappings and sealed settings. Until
	// their transfer is implemented, do not stage a local-only replacement.
	var directory bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.sign_in_settings WHERE active=0)
		OR EXISTS(SELECT 1 FROM main.ldap_sign_in WHERE active=0)
		OR EXISTS(SELECT 1 FROM main.users WHERE idp_subject<>'' OR idp_tenant<>'' OR idp_login<>'')`).Scan(&directory); err != nil {
		return nil, tenancy.ErrUnavailable
	}
	if directory {
		blockers = append(blockers, "directory_transfer_unsupported")
	}
	// Prefer an existing specific reason over a second generic transfer error.
	if !directory && !slices.Contains(blockers, "split_inventory_unverified") &&
		!slices.Contains(blockers, "local_admin_missing") && store.CheckSplitUsers(ctx, tx) != nil {
		blockers = append(blockers, "user_transfer_unsupported")
	}
	// A removed profile can leave directory-backed team assignments behind.
	// Do not infer local-only access from an empty account/profile lookup.
	if len(blockers) == 0 {
		id, _, err := store.GetInstance(ctx, tx)
		if err != nil {
			return nil, tenancy.ErrUnavailable
		}
		inventory, err := store.ReadSplitDirectory(ctx, tx, id, authn.SourceDirectory)
		if err != nil {
			blockers = append(blockers, "directory_inventory_unverified")
		} else if inventory.EntraTeamSources != 0 || inventory.LDAPTeamSources != 0 || inventory.VerifiedEntraGroups != 0 || inventory.VerifiedLDAPGroups != 0 {
			blockers = append(blockers, "directory_transfer_unsupported")
		}
	}
	if !slices.Contains(blockers, "update_unresolved") && store.CheckSplitUpdates(ctx, tx) != nil {
		blockers = append(blockers, "update_transfer_unsupported")
	}
	// The ledger cannot be transferred without a verified instance and KEK transition.
	var witnessed bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM audit_log WHERE action IN (?,?,?))`, erasure.ActionErased, erasure.ActionReapplied, erasure.ActionPreserved).Scan(&witnessed); err != nil {
		return nil, tenancy.ErrUnavailable
	}
	_, err = os.Lstat(path + erasure.Suffix)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, tenancy.ErrUnavailable
	}
	if witnessed || err == nil {
		blockers = append(blockers, "erasure_transition_unsupported")
	}
	// A plan is valid only in this snapshot. Do not cache it for the flip or
	// obscure a more specific reason why this source cannot be transferred.
	if len(blockers) == 0 {
		if plan, err := store.ReadSplitSecretPlan(ctx, tx); err != nil {
			blockers = append(blockers, "secret_ownership_unverified")
		} else if keys == nil || !checkSplitSourceVersions(ctx, tx, plan, keys.Vault) {
			blockers = append(blockers, "certificate_versions_unverified")
		}
	}
	return blockers, nil
}

// The caller holds the offline locks and supplies the key for this phase.
// Never infer the expected installation or intent from this snapshot.
func inspectSplitDatabase(ctx context.Context, tx *sql.Tx, path string, keys *keystore.Keystore) splitrecovery.Database {
	var invalid splitrecovery.Database
	var readOnly int
	if tx == nil || keys == nil || keys.Vault == nil || !filepath.IsAbs(path) {
		return invalid
	}
	if err := tx.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&readOnly); err != nil || readOnly != 1 {
		return invalid
	}
	if !ownsPlatformTx(ctx, tx, path) || backup.VerifyCurrentSchema(ctx, tx) != nil {
		return invalid
	}
	role, err := store.GetDatabaseRole(ctx, tx)
	if err != nil {
		return invalid
	}
	instance, _, err := store.GetInstance(ctx, tx)
	if err != nil || instance == "" {
		return invalid
	}
	version, err := store.SchemaVersion(ctx, tx)
	if err != nil {
		return invalid
	}
	if proved, err := keys.ProveKEK(ctx, tx); err != nil || !proved {
		return invalid
	}
	lines, err := (&App{Config: Config{Database: path}}).anchorLines()
	if err != nil {
		return invalid
	}
	seq, hash, ok := lastAnchor(lines)
	if !ok || audit.CheckSnapshot(ctx, tx, seq, hash) != nil || ctx.Err() != nil {
		return invalid
	}
	return splitrecovery.Database{Role: role, InstanceID: instance, SchemaVersion: version, Verified: true}
}
