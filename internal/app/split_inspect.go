package app

import (
	"context"
	"crypto/rsa"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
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
	keys := &keystore.Keystore{Vault: ring, Clock: clock.Real()}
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

// splitObstacles are the codes of everything in the way, each once, and the
// records behind them where the reader can act on single ones.
type splitObstacles struct {
	codes   []string
	objects map[string][]httpapi.ConversionObject
}

func (o *splitObstacles) add(code string, objects ...httpapi.ConversionObject) {
	if !slices.Contains(o.codes, code) {
		o.codes = append(o.codes, code)
	}
	if len(objects) != 0 {
		if o.objects == nil {
			o.objects = map[string][]httpapi.ConversionObject{}
		}
		o.objects[code] = append(o.objects[code], objects...)
	}
}

func combinedBlockers(ctx context.Context, tx *sql.Tx, path string, keys *keystore.Keystore) ([]string, error) {
	found, err := combinedObstacles(ctx, tx, path, keys)
	return found.codes, err
}

// combinedObstacles runs every check, also after one has failed, unless a
// failure takes away what a later check reads.
func combinedObstacles(ctx context.Context, tx *sql.Tx, path string, keys *keystore.Keystore) (splitObstacles, error) {
	out := splitObstacles{codes: splitpreflight.Check(ctx, tx)}
	if slices.Contains(out.codes, "db_evidence_unavailable") {
		return out, ctx.Err()
	}
	tables, err := store.UnknownSplitTables(ctx, tx)
	if err != nil {
		return out, tenancy.ErrUnavailable
	}
	out.name("table_unknown", tables)
	purposes, err := store.UnknownSplitSecrets(ctx, tx)
	if err != nil {
		return out, tenancy.ErrUnavailable
	}
	out.name("credential_unknown", purposes)
	if !slices.Contains(tables, "audit_log") {
		missing, err := store.MissingCertificates(ctx, tx)
		if err != nil {
			return out, tenancy.ErrUnavailable
		}
		out.name("record_missing", missing)
	}
	inventory := store.CheckSplitInventory(ctx, tx) == nil
	if !inventory && len(tables) == 0 && !slices.Contains(out.codes, "split_metadata_present") {
		out.add("split_inventory_unverified")
	}
	// An absent console pair can be intentional, but the DB alone cannot
	// establish that an external TLS configuration will survive the split.
	authority, err := store.ReadSplitAuthority(ctx, tx)
	if err != nil {
		out.add("platform_authority_unverified")
	} else if authority.ConsoleSecretID == "" {
		out.add("external_tls_unverified")
	}
	// Scanning a blob into a string or a real into an integer can mask a
	// changed storage class. Require the original singleton before staging.
	if _, err := readSplitAddresses(ctx, tx); err != nil {
		out.add("console_address_unverified")
	}
	if inventory && !slices.Contains(out.codes, "instance_missing") {
		if err := out.directory(ctx, tx, keys); err != nil {
			return out, err
		}
	}
	if !slices.Contains(out.codes, "update_unresolved") && store.CheckSplitUpdates(ctx, tx) != nil {
		out.add("update_transfer_unsupported")
	}
	// The default tenant takes over the record of erased keys at its first start.
	// Only an intact, complete one can say later which keys were deleted.
	erased := map[string]string{}
	if keys != nil {
		id, _, err := store.GetInstance(ctx, tx)
		var recorded []erasure.Key
		if err == nil {
			recorded, err = erasure.Verify(ctx, tx, path, erasure.Owner{Instance: id, Vault: keys.Vault})
		}
		if ctx.Err() != nil {
			return out, tenancy.ErrUnavailable
		}
		if err != nil {
			out.add("erasure_unverified")
		}
		for _, k := range recorded {
			erased[k.VersionID] = k.Fingerprint
		}
	}
	if _, err := os.Lstat(filepath.Join(filepath.Dir(path), "platform.db"+erasure.Suffix)); !errors.Is(err, os.ErrNotExist) {
		out.add("erasure_unverified")
	}
	// A plan is valid only in this snapshot. Do not cache it for the flip or
	// obscure a more specific reason why this source cannot be transferred.
	plan, err := store.ReadSplitSecretPlan(ctx, tx)
	if err != nil {
		plan = nil
		if !slices.ContainsFunc(out.codes, explainsPlan) {
			out.add("secret_ownership_unverified")
		}
	}
	switch {
	case keys != nil:
		// Without a plan something above already stops the conversion. The keys
		// are listed all the same, so that they are no surprise afterwards.
		unreadable, lost, ok := splitKeyProblems(ctx, tx, plan, keys.Vault, erased, keys.Clock.Now())
		if !ok && plan == nil && ctx.Err() == nil {
			break
		}
		if !ok {
			return out, tenancy.ErrUnavailable
		}
		if len(unreadable) != 0 {
			out.add("keys_unreadable", unreadable...)
		}
		if len(lost) != 0 && !slices.Contains(out.codes, "erasure_unverified") {
			out.add("key_missing", lost...)
		}
	case plan == nil:
	default:
		return out, tenancy.ErrUnavailable
	}
	return out, nil
}

// explainsPlan tells whether a code already says why the owner of every
// credential could not be established. Any other failure needs its own entry.
func explainsPlan(code string) bool {
	switch code {
	case "table_unknown", "credential_unknown", "split_metadata_present", "split_inventory_unverified",
		"platform_authority_unverified", "update_transfer_unsupported", "update_unresolved",
		"directory_inventory_unverified", "directory_login_ldap", "directory_key_pending", "instance_missing":
		return true
	}
	return false
}

// name lists what the reader has to look up, once per name.
func (o *splitObstacles) name(code string, names []string) {
	for _, name := range names {
		o.add(code, httpapi.ConversionObject{Label: name})
	}
}

// directory names what keeps the sign-in configuration or an account back.
func (o *splitObstacles) directory(ctx context.Context, tx *sql.Tx, keys *keystore.Keystore) error {
	id, _, err := store.GetInstance(ctx, tx)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	before := len(o.codes)
	d, err := store.ReadSplitDirectory(ctx, tx, id, authn.SourceDirectory)
	if err != nil {
		o.add("directory_inventory_unverified")
		return nil
	}
	if d.Unresolved.LDAPSettings {
		o.add("directory_login_ldap")
	}
	if d.Unresolved.PendingKeyRefs != 0 || d.Unresolved.PendingOIDCCertificate {
		o.add("directory_key_pending")
	}
	switch d.Mode {
	case store.SplitDirectoryAbsent:
	case store.SplitDirectoryOIDCActive, store.SplitDirectorySAMLActive, store.SplitDirectoryOIDCInactive, store.SplitDirectorySAMLInactive:
		if !validMigrationCredential(ctx, tx, keys) {
			o.add("directory_certificate")
		}
	default:
		o.add("directory_inventory_unverified")
	}
	users, err := store.UnassignableUsers(ctx, tx)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	for _, u := range users {
		o.add("directory_accounts", httpapi.ConversionObject{Label: u.Name()})
	}
	if len(o.codes) == before && !slices.Contains(o.codes, "local_admin_missing") && store.CheckMigrationUsers(ctx, tx) != nil {
		// Every account is fine by itself, so the sign-in settings are incomplete.
		o.add("directory_certificate")
	}
	return nil
}

// validMigrationCredential checks the certificate that sign-ins rely on after
// the conversion, as it is stored now. When it was set up does not matter. A
// configuration that is switched off has to be tested before anyone uses it, so
// only its stored key must open.
func validMigrationCredential(ctx context.Context, tx *sql.Tx, keys *keystore.Keystore) bool {
	cfg, err := store.GetSignInSettings(ctx, tx)
	if errors.Is(err, store.ErrNotFound) {
		return true
	}
	if err != nil || keys == nil || keys.Clock == nil || !entraid.ValidID(cfg.TenantID) {
		return false
	}
	if !cfg.Active {
		if cfg.SecretID == "" {
			return true
		}
		key, err := keys.Get(ctx, tx, cfg.SecretID, "sign-in", "sign_in_certificate")
		key.Zero()
		return err == nil
	}
	cert := cfg.CertificatePEM
	if cfg.Protocol == store.SignInProtocolSAML {
		cert = cfg.SAMLSigningCertificate
	}
	chain, err := pki.ParseCertificatesPEM([]byte(cert))
	now := keys.Clock.Now()
	if err != nil || len(chain) != 1 || now.Before(chain[0].NotBefore) || !now.Before(chain[0].NotAfter) {
		return false
	}
	if cfg.Protocol == store.SignInProtocolSAML {
		return true
	}
	if cfg.Protocol != store.SignInProtocolOIDC || !entraid.ValidID(cfg.ClientID) {
		return false
	}
	key, err := keys.Get(ctx, tx, cfg.SecretID, "sign-in", "sign_in_certificate")
	defer key.Zero()
	if err != nil {
		return false
	}
	signer, err := pki.ParsePKCS8(key)
	_, ok := signer.(*rsa.PrivateKey)
	return err == nil && ok && pki.KeyMatchesCertificate(signer, chain[0]) == nil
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
