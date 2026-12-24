package app

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

const splitStageDir = ".split-preparing"

func splitDestinationVacant(base string) bool {
	if !splitCanonicalVacant(base) {
		return false
	}
	_, err := os.Lstat(filepath.Join(base, splitStageDir))
	return errors.Is(err, os.ErrNotExist)
}

func splitCanonicalVacant(base string) bool {
	dst := filepath.Join(base, "platform.db")
	_, anchorErr := os.Lstat(dst + ".audit-anchor")
	_, lockErr := os.Lstat(dst + ".lock")
	return errors.Is(anchorErr, os.ErrNotExist) && errors.Is(lockErr, os.ErrNotExist) && splitCopyVacant(dst)
}

type splitAddresses struct {
	selected, server, base string
	version                int64
}

func readSplitAddresses(ctx context.Context, tx *sql.Tx) (splitAddresses, error) {
	var row splitAddresses
	err := tx.QueryRowContext(ctx, `SELECT selected_url,server_url,saved_default,version FROM main.agent_console_address
		WHERE singleton=1 AND typeof(version)='integer' AND version>=0
		AND typeof(selected_url)='text' AND instr(selected_url,char(0))=0
		AND typeof(server_url)='text' AND instr(server_url,char(0))=0
		AND typeof(saved_default)='text' AND instr(saved_default,char(0))=0`).Scan(&row.selected, &row.server, &row.base, &row.version)
	return row, err
}

// Preserve both address preferences and their shared concurrency version.
// The ordinary setters advance the version, so only populate a fresh row.
func stageConsoleAddresses(ctx context.Context, source, target *sql.Tx) error {
	if plan, ok := store.SplitTablePlan("agent_console_address"); !ok || plan != store.SplitMovePlatform {
		return tenancy.ErrUnavailable
	}
	row, err := readSplitAddresses(ctx, source)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	result, err := target.ExecContext(ctx, `UPDATE agent_console_address SET selected_url=?,server_url=?,saved_default=?,version=?
 WHERE singleton=1 AND selected_url='' AND server_url='' AND saved_default='' AND version=0`, row.selected, row.server, row.base, row.version)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return tenancy.ErrUnavailable
	}
	return nil
}

// The offline coordinator must bind these values to a single approved action.
type splitStageIntent struct {
	installation, tenant, name, administrator string
}

func (intent splitStageIntent) recordPreparing(ctx context.Context, tx *sql.Tx, journal *audit.Writer) error {
	return journal.AppendTx(audit.WithoutActingTeam(ctx), tx, audit.Event{Actor: "system", Action: "platform.preparing", ObjectType: "instance", ObjectID: intent.installation})
}

// Chain integrity alone does not bind these events to this attempt.
func (intent splitStageIntent) matchesPreparation(ctx context.Context, tx *sql.Tx) bool {
	var matches bool
	err := tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM main.audit_log)=2
		AND EXISTS(SELECT 1 FROM main.audit_log WHERE seq=1 AND actor='system' AND action='platform.preparing'
			AND object_type='instance' AND object_id=? AND outcome='ok')
		AND EXISTS(SELECT 1 FROM main.audit_log WHERE seq=2 AND actor=? AND action='access.prepared'
			AND object_type='tenant' AND object_id=? AND outcome='ok')`, intent.installation, intent.administrator, intent.tenant).Scan(&matches)
	return err == nil && matches
}

// The preparing event must already be committed. A failure may leave the
// registry committed without a key; reconcile the private copy, never replay.
func (intent splitStageIntent) prepareDefault(ctx context.Context, db *store.DB, keys *keystore.Keystore, journal *audit.Writer) error {
	if err := authn.New(db, keys.Clock, journal).PrepareAccountMigration(audit.WithoutActingTeam(ctx), intent.tenant, intent.name, intent.administrator); err != nil {
		return err
	}
	return keys.CreateTenantKey(ctx, db, intent.tenant)
}

// stagePlatform initializes a private, unpublished platform. The caller
// must hold the source offline lock through the entire operation. Returning
// success is not a preparation receipt. Leave partial files for reconciliation.
func stagePlatform(ctx context.Context, source *sql.Tx, path string, keys *keystore.Keystore, intent splitStageIntent, observe func(audit.Head, stagedObservation) error) (err error) {
	defer func() {
		if err != nil {
			err = tenancy.ErrUnavailable
		}
	}()
	if keys == nil || keys.Clock == nil || !strings.HasPrefix(intent.installation, "inst_") || !newTenantID.MatchString(intent.installation) {
		return tenancy.ErrUnavailable
	}
	snapshot := inspectSplitDatabase(ctx, source, path, keys)
	if !snapshot.Verified || snapshot.InstanceID != intent.installation || snapshot.Role != (store.DatabaseRole{Role: "combined"}) {
		return tenancy.ErrUnavailable
	}
	if blockers, err := combinedBlockers(ctx, source, path, keys); err != nil || len(blockers) != 0 || ctx.Err() != nil {
		return tenancy.ErrUnavailable
	}
	if !strings.HasPrefix(intent.tenant, "tenant_") || !newTenantID.MatchString(intent.tenant) || strings.TrimSpace(intent.name) == "" || intent.administrator == "" {
		return tenancy.ErrUnavailable
	}
	if store.CheckSplitAdministrator(ctx, source, intent.installation, intent.administrator) != nil {
		return tenancy.ErrUnavailable
	}
	base := filepath.Dir(path)
	info, err := os.Lstat(base)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || !splitDestinationVacant(base) {
		return tenancy.ErrUnavailable
	}
	stage := filepath.Join(base, splitStageDir)
	if err := os.Mkdir(stage, 0700); err != nil {
		return err
	}
	target := filepath.Join(stage, "platform.db")
	lock, err := instancelock.AcquireOffline(target+".lock", nil)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, lock.Release()) }()
	for _, name := range []string{target, target + ".audit-anchor"} {
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
	}
	db, err := store.Open(ctx, target)
	if err != nil {
		return err
	}
	closed := false
	defer func() {
		if !closed {
			err = errors.Join(err, db.Close())
		}
	}()
	if err := keys.CheckKEK(ctx, db); err != nil {
		return err
	}
	journal := audit.New(db, keys.Clock)
	if err := db.Tx(ctx, func(tx *sql.Tx) error {
		if err := store.SetDatabaseRole(ctx, tx, store.DatabaseRole{Role: "combined"}, store.DatabaseRole{Role: "platform", Preparing: true}); err != nil {
			return err
		}
		if err := store.CreateInstance(ctx, tx, intent.installation, keys.Clock.Now()); err != nil {
			return err
		}
		if err := store.StageSplitAuthority(ctx, source, tx); err != nil {
			return err
		}
		if err := store.StageMigrationUsers(ctx, source, tx); err != nil {
			return err
		}
		if err := store.StageSplitUpdates(ctx, source, tx); err != nil {
			return err
		}
		if err := store.StageSplitAccessPolicy(ctx, source, tx, intent.installation); err != nil {
			return err
		}
		if err := stageConsoleAddresses(ctx, source, tx); err != nil {
			return err
		}
		if err := store.StageServerSettings(ctx, source, tx); err != nil {
			return err
		}
		if err := store.StageConfirmAgain(ctx, source, tx); err != nil {
			return err
		}
		if err := store.StageMigrationDirectory(ctx, source, tx); err != nil {
			return err
		}
		return intent.recordPreparing(ctx, tx, journal)
	}); err != nil {
		return err
	}
	if err := intent.prepareDefault(ctx, db, keys, journal); err != nil {
		return err
	}
	created, err := splitCellEnvelope(ctx, db.SQL(), intent.tenant)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	a := &App{Config: Config{Database: target}, Cell: &tenancy.Cell{DB: db, Keys: keys, Audit: journal}}
	if err := a.writeAnchor(ctx); err != nil {
		return err
	}
	closed = true
	if err := db.Close(); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		for _, dir := range []string{stage, base} {
			f, err := os.Open(dir)
			if err != nil {
				return err
			}
			if err := errors.Join(f.Sync(), f.Close()); err != nil {
				return err
			}
		}
	}
	var platform stagedObservation
	if err := verifyStagedPlatform(ctx, source, target, keys, intent, splitStageChecks{}, &platform); err != nil || platform.envelope != created {
		return tenancy.ErrUnavailable
	}
	combined, err := splitSnapshotHead(ctx, source)
	if err != nil || ctx.Err() != nil {
		return tenancy.ErrUnavailable
	}
	if observe != nil {
		return observe(combined, platform)
	}
	return nil
}

// Only after inspectSplitDatabase verified the chain in this same transaction.
func splitSnapshotHead(ctx context.Context, tx *sql.Tx) (audit.Head, error) {
	var h audit.Head
	err := tx.QueryRowContext(ctx, `SELECT seq,hash,(SELECT count(*) FROM main.audit_log) FROM main.audit_log ORDER BY seq DESC LIMIT 1`).Scan(&h.Seq, &h.Hash, &h.Rows)
	if err != nil || h.Seq < 1 || int64(h.Rows) != h.Seq {
		return audit.Head{}, tenancy.ErrUnavailable
	}
	return h, nil
}

type stagedObservation struct {
	head     audit.Head
	envelope [sha256.Size]byte
}

// Commit only to the encrypted envelope, never to plaintext key material.
func splitCellEnvelope(ctx context.Context, q store.Querier, tenant string) ([sha256.Size]byte, error) {
	var invalid [sha256.Size]byte
	var one bool
	if q.QueryRowContext(ctx, `SELECT count(*)=1 AND count(*) FILTER (WHERE tenant_id=? AND version=1 AND state='active' AND recovery_ms IS NULL)=1 FROM main.tenant_keys`, tenant).Scan(&one) != nil || !one {
		return invalid, tenancy.ErrUnavailable
	}
	sealed, err := store.GetSealedTenantKey(ctx, q, tenant, 1)
	if err != nil || sealed.KeyVersion == 0 || len(sealed.WrappedDEK) == 0 || len(sealed.Ciphertext) == 0 {
		return invalid, tenancy.ErrUnavailable
	}
	body, err := json.Marshal(sealed)
	if err != nil {
		return invalid, tenancy.ErrUnavailable
	}
	return sha256.Sum256(body), nil
}

// Only for offline readback with independently supplied expectations. The
// normal staging and recovery paths never infer a provider from the copy.
type splitSAMLExpectation struct {
	settings store.SignInSettings
	accounts []store.SplitSAMLAccount
	config   Config
	acs      string
}

// The caller holds both offline locks and supplies the expected projection.
type splitStageChecks struct {
	saml *splitSAMLExpectation
	flip *splitrecovery.FlipWitness
}

// This is a readback check, never authority to adopt a previous attempt.
func verifyStagedPlatform(ctx context.Context, source *sql.Tx, target string, keys *keystore.Keystore, intent splitStageIntent, checks splitStageChecks, result *stagedObservation) (err error) {
	if source == nil {
		return tenancy.ErrUnavailable
	}
	want, err := readSplitAddresses(ctx, source)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	for _, file := range []string{target, target + ".audit-anchor"} {
		if st, e := os.Lstat(file); e != nil || !st.Mode().IsRegular() {
			return tenancy.ErrUnavailable
		}
	}
	db, err := store.OpenReadOnly(ctx, target)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	var observed stagedObservation
	defer func() {
		if db.Close() != nil {
			err = tenancy.ErrUnavailable
		}
		if err == nil && result != nil {
			*result = observed
		}
	}()
	if err := db.Tx(ctx, func(tx *sql.Tx) error {
		snap := inspectSplitDatabase(ctx, tx, target, keys)
		if !snap.Verified || snap.InstanceID != intent.installation || snap.Role != (store.DatabaseRole{Role: "platform", Preparing: true}) {
			return tenancy.ErrUnavailable
		}
		got, err := readSplitAddresses(ctx, tx)
		if err != nil || got != want {
			return tenancy.ErrUnavailable
		}
		rows, err := store.ListTenants(ctx, tx)
		if err != nil || len(rows) != 1 {
			return tenancy.ErrUnavailable
		}
		t := rows[0]
		if t.ID != intent.tenant || t.Name != intent.name || !t.Default || t.Generation != 1 || t.State != "active" || t.SchemaVersion != snap.SchemaVersion {
			return tenancy.ErrUnavailable
		}
		if !intent.matchesPreparation(ctx, tx) {
			return tenancy.ErrUnavailable
		}
		if err := store.CheckStagedSplitAuthority(ctx, source, tx); err != nil {
			return tenancy.ErrUnavailable
		}
		if err := store.CheckStagedSplitUpdates(ctx, source, tx); err != nil {
			return tenancy.ErrUnavailable
		}
		if err := store.CheckStagedSplitAccessPolicy(ctx, source, tx, intent.installation); err != nil {
			return tenancy.ErrUnavailable
		}
		if saml := checks.saml; saml == nil {
			if store.CheckMigrationDirectory(ctx, source, tx) != nil || !validMigrationCredential(ctx, source, keys) {
				return tenancy.ErrUnavailable
			}
			if err := store.CheckSplitAccess(ctx, source, tx, intent.tenant, intent.administrator); err != nil {
				return err
			}
		} else {
			cfg := saml.config
			base, err := notify.PublicURL(cfg.PublicURL)
			if err != nil || signInRedirect(effectiveConsoleURL(cfg, base, got.server, got.base), cfg) != saml.acs ||
				authn.ValidateSplitSAMLSettings(saml.settings, saml.acs, keys.Clock) != nil {
				return tenancy.ErrUnavailable
			}
			if err := store.CheckSplitSAMLAccess(ctx, source, tx, intent.installation, authn.SourceDirectory, saml.settings, saml.accounts, intent.tenant, intent.administrator); err != nil {
				return err
			}
		}
		observed.envelope, err = splitCellEnvelope(ctx, tx, intent.tenant)
		if err != nil {
			return err
		}
		ring, err := keys.LoadPreparedTenantVault(ctx, tx, intent.tenant, observed.envelope)
		if err != nil {
			return tenancy.ErrUnavailable
		}
		ring.Zero()
		observed.head, err = splitSnapshotHead(ctx, tx)
		if err != nil {
			return err
		}
		if w := checks.flip; w != nil {
			p := w.Ref.Prepared
			if observed.head != p.PlatformHead || observed.envelope != p.CellEnvelopeSHA256 ||
				snap.SchemaVersion != w.Ref.Plan.SchemaVersion || audit.CheckSnapshot(ctx, tx, observed.head.Seq, observed.head.Hash) != nil {
				return tenancy.ErrUnavailable
			}
			mac, err := splitrecovery.PlatformInventoryMAC(ctx, tx, keys.Vault, p)
			if err != nil || !hmac.Equal(mac[:], w.PlatformInventoryMAC[:]) {
				return tenancy.ErrUnavailable
			}
		}
		return ctx.Err()
	}); err != nil {
		return tenancy.ErrUnavailable
	}
	return verifySplitPlatformPairs(ctx, db, keys)
}

func verifySplitPlatformPairs(ctx context.Context, db *store.DB, keys *keystore.Keystore) error {
	// Equality of sealed rows cannot prove either key matches its certificate.
	// Use only loaders, never the startup paths that can issue replacements.
	ca := &internalca.Authority{DB: db, Keys: keys, Clock: keys.Clock}
	if _, err := ca.Load(ctx); err != nil {
		return tenancy.ErrUnavailable
	}
	console, err := store.GetConsoleCertificate(ctx, db.SQL())
	if err != nil {
		return tenancy.ErrUnavailable
	}
	app := &App{Platform: &tenancy.Platform{DB: db, Keys: keys}}
	if _, err := app.loadConsoleKey(ctx, console); err != nil {
		return tenancy.ErrUnavailable
	}
	return ctx.Err()
}
