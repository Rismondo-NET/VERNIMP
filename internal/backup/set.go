package backup

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// The composition root must pin these bindings and exclude offline maintenance
// (rotation, generation switches, deletion) until the backup returns. Never
// infer a cell path from a registry ID. The registry currently only wires combined.
type setCell struct {
	db         *store.DB
	aud        *audit.Writer
	generation int
}

type backupSet struct {
	opt                CreateOptions
	platform           *store.DB
	installation       *vault.Vault
	instance, id, plan string
	record             Record
	update             *UpdateSetOptions    // nil for ordinary backups
	service            *InstallationOptions // only for a set of the running service
	alreadyComplete    bool
}

const platformTarget = "platform"
const incompleteCondition = "backup_set_incomplete"
const abandonedCondition = "backup_set_abandoned"

var errAbandoned = errors.New("the interrupted backup set was abandoned; the next backup will start a new set")
var errSetRetention = errors.New("backup set retention failed")

// Store separate fingerprints so a changed plan has an actionable cause,
// without putting a directory, server string or wrapped key in the journal.
type setPlan struct {
	Instance, Destination, Server, Roster, Generations, Keys string
	KeyVersion                                               uint32
	Update                                                   string `json:",omitempty"`
}

func planChange(old, next string) string {
	var a, b setPlan
	if json.Unmarshal([]byte(old), &a) != nil || json.Unmarshal([]byte(next), &b) != nil || a.Instance != b.Instance {
		return "the original plan could not be verified"
	}
	switch {
	case a.Destination != b.Destination:
		return "the output folder changed"
	case a.Server != b.Server:
		return "the server version changed"
	case a.KeyVersion != b.KeyVersion:
		return "the installation key version changed"
	case a.Roster != b.Roster:
		return "the tenant roster changed"
	case a.Generations != b.Generations:
		return "a tenant generation changed"
	case a.Keys != b.Keys:
		return "the tenant key inventory changed"
	default:
		return "the original plan could not be verified"
	}
}

// A separate namespace keeps update archives out of ordinary retention even
// if the same directory is later used for a scheduled backup.
const updateSetPrefix = "set_update_"

var setIDPattern = regexp.MustCompile(`^set_([a-f0-9]{24}|update_[a-f0-9]{64})$`)
var errIncomplete = errors.New("backup set is incomplete")

// Bind the roster to the output root, file generation and wrapped inventory.
// A retry must not silently switch destination or certify a newer platform
// without the keys used by a previously published member. No paths in the DB.
func (s *backupSet) inventory(ctx context.Context, q store.Querier) ([]string, string, error) {
	root, err := filepath.Abs(s.opt.Out)
	if err != nil {
		return nil, "", err
	}
	var binding string
	if s.update != nil {
		binding, err = s.update.binding(ctx, q)
		if err != nil {
			return nil, "", err
		}
	}
	return s.inventoryPlan(ctx, q, digest([]byte(root)), binding)
}

func (s *backupSet) inventoryPlan(ctx context.Context, q store.Querier, destination, binding string) ([]string, string, error) {
	role, err := store.GetDatabaseRole(ctx, q)
	if err != nil || role != (store.DatabaseRole{Role: platformTarget}) {
		return nil, "", store.ErrConflict
	}
	id, _, err := store.GetInstance(ctx, q)
	if err != nil || id != s.instance {
		return nil, "", store.ErrConflict
	}
	rows, err := q.QueryContext(ctx, `SELECT t.id,t.generation,coalesce(k.version,0),coalesce(k.state,''),coalesce(k.wrapping_version,0),k.wrapped_dek,k.ciphertext
 FROM tenants t LEFT JOIN tenant_keys k ON t.id=k.tenant_id WHERE t.state<>'deleted' ORDER BY t.id,k.version`)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	targets := []string{platformTarget}
	var generations []int
	var keys []any
	for rows.Next() {
		var target, state string
		var gen, version, wrapping int
		var dek, box []byte
		if err := rows.Scan(&target, &gen, &version, &state, &wrapping, &dek, &box); err != nil {
			return nil, "", err
		}
		if targets[len(targets)-1] != target {
			targets = append(targets, target)
			generations = append(generations, gen)
		}
		keys = append(keys, target, version, state, wrapping, digest(dek), digest(box))
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	roster, err := json.Marshal(targets)
	if err != nil {
		return nil, "", err
	}
	gens, err := json.Marshal(generations)
	if err != nil {
		return nil, "", err
	}
	inventory, err := json.Marshal(keys)
	if err != nil {
		return nil, "", err
	}
	plan := setPlan{Instance: id, Destination: destination, Server: digest([]byte(s.opt.ServerVersion)), Update: binding,
		KeyVersion: s.installation.CurrentVersion(), Roster: digest(roster), Generations: digest(gens), Keys: digest(inventory)}
	raw, err := json.Marshal(plan)
	return targets, string(raw), err
}

func (s *backupSet) begin(ctx context.Context, tx *sql.Tx) error {
	targets, plan, err := s.inventory(ctx, tx)
	if err != nil {
		return err
	}
	s.plan = plan
	pending, err := store.PendingBackupSets(ctx, tx)
	if err != nil {
		return err
	}
	if s.update != nil {
		// A lost reply after the terminal commit must recover the same set,
		// not take another snapshot of a possibly changed installation.
		s.id = updateSetPrefix + digest([]byte(s.update.RequestID))
		if len(pending) == 0 {
			prior, err := store.GetBackupSet(ctx, tx, s.id)
			if err == nil {
				if prior.State != "complete" {
					return errIncomplete
				}
				s.alreadyComplete = true
				pending = []store.BackupSet{prior}
			} else if !errors.Is(err, store.ErrNotFound) {
				return err
			}
		}
	}
	switch len(pending) {
	case 0:
		if s.update == nil {
			s.id = store.NewID("set")
		}
		now := s.opt.Clock.Now()
		if err := store.CreateBackupSet(ctx, tx, s.id, targets, now); err != nil {
			return err
		}
		return store.BackupIntent(ctx, tx, s.id, "plan", s.instance, plan, now)
	case 1:
		// Neither class may adopt or abandon the other's pending run.
		if s.update != nil && pending[0].ID != s.id || s.update == nil && strings.HasPrefix(pending[0].ID, updateSetPrefix) {
			return store.ErrConflict
		}
		s.id = pending[0].ID
		want, err := store.LastBackupIntent(ctx, tx, s.id, "plan", s.instance)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if !setIDPattern.MatchString(s.id) {
			return store.ErrConflict
		}
		if want != plan {
			return parkReason(planChange(want, plan))
		}
		members, err := store.ListBackupSetMembers(ctx, tx, s.id)
		if err != nil {
			return err
		}
		expected := map[string]bool{}
		for _, target := range targets {
			expected[target] = true
		}
		for _, m := range members {
			delete(expected, m.Target)
		}
		if len(expected) != 0 || len(members) != len(targets) {
			return parkReason("the recorded roster does not match the plan")
		}
		return nil
	default:
		return store.ErrConflict
	}
}

func (s *backupSet) run(ctx context.Context) error {
	lock, err := instancelock.AcquireOffline(s.platform.Path()+".backup-set.lock", nil)
	if err != nil {
		return err
	}
	defer lock.Release()
	err = s.execute(ctx)
	var reason parkReason
	if !errors.As(err, &reason) {
		return err
	}
	// Keep the set lock through the terminal transaction. A failed alert or
	// audit rolls the transition back so the next invocation can retry it.
	if parkErr := s.platform.Tx(ctx, func(tx *sql.Tx) error {
		if err := store.AbandonBackupSet(ctx, tx, s.id, reason.Error(), s.opt.Clock.Now()); err != nil {
			return err
		}
		aud := s.writer(s.platform)
		if err := aud.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "backup.set_abandoned", ObjectType: "system", ObjectID: backupID,
			Detail: map[string]any{"setId": s.id, "reason": reason.Error()}}); err != nil {
			return err
		}
		return aud.RaiseAlert(ctx, tx, "system", backupID, abandonedCondition, "An interrupted backup was abandoned because "+reason.Error()+". The next backup will start a new set.")
	}); parkErr != nil {
		return parkErr
	}
	return errors.Join(errAbandoned, err)
}

// Only fixed, safe reasons can be journaled. Transient I/O, database errors
// and cancellation keep the original set pending for reconciliation.
type parkReason string

func (r parkReason) Error() string { return string(r) }

func evidenceError(err error) error {
	var missing missingSetKey
	switch {
	case errors.As(err, &missing):
		return errors.Join(parkReason(missing.Error()), err)
	case errors.Is(err, errArchive), errors.Is(err, store.ErrNotFound):
		return errors.Join(parkReason("the publication evidence could not be verified"), err)
	}
	return err
}

func (s *backupSet) checkedRecord(ctx context.Context, m store.BackupSetMember) (Record, error) {
	a, err := s.prepared(ctx, m.Target)
	if err != nil {
		return Record{}, err
	}
	if a.Record.Name != m.Archive || a.SHA256 != m.SHA256 {
		return Record{}, errArchive
	}
	if m.Target != platformTarget {
		h, err := audit.TenantHead(ctx, s.platform.SQL(), m.Target, s.id)
		if err != nil {
			return Record{}, err
		}
		if h != a.Record.ChainHead {
			return Record{}, errArchive
		}
	}
	return a.Record, nil
}

func (s *backupSet) confirmed(ctx context.Context, m store.BackupSetMember) error {
	record, err := s.checkedRecord(ctx, m)
	if err != nil {
		return evidenceError(err)
	}
	if m.Target == platformTarget {
		s.record = record
	}
	_, err = memberFile(ctx, s.opt.Out, m)
	if errors.Is(err, os.ErrNotExist) {
		return errors.Join(parkReason("a confirmed archive is missing"), err)
	}
	return evidenceError(err)
}

func verifyPlatformChain(ctx context.Context, db *store.DB, clk clock.Clock) error {
	anchor, err := readAnchor(db.Path() + ".audit-anchor")
	if err != nil {
		return audit.ErrChainBroken
	}
	if _, err := audit.New(db, clk).Head(ctx); err != nil {
		return err
	}
	return validateAnchor(ctx, db, anchor)
}

func (s *backupSet) execute(ctx context.Context) error {
	// Nothing converts a running tenant service. Its set checks the register in
	// every snapshot, where a finished conversion can be told from an open one.
	if s.service == nil {
		if err := checkRestoreRegister(ctx, s.platform); err != nil {
			return err
		}
		for _, cell := range s.opt.cells {
			if cell.db == nil || checkRestoreRegister(ctx, cell.db) != nil {
				return store.ErrConflict
			}
		}
	}
	if err := verifyPlatformChain(ctx, s.platform, s.opt.Clock); err != nil {
		return err
	}
	var err error
	s.instance, _, err = store.GetInstance(ctx, s.platform.SQL())
	if err != nil {
		return err
	}
	if err = s.platform.Tx(ctx, func(tx *sql.Tx) error { return s.begin(ctx, tx) }); err != nil || s.alreadyComplete {
		return err
	}
	s.opt.Progress.say("Backup roster recorded.")
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = os.MkdirAll(s.opt.Out, 0700); err != nil {
		return err
	}
	if err = s.writeStart(ctx); err != nil {
		return err
	}
	members, err := store.ListBackupSetMembers(ctx, s.platform.SQL(), s.id)
	if err != nil {
		return err
	}
	// Read back all prior outcomes before creating another archive. Platform
	// last so its copy contains the tenant results (but not its own result).
	var todo []string
	var platformPending bool
	for _, m := range members {
		switch m.State {
		case "success":
			if err := s.confirmed(ctx, m); err != nil {
				return err
			}
		case "pending":
			done, err := s.recover(ctx, m)
			if err != nil {
				return evidenceError(err)
			}
			if !done {
				if m.Target == platformTarget {
					platformPending = true
				} else {
					todo = append(todo, m.Target)
				}
			}
		}
	}
	if platformPending {
		todo = append(todo, platformTarget)
	}
	var unresolved error
	for _, target := range todo {
		if target == platformTarget && unresolved != nil {
			// A resumed platform snapshot must include every successful checkpoint.
			return unresolved
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := s.backup(ctx, target); err != nil {
			// Unknown publication or result commit. Keep it pending, but
			// still give the remaining sources their backup opportunity.
			unresolved = errors.Join(unresolved, err)
			continue
		}
		s.opt.Progress.say("Backup member recorded.")
	}
	if unresolved != nil {
		return unresolved
	}
	members, err = store.ListBackupSetMembers(ctx, s.platform.SQL(), s.id)
	if err != nil {
		return err
	}
	s.opt.Progress.say("Backup members recorded.")
	if err := ctx.Err(); err != nil {
		return err
	}
	manifest, err := s.publishManifest(ctx, members)
	if err != nil {
		return evidenceError(err)
	}
	s.opt.Progress.say("Backup set manifest verified.")
	if s.update != nil {
		// A rollback snapshot neither heals ordinary backup alerts nor runs
		// retention, even for the successful members of an incomplete set.
		err := s.platform.Tx(ctx, func(tx *sql.Tx) error {
			_, current, err := s.inventory(ctx, tx)
			if err != nil {
				return err
			}
			if current != s.plan {
				return store.ErrConflict
			}
			return store.FinishBackupSet(ctx, tx, s.id, s.opt.Clock.Now())
		})
		if !manifest.Complete {
			return errors.Join(errIncomplete, err)
		}
		return err
	}
	var alerts error
	for _, m := range members {
		if m.Target == platformTarget || s.closed(m.Target) {
			continue
		}
		c, err := s.cell(ctx, m.Target)
		if err != nil {
			alerts = errors.Join(alerts, err)
			continue
		}
		alerts = errors.Join(alerts, c.db.Tx(ctx, func(tx *sql.Tx) error {
			if m.State == "success" {
				return c.aud.CloseAlert(ctx, tx, "system", backupID, incompleteCondition)
			}
			// The platform commit can fail after the cell commit. Count a set once.
			_, err := store.LastBackupIntent(ctx, tx, s.id, "alert", "backup")
			if !errors.Is(err, store.ErrNotFound) {
				return err
			}
			if err := store.BackupIntent(ctx, tx, s.id, "alert", "backup", "", s.opt.Clock.Now()); err != nil {
				return err
			}
			return c.aud.RaiseAlert(ctx, tx, "system", backupID, incompleteCondition, "This database was not backed up. Check its backup files and available space, then run a complete backup.")
		}))
	}
	incomplete := "The backup set is incomplete. Check the failed databases and run another backup."
	if missing, err := s.failed(ctx); err != nil {
		return err
	} else if s.service != nil {
		incomplete = notBackedUp(missing)
	}
	err = s.platform.Tx(ctx, func(tx *sql.Tx) error {
		if err := store.FinishBackupSet(ctx, tx, s.id, s.opt.Clock.Now()); err != nil {
			return err
		}
		aud := s.writer(s.platform)
		if manifest.Complete {
			if err := aud.CloseAlert(ctx, tx, "system", backupID, abandonedCondition); err != nil {
				return err
			}
			return aud.CloseAlert(ctx, tx, "system", backupID, incompleteCondition)
		}
		return aud.RaiseAlert(ctx, tx, "system", backupID, incompleteCondition, incomplete)
	})
	if err != nil {
		return errors.Join(err, alerts)
	}
	if !manifest.Complete {
		alerts = errors.Join(alerts, errIncomplete)
	}
	if err := s.prune(ctx); err != nil {
		if alerts == nil {
			return errors.Join(errSetRetention, err)
		}
		return errors.Join(alerts, err)
	}
	return alerts
}

func (s *backupSet) cell(ctx context.Context, target string) (setCell, error) {
	c := s.opt.cells[target]
	if c.db == nil || c.aud == nil && s.service == nil || c.db == s.platform {
		return setCell{}, store.ErrConflict
	}
	tenant, err := store.GetTenant(ctx, s.platform.SQL(), target)
	if err != nil || tenant.State == "deleted" || tenant.Generation != c.generation {
		return setCell{}, store.ErrConflict
	}
	role, err := store.GetDatabaseRole(ctx, c.db.SQL())
	if err != nil || role != (store.DatabaseRole{Role: "tenant", TenantID: target, PlatformInstanceID: s.instance}) {
		return setCell{}, store.ErrConflict
	}
	return c, nil
}

func (s *backupSet) source(ctx context.Context, target string) (*store.DB, *vault.Vault, error) {
	if target == platformTarget {
		return s.platform, s.installation, nil
	}
	c, err := s.cell(ctx, target)
	if err != nil {
		return nil, nil, err
	}
	v, err := (&keystore.Keystore{Vault: s.installation, Clock: s.opt.Clock}).LoadTenantVault(ctx, s.platform, target)
	if err != nil {
		return nil, nil, err
	}
	return c.db, v, nil
}

type publication struct {
	set      *backupSet
	target   string
	prepared bool
}

func (p *publication) checkSnapshot(ctx context.Context, db *store.DB, m Manifest, v *vault.Vault) error {
	if p == nil {
		if m.SchemaVersion < 95 {
			return nil
		}
		role, err := store.GetDatabaseRole(ctx, db.SQL())
		if err != nil || role != (store.DatabaseRole{Role: "combined"}) {
			return store.ErrConflict
		}
		return nil
	}
	if p.target == platformTarget {
		_, plan, err := p.set.inventory(ctx, db.SQL())
		if err != nil || plan != p.set.plan {
			return store.ErrConflict
		}
		return nil
	}
	role, err := store.GetDatabaseRole(ctx, db.SQL())
	if err != nil || role != (store.DatabaseRole{Role: "tenant", TenantID: p.target, PlatformInstanceID: p.set.instance}) || m.InstanceID == p.set.instance {
		return store.ErrConflict
	}
	if err := audit.CheckTenantHead(ctx, p.set.platform.SQL(), p.target, db.SQL()); err != nil {
		return err
	}
	return db.Tx(ctx, func(tx *sql.Tx) error { return store.CheckCellSecrets(ctx, tx, v) })
}

func (s *backupSet) backup(ctx context.Context, target string) error {
	if s.service != nil && slices.Contains(s.service.Omitted, target) {
		return s.platform.Tx(ctx, func(tx *sql.Tx) error {
			return store.OmitBackupMember(ctx, tx, s.id, target, s.opt.Clock.Now())
		})
	}
	m := store.BackupSetMember{SetID: s.id, Target: target, State: "failed"}
	db, v, err := s.source(ctx, target)
	if err == nil {
		if v != s.installation {
			defer v.Zero()
		}
		opt := s.opt
		opt.Database = db.Path()
		opt.Keep = 0
		opt.Out = memberDir(opt.Out, target)
		p := publication{set: s, target: target}
		var r Record
		if err = ensureDir(opt.Out); err == nil {
			r, err = createArchive(ctx, opt, db, v, &p)
			if target == platformTarget {
				s.record = r
			}
		}
		if err == nil || p.prepared {
			// An error after the intent is not proof that the link failed.
			done, readErr := s.recover(ctx, m)
			if readErr != nil || done {
				return readErr
			}
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	m.Finished = s.opt.Clock.Now()
	return store.FinishBackupMember(ctx, s.platform.SQL(), m)
}
