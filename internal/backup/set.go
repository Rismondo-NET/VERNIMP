package backup

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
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
}

const platformTarget = "platform"
const incompleteCondition = "backup_set_incomplete"

var setIDPattern = regexp.MustCompile(`^set_[a-f0-9]{24}$`)
var errIncomplete = errors.New("backup set is incomplete")

// Bind the roster to the output root, file generation and wrapped inventory.
// A retry must not silently switch destination or certify a newer platform
// without the keys used by a previously published member. No paths in the DB.
func (s *backupSet) inventory(ctx context.Context, q store.Querier) ([]string, string, error) {
	role, err := store.GetDatabaseRole(ctx, q)
	if err != nil || role != (store.DatabaseRole{Role: platformTarget}) {
		return nil, "", store.ErrConflict
	}
	id, _, err := store.GetInstance(ctx, q)
	if err != nil || id != s.instance {
		return nil, "", store.ErrConflict
	}
	root, err := filepath.Abs(s.opt.Out)
	if err != nil {
		return nil, "", err
	}
	rows, err := q.QueryContext(ctx, `SELECT t.id,t.generation,coalesce(k.version,0),coalesce(k.state,''),coalesce(k.wrapping_version,0),k.wrapped_dek,k.ciphertext
 FROM tenants t LEFT JOIN tenant_keys k ON t.id=k.tenant_id WHERE t.state<>'deleted' ORDER BY t.id,k.version`)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	targets := []string{platformTarget}
	parts := []any{id, root, s.opt.ServerVersion, s.installation.CurrentVersion()}
	for rows.Next() {
		var target, state string
		var gen, version, wrapping int
		var dek, box []byte
		if err := rows.Scan(&target, &gen, &version, &state, &wrapping, &dek, &box); err != nil {
			return nil, "", err
		}
		if targets[len(targets)-1] != target {
			targets = append(targets, target)
		}
		parts = append(parts, target, gen, version, state, wrapping, digest(dek), digest(box))
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	raw, err := json.Marshal(parts)
	return targets, digest(raw), err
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
	switch len(pending) {
	case 0:
		s.id = store.NewID("set")
		now := s.opt.Clock.Now()
		if err := store.CreateBackupSet(ctx, tx, s.id, targets, now); err != nil {
			return err
		}
		return store.BackupIntent(ctx, tx, s.id, "plan", s.instance, plan, now)
	case 1:
		s.id = pending[0].ID
		want, err := store.LastBackupIntent(ctx, tx, s.id, "plan", s.instance)
		if err != nil || !setIDPattern.MatchString(s.id) || want != plan {
			return store.ErrConflict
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
			return store.ErrConflict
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
	s.instance, _, err = store.GetInstance(ctx, s.platform.SQL())
	if err != nil {
		return err
	}
	if err = s.platform.Tx(ctx, func(tx *sql.Tx) error { return s.begin(ctx, tx) }); err != nil {
		return err
	}
	s.opt.Progress.say("Backup roster recorded.")
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = os.MkdirAll(s.opt.Out, 0700); err != nil {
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
			a, err := s.prepared(ctx, m.Target)
			if err != nil || a.Record.Name != m.Archive || a.SHA256 != m.SHA256 {
				return errArchive
			}
			if m.Target == platformTarget {
				s.record = a.Record
			}
			if _, err := memberFile(ctx, s.opt.Out, m); err != nil {
				return err
			}
		case "pending":
			done, err := s.recover(ctx, m)
			if err != nil {
				return err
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
		return err
	}
	s.opt.Progress.say("Backup set manifest verified.")
	var alerts error
	for _, m := range members {
		if m.Target == platformTarget || (!manifest.Complete && m.State != "failed") {
			continue
		}
		c, err := s.cell(ctx, m.Target)
		if err != nil {
			alerts = errors.Join(alerts, err)
			continue
		}
		alerts = errors.Join(alerts, c.db.Tx(ctx, func(tx *sql.Tx) error {
			if manifest.Complete {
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
	err = s.platform.Tx(ctx, func(tx *sql.Tx) error {
		if err := store.FinishBackupSet(ctx, tx, s.id, s.opt.Clock.Now()); err != nil {
			return err
		}
		aud := audit.New(s.platform, s.opt.Clock)
		if manifest.Complete {
			return aud.CloseAlert(ctx, tx, "system", backupID, incompleteCondition)
		}
		return aud.RaiseAlert(ctx, tx, "system", backupID, incompleteCondition, "The backup set is incomplete. Check the failed databases and run another backup.")
	})
	if err != nil {
		return errors.Join(err, alerts)
	}
	if !manifest.Complete {
		alerts = errors.Join(alerts, errIncomplete)
	}
	return errors.Join(alerts, s.prune(ctx))
}

func (s *backupSet) cell(ctx context.Context, target string) (setCell, error) {
	c := s.opt.cells[target]
	if c.db == nil || c.aud == nil || c.db == s.platform {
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
	return db.Tx(ctx, func(tx *sql.Tx) error { return store.CheckCellSecrets(ctx, tx, v) })
}

func (s *backupSet) backup(ctx context.Context, target string) error {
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
