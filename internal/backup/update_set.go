package backup

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"regexp"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Update archives must not advance the ordinary backup freshness check.
const updateArchiveAction = "update.backup_created"

var updateRequest = regexp.MustCompile(`^update_[a-z0-9]{1,64}$`)

// UpdateCell pins the file identity and generation discovered under the
// caller's offline locks. No tenant key files are needed.
type UpdateCell struct {
	DB         *store.DB
	InstanceID string
	Generation int
}

// UpdateSetOptions borrows all database handles and the installation vault.
// The transaction owner supplies the original version, installation identity
// and request ID, and holds exclusive maintenance and file locks throughout
// creation and reconciliation. Out is its trusted private transaction folder.
type UpdateSetOptions struct {
	RequestID, InstanceID, ServerVersion, Out string
	Platform                                  *store.DB
	Installation                              *vault.Vault
	Cells                                     map[string]UpdateCell // tenant ID -> current generation, including suspended
	Clock                                     clock.Clock
	Progress                                  Step
}

// UpdateSet describes a checked, complete set, not an updater receipt or
// proof of restore. Member archive names and directories are relative to Out.
type UpdateSet struct {
	ID, ManifestSHA256 string
	Members            []UpdateSetMember
	// Preserve the original authenticated journal entry verbatim. It was
	// written after the platform snapshot, so it cannot be recovered from it.
	PlatformPublication string
}

type UpdateSetMember struct {
	Target, InstanceID, Directory, SHA256 string
	Generation                            int // zero for the platform
	Record                                Record
}

// CreateUpdateSet reuses the set journal and authenticated publication path.
// Retry only under the same uninterrupted maintenance hold, with identical
// inputs. A terminal set is read back, never re-created. No result on error.
func CreateUpdateSet(ctx context.Context, opt UpdateSetOptions) (UpdateSet, error) {
	opt.Cells = maps.Clone(opt.Cells)
	result, err := opt.create(ctx)
	if err != nil {
		return UpdateSet{}, wrap("backup_file_failed", "the offline update backup set could not be completed or verified", err)
	}
	return result, nil
}

func (opt *UpdateSetOptions) create(ctx context.Context) (UpdateSet, error) {
	if opt.Platform == nil || opt.Platform.SQL() == nil || opt.Platform.Path() == "" || opt.Installation == nil ||
		opt.Clock == nil || !updateRequest.MatchString(opt.RequestID) ||
		!instancePattern.MatchString(opt.InstanceID) || opt.ServerVersion == "" || !filepath.IsAbs(opt.Out) ||
		filepath.Clean(opt.Out) != opt.Out || len(opt.Cells) == 0 {
		return UpdateSet{}, store.ErrConflict
	}
	if err := ctx.Err(); err != nil {
		return UpdateSet{}, err
	}
	st, err := os.Lstat(opt.Out)
	if err != nil || !st.IsDir() {
		return UpdateSet{}, store.ErrConflict
	}
	lock, err := instancelock.AcquireOffline(opt.Platform.Path()+".backup-set.lock", nil)
	if err != nil {
		return UpdateSet{}, err
	}
	// Unlike scheduled backup, do not park a pending set on an ambiguous
	// result. Leave its evidence intact for the offline transaction owner.
	result, err := opt.locked(ctx)
	return result, errors.Join(err, lock.Release())
}

func (opt *UpdateSetOptions) locked(ctx context.Context) (UpdateSet, error) {
	ok, err := (&keystore.Keystore{Vault: opt.Installation}).ProveKEK(ctx, opt.Platform.SQL())
	if err != nil || !ok {
		return UpdateSet{}, store.ErrConflict
	}
	cells := make(map[string]setCell, len(opt.Cells))
	for id, c := range opt.Cells {
		if c.DB == nil || c.DB.SQL() == nil || c.DB.Path() == "" || c.DB == opt.Platform {
			return UpdateSet{}, store.ErrConflict
		}
		cells[id] = setCell{db: c.DB, aud: audit.New(c.DB, opt.Clock), generation: c.Generation}
	}
	s := backupSet{platform: opt.Platform, installation: opt.Installation, update: opt,
		opt: CreateOptions{Out: opt.Out, ServerVersion: opt.ServerVersion, Clock: opt.Clock,
			Actor: "system:update", Progress: opt.Progress, cells: cells}}
	if err := s.execute(ctx); err != nil {
		return UpdateSet{}, err
	}
	return s.updateResult(ctx)
}

// Bind the request and exact offline inventory into the plan covered by each
// publication MAC. Recheck against the platform snapshot as well as the live
// registry. The registry's generation is not a substitute for the pinned one.
func (opt *UpdateSetOptions) binding(ctx context.Context, platform store.Querier) (string, error) {
	version, err := store.LatestSchemaVersion()
	if err != nil {
		return "", err
	}
	for id, c := range opt.Cells {
		if c.DB == nil || c.DB == opt.Platform {
			return "", store.ErrConflict
		}
		role := store.DatabaseRole{Role: "tenant", TenantID: id, PlatformInstanceID: opt.InstanceID}
		if err := updateSource(ctx, c.DB.SQL(), c.InstanceID, role, version); err != nil {
			return "", err
		}
	}
	return updateBinding(ctx, platform, opt.InstanceID, opt.RequestID, version, opt.Cells)
}

// Match the pinned identities against the complete register. The offline
// verifier supplies metadata only and proves each cell in its own snapshot.
func updateBinding(ctx context.Context, platform store.Querier, instance, request string, version int, cells map[string]UpdateCell) (string, error) {
	if err := updateSource(ctx, platform, instance, store.DatabaseRole{Role: platformTarget}, version); err != nil {
		return "", err
	}
	rows, err := store.ListTenants(ctx, platform)
	if err != nil {
		return "", err
	}
	seen := map[string]bool{instance: true}
	defaultFound := false
	var identities []any
	for _, row := range rows {
		if row.State == "deleted" {
			continue
		}
		c, ok := cells[row.ID]
		if !ok || row.ID == "" || row.ID == platformTarget || c.Generation != row.Generation || c.Generation < 1 ||
			!instancePattern.MatchString(c.InstanceID) || seen[c.InstanceID] || row.SchemaVersion != version ||
			(row.State != "active" && row.State != "suspended" && row.State != "deleting") || (row.Default && defaultFound) {
			return "", store.ErrConflict
		}
		seen[c.InstanceID] = true
		defaultFound = defaultFound || row.Default
		identities = append(identities, row.ID, row.Default, row.State, c.InstanceID, c.Generation, row.SchemaVersion)
	}
	if !defaultFound || len(seen) != len(cells)+1 {
		return "", store.ErrConflict
	}
	raw, err := json.Marshal([]any{request, identities})
	return digest(raw), err
}

func updateSource(ctx context.Context, q store.Querier, id string, want store.DatabaseRole, version int) error {
	role, err := store.GetDatabaseRole(ctx, q)
	if err != nil || role != want {
		return store.ErrConflict
	}
	instance, _, err := store.GetInstance(ctx, q)
	if err != nil || instance != id {
		return store.ErrConflict
	}
	if held, err := Quarantined(ctx, q); err != nil || held {
		return store.ErrConflict
	}
	// Check the version at every inventory boundary. The archive path
	// verifies the full schema and migration history of each snapshot.
	actual, err := store.SchemaVersion(ctx, q)
	if err != nil || actual != version {
		return store.ErrConflict
	}
	return nil
}

// Read the committed result under the set lock, including on a lost reply.
// Never reconstruct a missing manifest from a terminal database row.
func (s *backupSet) updateResult(ctx context.Context) (UpdateSet, error) {
	q := s.platform.SQL()
	set, err := store.GetBackupSet(ctx, q, s.id)
	if err != nil || set.State != "complete" {
		return UpdateSet{}, errIncomplete
	}
	members, err := store.ListBackupSetMembers(ctx, q, s.id)
	if err != nil || len(members) != len(s.update.Cells)+1 {
		return UpdateSet{}, errArchive
	}
	if err := s.verifySet(ctx, members); err != nil {
		return UpdateSet{}, err
	}
	manifest, err := makeManifest(s.id, s.instance, members)
	if err != nil {
		return UpdateSet{}, err
	}
	// verifySet compared the entire signed encoding to the file, not just
	// the JSON. Hash those same bytes rather than reopening an unchecked path.
	raw, err := manifest.encode(s.installation)
	if err != nil {
		return UpdateSet{}, err
	}
	publication, err := store.LastBackupIntent(ctx, q, s.id, "publish", platformTarget)
	if err != nil {
		return UpdateSet{}, err
	}
	result := UpdateSet{ID: s.id, ManifestSHA256: digest(raw), PlatformPublication: publication}
	for _, m := range members {
		c := s.update.Cells[m.Target]
		if m.Target == platformTarget {
			c.InstanceID = s.instance
		}
		r, err := s.checkedRecord(ctx, m)
		if err != nil || ArchiveBasename(r.Name, c.InstanceID) == "" {
			return UpdateSet{}, errArchive
		}
		result.Members = append(result.Members, UpdateSetMember{Target: m.Target, InstanceID: c.InstanceID,
			Generation: c.Generation, Directory: memberDir("", m.Target), SHA256: hex.EncodeToString(m.SHA256[:]), Record: r})
	}
	return result, ctx.Err()
}
