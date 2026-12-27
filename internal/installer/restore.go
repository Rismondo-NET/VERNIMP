package installer

// Bringing a lost server back. The backup is unpacked and checked completely in
// a new private folder beside the data while the installation goes on running.
// Only after a yes is the service stopped, and the former and the restored files
// change places. The former ones stay in that folder and are never deleted. The
// exchange is a phase of the install state, so an interrupted one is continued.

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

const (
	// restoring is the exchange of the data, the key and the CA certificate.
	restoring = "restoring"

	ledgerName  = dbName + erasure.Suffix
	asideSuffix = ".before-restore-"
	asideTime   = "20060102-150405"

	// enableRuntime enables a unit until the next start of the host.
	enableRuntime = "enable --runtime"
)

// restoreRecord is a restore that was confirmed and is not finished.
type restoreRecord struct {
	Instance     string    `json:"instance_id"`
	Created      time.Time `json:"backup_created_at"`
	DataIdentity string    `json:"data_identity"`
	// Folder holds the restored files in "new" until they are in place, and
	// receives the former data, key and CA certificate.
	Folder string `json:"folder"`
	// Units is how the units were before, for a restore that is given up.
	Units []formerUnit `json:"former_units,omitempty"`
}

// formerUnit is a unit as it was before a restore stopped it.
type formerUnit struct {
	Name    string `json:"name"`
	Enabled string `json:"enabled,omitempty"` // in the words of systemd
	Running bool   `json:"running,omitempty"`
	// Trying is on record before the unit is switched on. Found by a later run,
	// it means that nobody knows whether that worked.
	Trying bool `json:"trying,omitempty"`
}

func (u formerUnit) done() bool {
	return !u.Running && u.Enabled != "enabled" && u.Enabled != "enabled-runtime"
}

func foreignUnit(u formerUnit) bool { return !slices.Contains(units, u.Name) }

func (r *restoreRecord) valid(dataDir string) bool {
	_, marker, identity := dataIdentity(r.DataIdentity)
	return restoreFolder(dataDir, r.Folder) && identity && marker != "" && instancePattern.MatchString(r.Instance) &&
		!slices.ContainsFunc(r.Units, foreignUnit)
}

// newRestoreFolder is a name no other run has used.
func (c *command) newRestoreFolder(dataDir string) (string, error) {
	var id [4]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	name := dataDir + asideSuffix + c.clk.Now().UTC().Format(asideTime) + "-" + hex.EncodeToString(id[:])
	if there, err := c.present(name); there || err != nil {
		return "", errors.Join(fmt.Errorf("%s cannot be used", name), err)
	}
	return name, nil
}

func restoreFolder(dataDir, name string) bool {
	stamp, ok := strings.CutPrefix(name, dataDir+asideSuffix)
	return ok && stamp != "" && !strings.Contains(stamp, "/")
}

// restoreRun unpacks one archive into dir, a private folder of root.
type restoreRun struct {
	archive, dir, key string
	keyVersion        uint32
	service           owner
	clk               clock.Clock
	details           io.Writer
	records           string     // only for separate tenants: receives their start records
	cfg               app.Config // of this server
}

type restoredData struct {
	backup.Manifest
	ca    []byte
	hosts []string // the console names of the lost server
	// tenants is set for a backup of separate tenants.
	tenants []backup.RestoredTenant
}

func (c *command) restore(ctx context.Context, archive string) error {
	err := c.restoreBackup(ctx, archive)
	switch {
	case err == nil || c.running:
		return err
	case c.changed:
		return fmt.Errorf("%w\n\nThe restore is not finished. Run the same command again: it continues where it stopped", err)
	case strings.Contains(strings.ToLower(err.Error()), "nothing was changed"):
		return err
	}
	return fmt.Errorf("%w\n\nNothing was changed in the data of this server", err)
}

func (c *command) restoreBackup(ctx context.Context, archive string) error {
	if archive == "" {
		return errors.New("name the backup: --archive FILE, for example --archive /root/vernimp-….vbackup. For a server with separate tenants, name the folder: --archive FOLDER")
	}
	if !c.attended() {
		return errors.New("the restore asks for the key and a confirmation. Run it on a terminal")
	}
	lock, err := c.host.lock()
	if err != nil {
		return err
	}
	defer lock.Close()
	s, err := c.state()
	if err != nil {
		return err
	}
	if s == nil || s.Phase != installed && s.Phase != restoring {
		return errors.New("VERNIMP is not completely installed on this server. Install it first, or finish the installation. Then run this command again")
	}
	if err := c.restoreProtection(s); err != nil {
		return err
	}
	if err := c.managedUnits(ctx); err != nil {
		return err
	}
	if !c.host.runsFrom(path.Join(releases, s.Version)) {
		return fmt.Errorf("use the installed program: sudo %s restore --archive FILE", installerCommand)
	}
	if len(s.Units) != 0 {
		c.returnRecordedUnits(ctx, s)
		// A failed save can leave the in-memory list ahead of the inventory.
		s, err = c.state()
		if err != nil {
			return err
		}
		if s == nil {
			return errors.New("the installation inventory is missing after retrying service changes. Keep this computer offline and inspect the installation records")
		}
	}
	if r := s.Restore; r != nil {
		c.changed = true
		cfg, err := c.retainedConfig()
		if err != nil {
			return err
		}
		if err := checkRestoreConfig(cfg.Config, s.Answers); err != nil {
			return err
		}
		c.say("The restore of the backup of %s, instance %s, is not finished.\nFinishing it needs no archive. The one you named is not used for it.\n", shownTime(r.Created), r.Instance)
		yes, err := c.yesNo("Finish that restore now? [y/N]: ", false)
		switch {
		case err != nil:
			return err
		case yes && s.Phase == restoring:
			return c.exchange(ctx, s, false)
		case yes:
			return c.finishRestore(ctx, s)
		case s.Phase == restoring:
			return errStopped
		}
		c.changed = false // its data are in place, and another backup can replace them
	}
	if err := c.requireCombinedService(); err != nil {
		return errors.New("this server runs VERNIMP with separate tenants, and a restore cannot replace those. Install VERNIMP on a new server and restore there. See “Restore an archive” in the runbook")
	}
	return c.prepareRestore(ctx, s, archive)
}

// Check under the installer lock before any retry can start a service.
func (c *command) restoreProtection(s *installState) error {
	if err := c.noUpdatePhase(); err != nil {
		return err
	}
	for _, file := range []string{updates.HoldFile, "stopped"} {
		marker := path.Join(updates.Directory, file)
		if present, err := c.present(marker); err != nil {
			return err
		} else if present {
			inspect := ""
			if s.Restore != nil {
				inspect = fmt.Sprintf(" The restore was interrupted. Inspect both %s and %s before choosing a copy.", s.Answers.DataDir, s.Restore.Folder)
			}
			return fmt.Errorf("update marker %s exists but %s has no active update. Keep this computer offline. Preserve the marker, update records, inventory, data and key.%s If you cannot resume or recover the update safely, restore a verified backup on a clean replacement, even if you know which update left the marker. Nothing was changed by this attempt", marker, UpdaterJournal, inspect)
		}
	}
	return nil
}

func newerBackup(m backup.Manifest, s *installState) error {
	return fmt.Errorf("this backup was made by VERNIMP %s. This server has %s, which cannot read it. Update this server to %s or later, then run this command again", quietControls(m.ServerVersion), s.Version, quietControls(m.ServerVersion))
}

func shownTime(t time.Time) string { return t.UTC().Format("2 Jan 2006, 15:04 UTC") }

// recoveryFile asks for a file and reads it. own is the file this server has in
// its place; it is proposed when the backup is its own.
func (c *command) recoveryFile(question, own string, same, optional bool, limit int64) (data []byte, err error) {
	proposal := ""
	if there, _ := c.present(own); there && same {
		question, proposal = question+" ["+own+"]", own
	} else if optional {
		question += ", or Enter if you have none"
	}
	err = c.ask(question+": ", proposal, func(name string) string {
		if name == "" && optional {
			return ""
		}
		var problem error
		data, problem = c.host.readTrusted(name, limit, func(st fileState) error {
			if !st.mode.IsRegular() { // it may lie on any medium, so only its kind is checked
				return errors.New("not a file")
			}
			return nil
		})
		if problem != nil {
			return "This file is not there or cannot be read. Type the path of the file itself, not of a folder or a link."
		}
		return ""
	})
	return data, err
}

// The exchange follows the recorded paths, but systemd starts the service
// with the configuration on disk. Check both on a retry as well.
func checkRestoreConfig(cfg app.Config, a Answers) error {
	if err := checkIdentity(cfg, a); err != nil {
		return err
	}
	if !slices.Equal(cfg.AllowedHosts, a.AllowedHosts) {
		return fmt.Errorf("the console names in %s have changed. Put back the recorded allowed_hosts %s before restoring", configPath, strings.Join(a.AllowedHosts, ", "))
	}
	return nil
}

// prepareRestore builds the restored data and asks. Until the yes it writes
// only into its own folder, whose name is on record before the folder is made.
func (c *command) prepareRestore(ctx context.Context, s *installState, archive string) (err error) {
	m, err := c.host.backupManifest(ctx, archive)
	if err != nil {
		return fmt.Errorf("%s: %w", archive, err)
	}
	data := s.Answers.DataDir
	cfg, err := c.retainedConfig()
	if err != nil {
		return err
	}
	if cfg.PreparingTenants {
		return errors.New("this server is prepared for separate tenants. Restore on an ordinary installation")
	}
	if m.Set {
		if err := c.tenantTarget(s, m, cfg.Config); err != nil {
			return err
		}
	}
	if err := checkRestoreConfig(cfg.Config, s.Answers); err != nil {
		return err
	}
	service, found, err := c.host.account(ctx)
	if err != nil || !found {
		return errors.New("the service account is missing or unsafe. Mend the installation with: sudo " + installerCommand + " repair")
	}
	if err := c.host.trustedParent(data); err != nil {
		return err
	}
	if err := c.host.checkMounts(data); err != nil {
		return fmt.Errorf("the data folder %s is a disk of its own or has one in it, so it cannot be exchanged. Install VERNIMP into a folder inside that disk, see “The server is lost” in the runbook: %w", data, err)
	}
	if err := c.dropPrepared(s); err != nil {
		return err
	}

	same := s.Instance == m.InstanceID
	key, err := c.recoveryFile("Key file of that backup, a copy of "+keyPath+" from its server", keyPath, same, false, 1<<10)
	defer func() { clear(key) }()
	if err != nil {
		return err
	}
	var ledger []byte
	if m.Set {
		c.say("Certificate keys that were deleted after the backup may come back. The console tells each tenant.\n")
	} else if ledger, err = c.recoveryFile("Newest copy of "+ledgerName+", so that certificate keys deleted after the backup do not come back", path.Join(data, ledgerName), same, true, erasure.MaxSize); err != nil {
		return err
	}

	c.say("\nChecking the backup. The installation on this server goes on running.\n")
	folder, err := c.newRestoreFolder(data)
	if err != nil {
		return err
	}
	s.Prepared = folder
	defer func() {
		if !c.changed {
			err = errors.Join(err, c.dropPrepared(s))
		}
	}()
	if err := c.save(s); err != nil {
		return err
	}
	restored, identity, err := c.buildRestore(ctx, path.Join(folder, "new"), archive, key, cfg.Config, m.Set, ledger, service)
	switch code := cause.Of(err).Code; {
	case code == "backup_schema_unsupported":
		return newerBackup(m, s)
	case code == "backup_archive_unauthenticated":
		return errors.New("the installer cannot verify the origin of this legacy archive. Use an authenticated backup from the same server. If this is the only copy, see “Restore an archive” in the runbook")
	case code == "restore_key_unavailable":
		return fmt.Errorf("could not load the key. Get the original key file from %s on the server that made the backup, check its kek_version in %s and run this command again", keyPath, configPath)
	case slices.Contains([]string{"backup_archive_authentication_failed", "restore_wrong_key", "backup_key_unavailable"}, code):
		return fmt.Errorf("the key does not belong to this backup, or the backup file was damaged or changed. If the configuration of its server set kek_version, set the same number in %s and run this command again", configPath)
	case ledger != nil && errors.Is(err, erasure.ErrLedger):
		return errors.New("the copy of " + ledgerName + " is damaged or does not belong to this backup. Get the newest intact copy from the original server and retry. Without it, keys deleted after the backup can return")
	case err != nil:
		return err
	case m.Set && restored.ServerVersion != s.Version:
		return otherVersion(restored.Manifest, s)
	case updates.Newer(restored.ServerVersion, s.Version):
		return newerBackup(restored.Manifest, s)
	}
	if err := checkNames(s.Answers, restored); err != nil {
		return err
	}

	unused := c.unused(ctx, s)
	c.showRestore(s, restored, unused, folder)
	if unused {
		if yes, err := c.yesNo("Restore this backup now? [Y/n]: ", true); err != nil || !yes {
			return cmp.Or(err, errStopped)
		}
	} else if err := c.typeInstance(s); err != nil {
		return err
	}
	record := &restoreRecord{Instance: restored.InstanceID, Created: restored.CreatedAt, DataIdentity: identity, Folder: folder}
	if err := c.recordUnits(ctx, s, record); err != nil {
		return err
	}
	c.changed = true
	s.Phase, s.Prepared, s.Restore, s.Units = restoring, "", record, nil
	if err := c.save(s); err != nil {
		return err
	}
	return c.exchange(ctx, s, !unused)
}

// recordUnits notes which units are enabled and running. After a restore whose
// server never answered, they are off because of it, so what was noted then
// stays valid. After one that was given up, that holds for what is outstanding.
func (c *command) recordUnits(ctx context.Context, s *installState, r *restoreRecord) error {
	if s.Restore != nil {
		r.Units = s.Restore.Units
		return nil
	}
	for _, name := range units {
		u, err := c.host.unit(ctx, name)
		if err != nil {
			return err
		}
		former := formerUnit{Name: name, Enabled: u.enabled, Running: u.active == "active"}
		for _, open := range s.Units {
			if open.Name == name && !open.Trying {
				former.Enabled, former.Running = cmp.Or(open.Enabled, former.Enabled), former.Running || open.Running
			}
		}
		r.Units = append(r.Units, former)
	}
	return nil
}

func (c *command) typeInstance(s *installState) error {
	typed, err := c.input("Type the instance ID of this server, " + s.Instance + ", to continue: ")
	if err == nil && typed != s.Instance {
		err = errors.New("the instance ID did not match")
	}
	return err
}

// checkNames refuses a backup whose console could prove none of the names of
// this server. The internal CA signs only for private addresses and the names
// it was made with.
func checkNames(a Answers, r restoredData) error {
	ca, err := parseCA(r.ca)
	if err != nil {
		return err
	}
	signs := func(name string) bool { return app.CAPermits(ca, name) }
	if slices.ContainsFunc(a.AllowedHosts, signs) {
		return nil
	}
	// The loopback address is enough to start and to choose a managed certificate.
	// The listen address comes first, as consoleNameRule demands.
	listen, err := netip.ParseAddrPort(a.Listen)
	if err != nil {
		return err
	}
	usable := append(slices.Clone(r.hosts), "127.0.0.1")
	names := []string{listen.Addr().String()}
	for _, name := range append([]string{usable[max(0, slices.IndexFunc(usable, signs))]}, a.AllowedHosts...) {
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return fmt.Errorf("the internal CA in this backup does not sign for %s, so no browser and no agent could reach the restored console.\nAdd a name it signs for: sudo %s reconfigure\nType there as console host names: %s\nThen run this command again",
		strings.Join(a.AllowedHosts, ", "), installerCommand, quietControls(strings.Join(names, ",")))
}

// dropPrepared removes what an attempt prepared and never put in place.
func (c *command) dropPrepared(s *installState) error {
	if s.Prepared == "" {
		return nil
	}
	if err := c.host.remove(s.Prepared, true); err != nil {
		return fmt.Errorf("the prepared folder %s could not be deleted. The next restore or removal deletes it: %w", s.Prepared, err)
	}
	s.Prepared = ""
	return c.save(s)
}

// buildRestore makes the folder that takes the place of the data directory,
// with the owners and modes of a finished installation. backup.Restore checks
// the archive, the key and the deleted keys completely before it writes there.
func (c *command) buildRestore(ctx context.Context, stage, archive string, key []byte, cfg app.Config, tenants bool, ledger []byte, service owner) (restoredData, string, error) {
	var none restoredData
	dir, keyFile := path.Join(stage, "data"), path.Join(stage, path.Base(keyPath))
	for _, d := range []string{path.Dir(stage), stage, dir} {
		if err := c.host.mkdir(d, 0o700, rootOwner); err != nil {
			return none, "", err
		}
	}
	if err := c.host.write(keyFile, key, 0o600, rootOwner); err != nil {
		return none, "", err
	}
	if ledger != nil {
		if err := c.host.write(path.Join(dir, ledgerName), ledger, 0o600, rootOwner); err != nil {
			return none, "", err
		}
	}
	run := restoreRun{archive: archive, dir: dir, key: keyFile, keyVersion: cfg.KEKVersion, service: service, clk: c.clk, details: c.detailWriter(), cfg: cfg}
	if tenants {
		run.records = path.Join(stage, "records")
		if err := c.host.mkdir(run.records, 0o700, rootOwner); err != nil {
			return none, "", err
		}
	}
	restored, err := c.host.restoreData(ctx, run)
	if err != nil {
		return none, "", err
	}
	if err := c.host.write(path.Join(stage, path.Base(caPath)), restored.ca, 0o600, rootOwner); err != nil {
		return none, "", err
	}
	if err := c.hand(dir, service); err != nil {
		return none, "", err
	}
	if err := c.host.mkdir(path.Join(dir, "backups"), 0o750, service); err != nil {
		return none, "", err
	}
	st, err := c.host.inspect(dir)
	if err != nil {
		return none, "", err
	}
	var marked installState
	if err := c.markData(dir, st, &marked); err != nil {
		return none, "", err
	}
	return restored, marked.DataIdentity, c.host.metadata(dir, 0o750, service)
}

// unused says that the running console has no administrator yet. A server that
// does not answer counts as used.
func (c *command) unused(ctx context.Context, s *installState) bool {
	ca, err := c.caCertificate()
	if err != nil {
		return false
	}
	bootstrap, err := c.host.health(ctx, c.clk, s.Answers, ca, s.Version)
	return err == nil && bootstrap
}

func (c *command) showRestore(s *installState, r restoredData, unused bool, folder string) {
	place := c.inUse(s.Answers)
	c.say("\nThe backup is complete and the key fits.\n\n   Backup of     %s\n   Made by       VERNIMP %s\n   Instance ID   %s\n", shownTime(r.CreatedAt), quietControls(r.ServerVersion), r.InstanceID)
	if len(r.hosts) > 0 {
		c.say("   Console was   %s\n", quietControls(strings.Join(r.hosts, ", ")))
	}
	if s.Instance == r.InstanceID {
		c.say("\nThis server already is that instance. Go on only to return it to the time of the backup.\n")
	}
	c.sayTenants(r.tenants)
	c.say("\nOn this server\n\n   Stays         address %s and the names %s\n", s.Answers.Listen, strings.Join(s.Answers.AllowedHosts, ", "))
	if place.Listen != s.Answers.Listen {
		c.say("                 (the address %s saved in the console is replaced with its data)\n", place.Listen)
	}
	state := "in use"
	if unused {
		state = "no administrator yet"
	}
	c.say("   Set aside     data, local backups and key of the instance %s (%s), in\n                 %s\n", s.Instance, state, folder)
	c.say("\nWhat was issued, renewed or revoked after %s is not in this backup.\nThe lost server must not run again: two servers would act on the same certificates.\n\n", shownTime(r.CreatedAt))
}

func (c *command) present(name string) (bool, error) {
	_, err := c.host.inspect(name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// exchange stops the service, sets the former data and key aside and puts the
// restored ones in place. What is still in "new" is not in place yet, so every
// run knows what is left. typed says that this run has the instance ID.
func (c *command) exchange(ctx context.Context, s *installState, typed bool) error {
	// A few seconds without a console. Ctrl+C waits until they are over.
	ctx = context.WithoutCancel(ctx)
	r, data := s.Restore, s.Answers.DataDir
	next := path.Join(r.Folder, "new")
	waiting, err := c.present(path.Join(next, "data"))
	moved, movedErr := c.present(path.Join(r.Folder, "data"))
	if err := errors.Join(err, movedErr); err != nil {
		return err
	}
	c.say("Putting the restored data in place.\n")
	_, err = c.stopForPurge(ctx)
	if waiting && !moved {
		if err == nil {
			err = c.setDataAside(ctx, s, typed)
		}
		if err != nil {
			return c.abandon(ctx, s, err)
		}
	}
	if err != nil {
		return err
	}
	if waiting {
		// Only systemd makes this folder again, when someone starts the service.
		if err := c.host.removeEmptyDir(data); err != nil {
			return fmt.Errorf("%s has new files since the restore was interrupted. Move it away: %w", data, err)
		}
		if err := c.host.moveData(path.Join(next, "data"), data); err != nil {
			return err
		}
	}
	service, found, err := c.host.account(ctx)
	if err != nil || !found {
		return errors.New("the service account is missing or unsafe")
	}
	if err := errors.Join(c.copyPrivate(path.Join(next, path.Base(keyPath)), keyPath, 0o600), c.copyPrivate(path.Join(next, path.Base(caPath)), caPath, 0o644)); err != nil {
		return err
	}
	if err := c.placeTenants(ctx, path.Join(next, "records"), service); err != nil {
		return err
	}
	// At this point the exchange can only roll forward. Retire the idle
	// updater's files before the new instance can see the old one's offer.
	// On a retry the original instance is on record until both are gone.
	if s.Instance != r.Instance {
		if err := c.retireJournal(); err != nil {
			return err
		}
		status := path.Join(updates.Directory, updates.StatusFile)
		if present, err := c.present(status); err != nil {
			return err
		} else if present {
			if err := c.host.trustedParent(status); err != nil {
				return err
			}
			if err := c.host.remove(status, false); err != nil {
				return fmt.Errorf("could not remove the former server's update status at %s: %w", status, err)
			}
		}
	}
	if err := c.host.remove(next, true); err != nil {
		return err
	}
	s.Phase, s.Instance, s.DataIdentity = installed, r.Instance, r.DataIdentity
	s.settle(giveLink) // that link was for the replaced instance
	if err := c.layout(s, service); err != nil {
		return err
	}
	if err := c.save(s); err != nil {
		return err
	}
	return c.finishRestore(ctx, s)
}

// setDataAside moves the data of the stopped server into the folder of this
// restore, after the last look at what they are. The yes was given while the
// server ran, perhaps in an earlier run.
func (c *command) setDataAside(ctx context.Context, s *installState, typed bool) error {
	data, folder := s.Answers.DataDir, s.Restore.Folder
	// A console request may have arrived during archive verification. The
	// daemon is now stopped and we hold the lock shared with the updater.
	if queued, err := c.present(path.Join(updates.Directory, updates.Inbox, updates.RequestFile)); err != nil {
		return err
	} else if queued {
		return errors.New("an update request is waiting on this server. Check Platform updates and let the updater finish before restoring")
	}
	if err := errors.Join(c.copyPrivate(keyPath, path.Join(folder, path.Base(keyPath)), 0o600), c.copyPrivate(caPath, path.Join(folder, path.Base(caPath)), 0o600)); err != nil {
		return err
	}
	if there, err := c.present(data); err != nil || !there {
		return err
	}
	st, err := c.identifiedData(data, s)
	if err != nil {
		return err
	}
	if used, err := c.present(path.Join(data, dbName+".lock")); err != nil {
		return err
	} else if used {
		// A server started by hand would go on writing into the moved folder.
		lock, err := c.host.lockData(data)
		if err != nil {
			return errors.New("another VERNIMP process still uses the data of this server. End it")
		}
		defer lock.Close()
	}
	if !typed {
		// The database itself says whether anybody has an account. A log beside
		// it holds changes this look would miss.
		instance, people, err := c.host.databaseInstance(ctx, data, st, path.Join(folder, "check"))
		log, logErr := c.present(path.Join(data, dbName+"-wal"))
		if err != nil || logErr != nil || log || instance != s.Instance || people != 0 {
			c.say("The console is stopped now. Somebody has an account on this server, or its database cannot be read.\n")
			if err := c.typeInstance(s); err != nil {
				return err
			}
		}
	}
	if s.Instance == s.Restore.Instance {
		// The same server at an earlier time: its newest list must be included.
		now, err := c.host.read(path.Join(data, ledgerName), erasure.MaxSize)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("the list of deleted certificate keys of this server cannot be read: %w", err)
		}
		if err == nil {
			kept, err := c.host.read(path.Join(folder, "new", "data", ledgerName), erasure.MaxSize)
			if err != nil || !bytes.HasPrefix(kept, now) {
				return errors.New("certificate keys were deleted on this server that the restored data would bring back. Run the command again and accept its own list of deleted keys")
			}
		}
	}
	return c.host.moveData(data, path.Join(folder, "data"))
}

// abandon returns to the former server. It looks where the former data are, also
// after a move that reported an error, since that one can have happened. While
// they are not in their place, the record stays and the same command goes on.
func (c *command) abandon(ctx context.Context, s *installState, why error) error {
	r := s.Restore
	there, err := c.present(s.Answers.DataDir)
	moved, movedErr := c.present(path.Join(r.Folder, "data"))
	if err != nil || movedErr != nil || !there || moved {
		return errors.Join(why, err, movedErr)
	}
	s.Phase, s.Prepared, s.Restore, s.Units = installed, r.Folder, nil, slices.DeleteFunc(slices.Clone(r.Units), formerUnit.done)
	if err := c.save(s); err != nil {
		// The folder is what the recorded restore needs.
		why = errors.Join(why, err)
		for _, u := range s.Units {
			_, err := c.switchOn(ctx, u)
			why = errors.Join(why, err)
		}
		return why
	}
	c.changed = false
	why = errors.Join(why, c.dropPrepared(s))
	if err := c.settleUnits(ctx, s); err != nil {
		return fmt.Errorf("%w\n\nNothing was changed in the data of this server, but %w", why, err)
	}
	return why
}

// settleUnits returns the units to how they were before a restore that was
// given up. Only what could not be done stays on record: what was done is the
// administrator's again.
func (c *command) settleUnits(ctx context.Context, s *installState) error {
	var failed error
	for _, u := range slices.Clone(s.Units) {
		if err := c.settleUnit(ctx, s, u); err != nil {
			failed = errors.Join(failed, err)
		}
	}
	if failed == nil {
		return nil
	}
	return fmt.Errorf("%w.\nThis stays on record. Restore, repair and reconfigure can still be used, and each of them tries it again", failed)
}

func (c *command) settleUnit(ctx context.Context, s *installState, u formerUnit) error {
	if u.Trying {
		if wanted, err := c.askUnit(ctx, &u); err != nil {
			return fmt.Errorf("%s was left as it is: %w", u.Name, err)
		} else if !wanted {
			return c.recordUnit(s, formerUnit{Name: u.Name})
		}
	}
	before := s.Units
	u.Trying = true
	if err := c.recordUnit(s, u); err != nil {
		s.Units = before
		return fmt.Errorf("%s was not switched on again, because that could not be recorded: %w", u.Name, err)
	}
	left, err := c.switchOn(ctx, u)
	if err != nil && ctx.Err() != nil {
		return err // cut off, so the result is unknown
	}
	if saveErr := c.recordUnit(s, left); saveErr != nil {
		err = errors.Join(err, fmt.Errorf("the result for %s could not be recorded: %w", u.Name, saveErr))
	}
	return err
}

// askUnit looks at a unit whose last start has no recorded result. One that is
// off can have been stopped on purpose since, so only a person starts it.
func (c *command) askUnit(ctx context.Context, u *formerUnit) (wanted bool, err error) {
	now, err := c.host.unit(ctx, u.Name)
	if err != nil {
		return false, err
	}
	if u.Enabled == now.enabled {
		u.Enabled = ""
	}
	u.Running = u.Running && !now.live()
	if u.done() {
		return false, nil
	}
	const unclear = "an earlier run was cut off while it switched this unit on again. The unit is not on as it was before that restore, and somebody can have switched it off since"
	if !c.attended() {
		return false, errors.New(unclear + ". Run the command on a terminal to decide")
	}
	c.say("%s: %s.\n", u.Name, unclear)
	return c.yesNo("Switch it on again? [y/N]: ", false)
}

// recordUnit saves what is outstanding for one unit.
func (c *command) recordUnit(s *installState, u formerUnit) error {
	open := slices.Clone(s.Units)
	open[slices.IndexFunc(open, func(old formerUnit) bool { return old.Name == u.Name })] = u
	s.Units = slices.DeleteFunc(open, formerUnit.done)
	return c.save(s)
}

// switchOn returns what is still outstanding: Enabled is empty for a unit that
// only has to start, Running is false for one that only has to be enabled.
func (c *command) switchOn(ctx context.Context, u formerUnit) (left formerUnit, err error) {
	left.Name = u.Name
	var enable, start error
	switch u.Enabled {
	case "enabled":
		enable = c.host.control(ctx, "enable", u.Name)
	case "enabled-runtime":
		enable = c.host.control(ctx, enableRuntime, u.Name)
	}
	if enable != nil {
		left.Enabled = u.Enabled
	}
	if u.Running {
		start = c.host.control(ctx, "start", u.Name)
		left.Running = start != nil
	}
	if err := errors.Join(enable, start); err != nil {
		return left, fmt.Errorf("%s could not be switched on again as before: %w. See: systemctl status %[1]s", u.Name, err)
	}
	return left, nil
}

// returnUnits tries to switch on what a restore that was given up left off. It
// only reports a failure: the command around it can be the one that helps.
func (c *command) returnUnits(ctx context.Context) {
	if s, err := c.state(); err != nil || s == nil || len(s.Units) == 0 {
		return
	}
	lock, err := c.host.lock()
	if err != nil {
		return // the command itself says that another one is running
	}
	defer lock.Close()
	s, err := c.state()
	if err != nil || s == nil || len(s.Units) == 0 || c.restoreProtection(s) != nil {
		return
	}
	c.returnRecordedUnits(ctx, s)
}

func (c *command) returnRecordedUnits(ctx context.Context, s *installState) {
	if err := c.settleUnits(ctx, s); err != nil {
		c.say("An earlier restore was given up: %v.\n\n", err)
		return
	}
	c.say("Nothing is left to switch on from the restore that was given up.\n")
}

// startRest starts what runs beside the server.
func (c *command) startRest(ctx context.Context, s *installState) error {
	if err := c.enableStart(ctx, units[2]); err != nil {
		return err
	}
	if !slices.Contains(s.Files, "vernimp-updater") {
		return nil
	}
	if err := c.host.control(ctx, "enable", UpdaterService); err != nil {
		return err
	}
	return c.enableStart(ctx, UpdaterPath)
}

// copyPrivate copies the key or the CA certificate. A missing file was dealt
// with by an earlier run, or never was there.
func (c *command) copyPrivate(from, to string, mode fs.FileMode) error {
	data, err := c.host.read(from, 1<<16)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	defer clear(data)
	if err != nil {
		return err
	}
	return c.host.write(to, data, mode, rootOwner)
}

// finishRestore starts the restored server and waits for it. The installation
// is complete from here on; what is left is on record until it is done.
func (c *command) finishRestore(ctx context.Context, s *installState) error {
	r := s.Restore
	ca, err := c.caCertificate()
	if err != nil {
		return err
	}
	c.say("Starting the service and waiting until the console answers.\n")
	if err := c.enableStart(ctx, units[0]); err != nil {
		c.logTail(ctx)
		return fmt.Errorf("the restored data are in place, but the service could not be started. Check sudo systemctl status %s. The former data and key are in %s: %w", units[0], r.Folder, err)
	}
	tenants := c.requireCombinedService() != nil
	limit := readyLimit
	if tenants {
		c.say("It checks every database first. With many or large tenants this takes some minutes.\n")
		limit = 30 * time.Minute
	}
	bootstrap, err := c.waitReadyFor(ctx, limit, s.Answers, ca, s.Version)
	if err != nil {
		return fmt.Errorf("the restored data are in place, but the console does not answer. The former data and key of this server are in %s: %w", r.Folder, err)
	}
	if !tenants { // a server with separate tenants makes its own backups
		if err := c.startRest(ctx, s); err != nil {
			return err
		}
	}
	if err := c.dropSetupLink(); err != nil {
		return err
	}
	if bootstrap {
		s.owe(giveLink)
	}
	s.Restore = nil
	if err := c.save(s); err != nil {
		return err
	}
	c.running = true
	// The restored CA signs only for the names of the lost server.
	place := s.Answers
	missing, err := c.host.uncovered(ctx, c.clk, place, ca, s.Version)
	if err != nil {
		missing = nil // the console reports such names itself
	}
	place.AllowedHosts = slices.DeleteFunc(slices.Clone(place.AllowedHosts), func(name string) bool { return slices.Contains(missing, name) })
	c.say("\nThe backup of %s is restored, and VERNIMP %s is running.\n\n   %s\n\n", shownTime(r.Created), s.Version, c.origin(ctx, place))
	if len(missing) > 0 {
		c.say("There is no certificate for %s. The internal CA of the lost server signs only for\nthe names it had. Use the address above, or give this name a managed certificate.\n\n", strings.Join(missing, ", "))
	}
	if tenants {
		c.say("Sign in with your previous account. Renewals and deliveries wait. An administrator of\neach tenant reviews and releases that tenant, and a platform administrator the\ninstallation, both in the console under Settings, Backup.\nPassword lost? sudo %s/vernimpd admin recover -config %s\n", current, configPath)
	} else if !bootstrap {
		c.say("Sign in with your previous account. Renewals and deliveries wait until you have\nfinished the review of the restored server, which the console shows first.\nPassword lost? sudo %s/vernimpd admin recover -config %s\n", current, configPath)
	}
	c.say("\nIf the lost server had another address or name, let its name lead to this server.\nAgents and other clients still look for it there.\n")
	c.say("\nThe former data, local backups and key of this server are in\n%s\nYou can delete that folder once the restored server is fine.\n", r.Folder)
	return c.settleRest(ctx, s, ca, bootstrap)
}

// unfinishedRestore keeps other commands away from an installation whose data
// are being exchanged. A restored server that does not start can be removed.
func (c *command) unfinishedRestore(command string) error {
	s, err := c.state()
	if err != nil || s == nil || s.Restore == nil || slices.Contains([]string{"restore", "status"}, command) || command == "uninstall" && s.Phase == installed {
		return nil // an unreadable state is reported by the command itself
	}
	return fmt.Errorf("a restore on this server is not finished. Finish it first: sudo %s restore --archive FILE", installerCommand)
}

// sayAside names folders that look like those of earlier restores. Only their
// name was checked, so it gives no advice to delete them.
func (c *command) sayAside(data string) {
	parent := path.Dir(data)
	names, err := c.host.entries(parent)
	if err != nil {
		c.say("Could not look for folders of earlier restores in %s: %v\n", parent, err)
	}
	slices.Sort(names)
	for _, name := range names {
		if name = path.Join(parent, name); restoreFolder(data, name) {
			c.say("Left %q. A folder with this name can hold the data, local backups and key from before a restore. Look into it before you decide about it.\n", name)
		}
	}
}

// readInstance reads the instance ID and the number of accounts (-1: unknown)
// from a private copy of a database.
func readInstance(ctx context.Context, name string) (string, int, error) {
	db, err := store.OpenSnapshot(ctx, name)
	if err != nil {
		return "", 0, errors.New("the database could not be opened read-only")
	}
	defer db.Close()
	id, _, err := store.GetInstance(ctx, db.SQL())
	if err != nil || !instancePattern.MatchString(id) {
		return "", 0, errors.New("the database holds no valid instance ID")
	}
	people := -1
	if db.SQL().QueryRowContext(ctx, `SELECT count(*) FROM users`).Scan(&people) != nil {
		people = -1
	}
	return id, people, nil
}

// restoreInto is the part of a restore that works on real files.
func restoreInto(ctx context.Context, run restoreRun, own func(*os.File) error) (restoredData, error) {
	var r restoredData
	if run.records != "" {
		set, err := app.RestoreInstallation(ctx, app.InstallationRestore{KEKFile: run.key, Config: run.cfg, Records: run.records, Layout: tenantFolders(), Authority: tenantRoot + "/authority",
			RestoreSetOptions: backup.RestoreSetOptions{From: run.archive, Dir: run.dir, Clock: run.clk, Inspect: r.inspectPlatform, Progress: func(line string) { fmt.Fprintln(run.details, line) }}})
		r.Manifest, r.tenants = set.Manifest, set.Tenants
		return r, err
	}
	m, err := backup.Restore(ctx, backup.RestoreOptions{Database: filepath.Join(run.dir, dbName), From: run.archive, KEKFile: run.key, KEKVersion: run.keyVersion,
		Clock: run.clk, Own: own, Inspect: r.inspect, Progress: func(line string) { fmt.Fprintln(run.details, line) }})
	r.Manifest = m
	return r, err
}

// inspect reads the verified snapshot: whether it is a whole installation, its
// public CA certificate and the names its console had.
func (r *restoredData) inspect(ctx context.Context, db *store.DB) error {
	var tenants bool
	q := db.SQL()
	if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='database_role')`).Scan(&tenants); err != nil {
		return err
	}
	if tenants { // a backup of an early release has no roles
		if role, err := store.GetDatabaseRole(ctx, q); err != nil || role.Role != "combined" {
			return errors.New("this file is one part of the backup of a server with separate tenants. Name the folder that holds all parts: --archive FOLDER")
		}
	}
	return r.inspectPlatform(ctx, db)
}

func (r *restoredData) inspectPlatform(ctx context.Context, db *store.DB) error {
	q := db.SQL()
	ca, err := store.GetInternalCA(ctx, q)
	if err != nil {
		return errors.New("this backup has no internal CA. Restore it by hand: see “Restore an archive” in the runbook")
	}
	r.ca = []byte(ca.CertPEM)
	if console, err := store.GetConsoleCertificate(ctx, q); err == nil {
		r.hosts = console.Hosts
	}
	return nil
}
