package installer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

// A tenant upgrade changes the program of a stopped, supervised installation
// to a newer stable release with the same units. vernimpd, running as the
// service account, does everything that reads or writes tenant data:
//
//   - stage, by the old program before the link moves: check and copy every
//     database to the cold copy and lock the old start evidence;
//   - commit, by the new program after link and inventory moved: confirm the
//     package against that intent and carry out the version transition;
//   - rollback, by the new program, only when asked: decide whether the way
//     back is still open and restore under the locked start;
//   - cancel, by the old program once link and inventory are back: check
//     the old databases in full and release the old claim;
//   - confirm, by the new program and read-only: succeed only if the
//     transition to the target is complete. A rollback asks it first, so a
//     commit whose answer was lost is recognised instead of retried.
//
// Root never opens the tenant databases or the authority. The root-private
// journal records each step before it is taken; an interrupted run resumes
// when the same command runs again. Nothing goes back on its own, and nothing
// here enables or starts a unit. Once the target is confirmed, the drop-in of
// an earlier release is replaced by the current one.
const (
	tenantUpgradeJournal = optDir + "/.tenant-upgrade.json"
	tenantBackupRoot     = "/srv/vernimp-backup"
	tenantUpgradeUnit    = "vernimp-tenant-upgrade.service"

	upgradePrepare  = "prepare"
	upgradeStage    = "stage"
	upgradeSwitch   = "switch"
	upgradeCommit   = "commit"
	upgradeRollback = "rollback"
	upgradeCancel   = "cancel"
	upgradeConfirm  = "confirm"
	// forwardOnly is read-only: it succeeds only if the old stop has been
	// consumed for exactly this upgrade, so the way back is closed.
	upgradeForwardOnly = "forward-only"

	tenantStepLimit = time.Hour
)

// tenantUpgradeVerb names the vernimpd command of one upgrade step.
func tenantUpgradeVerb(step string) string {
	switch step {
	case upgradeStage, upgradeCommit, upgradeRollback, upgradeCancel, upgradeConfirm, upgradeForwardOnly:
		return "tenant-upgrade-" + step
	}
	return ""
}

var (
	errTenantUpgradeOpen     = errors.New("a different tenant upgrade is unfinished; rerun tenant-upgrade with its release, archive and expected SHA-256. Keep the services stopped")
	errTenantRollbackOpen    = errors.New("a tenant upgrade rollback is unfinished; rerun the same command with --rollback. Keep the services stopped")
	errTenantUpgradeWrite    = errors.New("tenant upgrade step incomplete or uncertain; keep services stopped and rerun the same tenant-upgrade command to resume")
	errTenantNothingToRevert = errors.New("no tenant upgrade is unfinished; a confirmed upgrade is not rolled back")
)

type tenantUpgradeState struct {
	Schema       int    `json:"schema"`
	Phase        string `json:"phase"`
	From         string `json:"from"`
	FromManifest string `json:"from_manifest_sha256"`
	Target       string `json:"target"`
	Archive      string `json:"archive_sha256"`
	Manifest     string `json:"manifest_sha256"`
}

type tenantUpgradeHost interface {
	tenantHost
	// runningFrom proves the running installer is dir/vernimp-installer.
	runningFrom(dir string) error
	// tenantUpgrade runs exactly tenantUpgradeArgs as one transient unit.
	tenantUpgrade(ctx context.Context, args []string, limit time.Duration) error
}

func tenantUpgradeCopy(from, target, archive string) string {
	return tenantBackupRoot + "/upgrade-" + archive[:32]
}

func validTenantUpgrade(from, target, archive string) bool {
	return updates.ValidVersion(from) && updates.ValidVersion(target) && versionPattern.MatchString(from) &&
		versionPattern.MatchString(target) && updates.Newer(target, from) && hashPattern.MatchString(archive)
}

// tenantUpgradeArgs is the only transient command of a tenant upgrade. Every
// step takes the same values and runs the program the link names at that
// point: the old one for stage and cancel, the new one for commit and rollback.
// vernimpd knows its configuration and authority paths itself.
func tenantUpgradeArgs(step, from, target, archive string) []string {
	verb := tenantUpgradeVerb(step)
	if verb == "" || !validTenantUpgrade(from, target, archive) {
		return nil
	}
	copyDir := tenantUpgradeCopy(from, target, archive)
	return []string{
		"--quiet", "--wait", "--collect", "--unit=" + tenantUpgradeUnit, "--service-type=exec",
		"--property=User=vernimp", "--property=Group=vernimp", "--property=UMask=0077",
		"--property=LoadCredential=kek:" + keyPath, "--property=WorkingDirectory=" + defaultData,
		fmt.Sprintf("--property=RuntimeMaxSec=%ds", int(tenantStepLimit/time.Second)), "--property=TimeoutStopSec=15s",
		"--property=ProtectSystem=strict", "--property=ProtectHome=yes", "--property=PrivateTmp=yes",
		"--property=NoNewPrivileges=yes", "--property=CapabilityBoundingSet=",
		"--property=RestrictAddressFamilies=AF_UNIX", "--property=ReadWritePaths=" + defaultData + " " + tenantRoot + "/authority " + tenantRoot + "/history " + tenantRoot + "/first " + tenantRoot + "/records " + copyDir,
		"--", current + "/vernimpd", verb, from, target, archive, path.Base(copyDir),
	}
}

// approvedTenantUpgrade reports whether args are one of the upgrade steps for
// valid values; nothing else of this kind reaches systemd-run.
func approvedTenantUpgrade(args []string) bool {
	n := len(args)
	if n < 4 {
		return false
	}
	from, target, archive := args[n-4], args[n-3], args[n-2]
	for _, step := range []string{upgradeStage, upgradeCommit, upgradeRollback, upgradeCancel, upgradeConfirm, upgradeForwardOnly} {
		if want := tenantUpgradeArgs(step, from, target, archive); want != nil && slices.Equal(args, want) {
			return true
		}
	}
	return false
}

func (c *command) readTenantUpgrade() (*tenantUpgradeState, error) {
	if err := c.host.trustedParent(tenantUpgradeJournal); err != nil {
		return nil, err
	}
	raw, err := c.host.readTrusted(tenantUpgradeJournal, 4<<10, rootPrivate("unsafe tenant upgrade journal"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var j tenantUpgradeState
	if decode(raw, &j) != nil || j.Schema != 1 || !validTenantUpgrade(j.From, j.Target, j.Archive) ||
		!hashPattern.MatchString(j.Manifest) || !hashPattern.MatchString(j.FromManifest) ||
		!slices.Contains([]string{upgradePrepare, upgradeStage, upgradeSwitch, upgradeCommit, upgradeRollback, upgradeCancel}, j.Phase) ||
		!bytes.Equal(raw, jsonFile(j)) {
		return nil, errors.New("the tenant upgrade journal cannot be read safely; keep services stopped and inspect it")
	}
	return &j, nil
}

func (c *command) writeTenantUpgrade(j *tenantUpgradeState) error {
	if c.host.write(tenantUpgradeJournal, jsonFile(j), 0o600, rootOwner) != nil {
		return errTenantUpgradeWrite
	}
	got, err := c.readTenantUpgrade()
	if err != nil || got == nil || *got != *j {
		return errTenantUpgradeWrite
	}
	return nil
}

func (c *command) runUpgradeStep(ctx context.Context, h tenantUpgradeHost, step string, j *tenantUpgradeState) error {
	return h.tenantUpgrade(ctx, tenantUpgradeArgs(step, j.From, j.Target, j.Archive), tenantStepLimit)
}

// sameUnits proves the target release brings exactly the installed units, so
// the version change needs no unit change.
func (c *command) sameUnits(b *Bundle) bool {
	for _, name := range units {
		if b.Files["deploy/"+name] == "" && slices.Contains(units[3:], name) {
			if _, err := c.host.inspect(unitDir + name); !errors.Is(err, fs.ErrNotExist) {
				return false
			}
			continue
		}
		want, err := plannedUnit(b, name, defaultData)
		if err != nil {
			return false
		}
		got, err := c.host.read(unitDir+name, maxFile)
		if err != nil || !bytes.Equal(got, want) {
			return false
		}
	}
	return true
}

// prepareUpgradeCopy creates the empty private directory for the cold copy on
// its own volume. An existing directory from an earlier attempt is left as it
// is for vernimpd to judge, but only if it is still private to the service.
func (c *command) prepareUpgradeCopy(ctx context.Context, h tenantUpgradeHost, dir string) error {
	service, ok, err := h.account(ctx)
	if err != nil || !ok || c.backupVolume(h, dir) != nil {
		return errTenantLayout
	}
	st, err := h.inspect(dir)
	if errors.Is(err, fs.ErrNotExist) {
		if h.mkdir(dir, 0o700, service) != nil {
			return errTenantUpgradeWrite
		}
		st, err = h.inspect(dir)
	}
	if err != nil || !st.mode.IsDir() || st.owner != service || chmodBits(st.mode) != 0o700 {
		return errTenantLayout
	}
	return nil
}

// backupVolume requires a root-controlled backup root on a volume of its own,
// apart from the tenant volume and the platform data. A local layout keeps it
// as a plain directory of the local filesystem instead, never a mount.
func (c *command) backupVolume(h tenantUpgradeHost, dir string) error {
	if h.trustedParent(dir) != nil {
		return errTenantLayout
	}
	root, err := h.inspect(tenantBackupRoot)
	if err != nil || !root.mode.IsDir() || root.owner.uid != 0 || root.mode.Perm()&0o022 != 0 {
		return errTenantLayout
	}
	local, err := c.tenantLocal()
	if err != nil {
		return errTenantLayout
	}
	if local {
		parent, err := h.inspect(path.Dir(tenantBackupRoot))
		if err != nil || parent.dev != root.dev || h.checkMounts(tenantBackupRoot) != nil {
			return errTenantLayout
		}
		return nil
	}
	for _, p := range []string{tenantRoot, defaultData} {
		st, err := h.inspect(p)
		if err != nil || st.dev == root.dev {
			return errTenantLayout
		}
	}
	return nil
}

// placedRelease verifies a release directory against its recorded manifest
// and returns its inventory.
func placedRelease(h tenantUpgradeHost, arch, version, manifest string) ([]string, error) {
	dir := path.Join(releases, version)
	if h.trustedParent(path.Join(dir, manifestName)) != nil {
		return nil, errTenantLayout
	}
	local, err := h.installedBundle(dir, arch)
	if err != nil {
		return nil, errTenantLayout
	}
	files := releaseInventory(local)
	ok := local.Version == version && local.Digest() == manifest
	if local.Close() != nil || !ok {
		return nil, errTenantLayout
	}
	return files, nil
}

// betweenReleases accepts only an installation whose link and inventory each
// name one of the two releases of the journal, and returns the installer state.
func (c *command) betweenReleases(ctx context.Context, h tenantUpgradeHost, j *tenantUpgradeState) (*installState, error) {
	s, err := c.state()
	if err != nil || s == nil || s.Phase != installed || s.Forced || s.AllowDirty ||
		!(s.Version == j.From && s.Manifest == j.FromManifest || s.Version == j.Target && s.Manifest == j.Manifest) {
		return nil, errTenantLayout
	}
	local, err := c.tenantLocal()
	if err != nil || !tenantDropIntact(h, local) || !tenantStopped(ctx, h, true) || c.noUpdatePhase() != nil {
		return nil, errTenantLayout
	}
	link, err := h.inspect(current)
	if err != nil || link.mode&fs.ModeSymlink == 0 || link.owner != rootOwner ||
		!(link.target == path.Join("releases", j.From) || link.target == path.Join("releases", j.Target)) {
		return nil, errTenantLayout
	}
	return s, nil
}

// moveInstallation points the link, then the inventory, at one release, and
// reads each back.
func (c *command) moveInstallation(h tenantUpgradeHost, s *installState, version, manifest string, files []string) error {
	target := path.Join("releases", version)
	if h.link(current, target) != nil {
		return errTenantUpgradeWrite
	}
	if link, err := h.inspect(current); err != nil || link.mode&fs.ModeSymlink == 0 || link.target != target || link.owner != rootOwner {
		return errTenantUpgradeWrite
	}
	if s.Version == version {
		return nil
	}
	next := *s
	next.Version, next.Manifest, next.Files = version, manifest, files
	if c.save(&next) != nil {
		return errTenantUpgradeWrite
	}
	if got, err := c.state(); err != nil || got == nil || got.Version != version || got.Manifest != manifest {
		return errTenantUpgradeWrite
	}
	return nil
}

func (c *command) tenantUpgradeCommand(ctx context.Context, i systemInfo, release, archive, expected, signature string, rollback bool) error {
	h, ok := c.host.(tenantUpgradeHost)
	if !ok || !supportedArch(i.arch) || i.managerVersion < serviceDirectives["LoadCredential"] {
		return errTenantLayout
	}
	// The same trust chain as install, with no development or dirty exception.
	media, m, err := readMedia(archive, expected, signature, false)
	if err != nil {
		return err
	}
	if m == nil || m.Dirty || !updates.ValidVersion(m.Version) || media.dev {
		return errors.New("a tenant upgrade accepts only a stable release")
	}
	b, err := verifyRelease(release, i.arch, media.manifest)
	if err != nil {
		return fmt.Errorf("STOP: %w. Obtain and verify a fresh release for this architecture", err)
	}
	defer b.Close()
	if h.runningFrom(release) != nil {
		return errors.New("run tenant-upgrade with the vernimp-installer of the unpacked target release")
	}
	return c.tenantUpgrade(ctx, h, i.arch, b, media, rollback)
}

func (c *command) tenantUpgrade(ctx context.Context, h tenantUpgradeHost, arch string, b *Bundle, media signedMedia, rollback bool) (err error) {
	lock, err := h.lock()
	if err != nil {
		return err
	}
	defer func() {
		if lock.Close() != nil && err == nil {
			err = errTenantUpgradeWrite
		}
	}()
	s, err := c.state()
	if err != nil || s == nil {
		return errTenantLayout
	}
	trust, err := c.installTrust(s)
	if err != nil {
		return err
	}
	if err = media.verify(trust); err != nil {
		return err
	}
	if b.Version != media.identity.Version || b.Digest() != media.manifest {
		return errTenantLayout
	}
	j, err := c.readTenantUpgrade()
	if err != nil {
		return err
	}
	switch {
	case j == nil && rollback:
		return errTenantNothingToRevert
	case j == nil:
		if !validTenantUpgrade(s.Version, b.Version, media.identity.Archive) {
			return errors.New("the target must be a stable release newer than the installed one")
		}
		if !c.tenantLayout(ctx, h, arch, true) || !c.sameUnits(b) ||
			c.backupVolume(h, tenantUpgradeCopy(s.Version, b.Version, media.identity.Archive)) != nil {
			return errTenantLayout
		}
		// The copy directory is named by the archive alone. A non-empty one
		// left by an earlier, rolled-back attempt is never reused.
		if dir := tenantUpgradeCopy(s.Version, b.Version, media.identity.Archive); !c.emptyOrAbsent(dir) {
			return fmt.Errorf("a cold copy of an earlier attempt with this archive exists in %s; keep it, move it aside within %s as root, then rerun", dir, tenantBackupRoot)
		}
		j = &tenantUpgradeState{Schema: 1, Phase: upgradePrepare, From: s.Version, FromManifest: s.Manifest,
			Target: b.Version, Archive: media.identity.Archive, Manifest: media.manifest}
		if err = c.writeTenantUpgrade(j); err != nil {
			return err
		}
	case j.Target != b.Version || j.Archive != media.identity.Archive || j.Manifest != media.manifest:
		return errTenantUpgradeOpen
	}
	if err = c.loadTenantDrop(ctx, h, j); err != nil {
		return err
	}
	if rollback {
		return c.rollbackTenantUpgrade(ctx, h, arch, j)
	}
	if j.Phase == upgradeRollback {
		if err = c.resumeForward(ctx, h, arch, b, j); err != nil {
			return err
		}
	}
	if j.Phase == upgradeCancel {
		return errTenantRollbackOpen
	}
	if j.Phase == upgradePrepare || j.Phase == upgradeStage {
		if err = c.stageTenantUpgrade(ctx, h, arch, s, b, media, trust, j); err != nil {
			return err
		}
	}
	if j.Phase == upgradeSwitch {
		if err = c.switchTenantUpgrade(ctx, h, arch, j); err != nil {
			return err
		}
	}
	return c.commitTenantUpgrade(ctx, h, arch, b, j)
}

func (c *command) stageTenantUpgrade(ctx context.Context, h tenantUpgradeHost, arch string, s *installState, b *Bundle, media signedMedia, trust updates.Trust, j *tenantUpgradeState) error {
	// Nothing has been switched: the installation, and with it the program
	// that runs stage, must still be the verified old release.
	if s.Version != j.From || s.Manifest != j.FromManifest || !c.tenantLayout(ctx, h, arch, true) || !c.sameUnits(b) {
		return errTenantLayout
	}
	if p := media.proof; p != nil && p.Generation > trust.Generation() {
		if c.host.write(updates.RotationPath, jsonFile(p.Rotation), 0o644, rootOwner) != nil {
			return errTenantUpgradeWrite
		}
	}
	if c.placeRelease(b) != nil || c.recordReleaseSignature(b.Version, media.proof) != nil {
		return errTenantUpgradeWrite
	}
	if err := c.prepareUpgradeCopy(ctx, h, tenantUpgradeCopy(j.From, j.Target, j.Archive)); err != nil {
		return err
	}
	if !c.tenantLayout(ctx, h, arch, true) {
		return errTenantLayout
	}
	// From here vernimpd may have acted: a rollback has to ask the old program.
	if j.Phase == upgradePrepare {
		j.Phase = upgradeStage
		if err := c.writeTenantUpgrade(j); err != nil {
			return err
		}
	}
	if c.runUpgradeStep(ctx, h, upgradeStage, j) != nil {
		return errors.New("the offline upgrade stage failed or could not be confirmed; nothing was switched. Keep services stopped, inspect the service journal and rerun the same tenant-upgrade command, or roll back with --rollback")
	}
	j.Phase = upgradeSwitch
	return c.writeTenantUpgrade(j)
}

func (c *command) switchTenantUpgrade(ctx context.Context, h tenantUpgradeHost, arch string, j *tenantUpgradeState) error {
	s, err := c.betweenReleases(ctx, h, j)
	if err != nil {
		return err
	}
	// Forward order is link, then inventory: an inventory ahead of the link
	// is not a state this step leaves.
	if link, _ := h.inspect(current); s.Version == j.Target && link.target != path.Join("releases", j.Target) {
		return errTenantLayout
	}
	files, err := placedRelease(h, arch, j.Target, j.Manifest)
	if err != nil {
		return err
	}
	if err = c.moveInstallation(h, s, j.Target, j.Manifest, files); err != nil {
		return err
	}
	c.rememberSwitch(j.From, j.FromManifest, j.Target, j.Manifest)
	j.Phase = upgradeCommit
	return c.writeTenantUpgrade(j)
}

// resumeForward leaves a refused rollback for the forward way only when the
// new program, read-only, confirms the old stop was consumed for exactly this
// upgrade. Before that the installation must still be the target in full.
func (c *command) resumeForward(ctx context.Context, h tenantUpgradeHost, arch string, b *Bundle, j *tenantUpgradeState) error {
	s, err := c.state()
	if err != nil || s == nil || s.Version != j.Target || s.Manifest != j.Manifest ||
		!c.tenantLayout(ctx, h, arch, true) || !c.sameUnits(b) {
		return errTenantRollbackOpen
	}
	if link, err := h.inspect(current); err != nil || link.target != path.Join("releases", j.Target) {
		return errTenantRollbackOpen
	}
	if _, err = placedRelease(h, arch, j.Target, j.Manifest); err != nil {
		return errTenantRollbackOpen
	}
	if c.prepareUpgradeCopy(ctx, h, tenantUpgradeCopy(j.From, j.Target, j.Archive)) != nil ||
		c.runUpgradeStep(ctx, h, upgradeForwardOnly, j) != nil {
		return errTenantRollbackOpen
	}
	j.Phase = upgradeCommit
	return c.writeTenantUpgrade(j)
}

func (c *command) commitTenantUpgrade(ctx context.Context, h tenantUpgradeHost, arch string, b *Bundle, j *tenantUpgradeState) error {
	s, err := c.state()
	if err != nil || s == nil || s.Version != j.Target || s.Manifest != j.Manifest ||
		!c.tenantLayout(ctx, h, arch, true) || !c.sameUnits(b) {
		return errTenantLayout
	}
	if c.runUpgradeStep(ctx, h, upgradeCommit, j) != nil {
		return errors.New("the upgrade commit failed or could not be confirmed; the new release is in place but not confirmed. Keep services stopped, inspect the service journal and rerun the same tenant-upgrade command, or roll back with --rollback")
	}
	if err = c.refreshTenantDrop(ctx, h); err != nil {
		return err
	}
	if err = c.finishTenantUpgrade(ctx, h); err != nil {
		return err
	}
	c.say("Tenant service changed from %s to %s. The service remains disabled and stopped. The cold copy stays in %s. Verify the effective unit before starting it.\n", j.From, j.Target, tenantUpgradeCopy(j.From, j.Target, j.Archive))
	return nil
}

// rollbackTenantUpgrade is asked for explicitly. Once the link names the
// target, the new program decides whether the way back is still open and
// restores; only then do link and inventory return. Before the link moved no
// new program has run, and nothing is restored. The old program then checks
// its data in full and releases its claim.
func (c *command) rollbackTenantUpgrade(ctx context.Context, h tenantUpgradeHost, arch string, j *tenantUpgradeState) error {
	copyDir := tenantUpgradeCopy(j.From, j.Target, j.Archive)
	if j.Phase == upgradePrepare {
		// stage was never asked for: vernimpd has not acted, and only the
		// placed release and an empty copy directory may exist.
		s, err := c.betweenReleases(ctx, h, j)
		if link, e := h.inspect(current); err != nil || e != nil || s.Version != j.From || link.target != path.Join("releases", j.From) {
			return errTenantLayout
		}
		if err = c.finishTenantUpgrade(ctx, h); err != nil {
			return err
		}
		c.say("Tenant upgrade to %s abandoned before the service was asked to act; %s remains installed. The service remains disabled and stopped.\n", j.Target, j.From)
		return nil
	}
	if j.Phase != upgradeCancel {
		s, err := c.betweenReleases(ctx, h, j)
		if err != nil {
			return err
		}
		link, err := h.inspect(current)
		if err != nil {
			return errTenantLayout
		}
		newProgram := link.target == path.Join("releases", j.Target)
		// systemd refuses a unit whose writable path is missing.
		if err = c.prepareUpgradeCopy(ctx, h, copyDir); err != nil {
			return err
		}
		// A commit can have completed although its answer was lost. The new
		// program confirms that read-only; then there is no way back.
		if newProgram && s.Version == j.Target && s.Manifest == j.Manifest {
			if _, err = placedRelease(h, arch, j.Target, j.Manifest); err != nil {
				return err
			}
			if c.runUpgradeStep(ctx, h, upgradeConfirm, j) == nil {
				if err = c.refreshTenantDrop(ctx, h); err != nil {
					return err
				}
				if err = c.finishTenantUpgrade(ctx, h); err != nil {
					return err
				}
				c.say("The upgrade to %s was already complete, so it is not rolled back. %s is installed. The service remains disabled and stopped. Verify the effective unit before starting it.\n", j.Target, j.Target)
				return nil
			}
		}
		if newProgram {
			if _, err = placedRelease(h, arch, j.Target, j.Manifest); err != nil {
				return err
			}
		}
		files, err := placedRelease(h, arch, j.From, j.FromManifest)
		if err != nil {
			return err
		}
		if j.Phase != upgradeRollback {
			j.Phase = upgradeRollback
			if err = c.writeTenantUpgrade(j); err != nil {
				return err
			}
		}
		if newProgram && c.runUpgradeStep(ctx, h, upgradeRollback, j) != nil {
			return errors.New("the rollback was refused, failed or could not be confirmed; nothing was switched back. Keep services stopped, inspect the service journal and rerun the same command with --rollback")
		}
		if err = c.moveInstallation(h, s, j.From, j.FromManifest, files); err != nil {
			return err
		}
		j.Phase = upgradeCancel
		if err = c.writeTenantUpgrade(j); err != nil {
			return err
		}
	}
	s, err := c.state()
	if err != nil || s == nil || s.Version != j.From || s.Manifest != j.FromManifest || !c.tenantLayout(ctx, h, arch, true) {
		return errTenantLayout
	}
	if err = c.prepareUpgradeCopy(ctx, h, copyDir); err != nil {
		return err
	}
	if c.runUpgradeStep(ctx, h, upgradeCancel, j) != nil {
		return errors.New("the old release did not confirm its data after the rollback; keep services stopped, inspect the service journal and rerun the same command with --rollback")
	}
	if err = c.finishTenantUpgrade(ctx, h); err != nil {
		return err
	}
	c.say("Tenant upgrade to %s rolled back; %s is installed again. The service remains disabled and stopped. Verify the effective unit before starting it.\n", j.Target, j.From)
	return nil
}

// refreshTenantDrop replaces the drop-in of an earlier release after the new
// release has confirmed its data. From then on there is no way back, so the
// old program never runs under the new drop-in.
func (c *command) refreshTenantDrop(ctx context.Context, h tenantUpgradeHost) error {
	local, err := c.tenantLocal()
	if err != nil {
		return errTenantLayout
	}
	if tenantDropIs(h, tenantDropText(local)) {
		return nil
	}
	if !tenantDropIs(h, tenantDropBefore(local)) || !tenantStopped(ctx, h, true) {
		return errTenantLayout
	}
	if h.write(tenantDrop, []byte(tenantDropText(local)), 0o644, rootOwner) != nil || !tenantDropIs(h, tenantDropText(local)) ||
		h.control(ctx, "daemon-reload", "") != nil || !tenantStopped(ctx, h, true) {
		return errTenantUpgradeWrite
	}
	return nil
}

// loadTenantDrop completes a replacement that was interrupted before systemd
// read the new drop-in. Any other difference stays a refusal of the layout.
func (c *command) loadTenantDrop(ctx context.Context, h tenantUpgradeHost, j *tenantUpgradeState) error {
	local, err := c.tenantLocal()
	if err != nil {
		return errTenantLayout
	}
	if j.Phase != upgradeCommit && j.Phase != upgradeRollback || h.tenantManager(ctx, true) || !tenantDropIs(h, tenantDropText(local)) {
		return nil
	}
	if h.control(ctx, "daemon-reload", "") != nil {
		return errTenantUpgradeWrite
	}
	return nil
}

func (c *command) finishTenantUpgrade(ctx context.Context, h tenantUpgradeHost) error {
	if !tenantStopped(ctx, h, true) || c.host.remove(tenantUpgradeJournal, false) != nil {
		return errTenantUpgradeWrite
	}
	if _, err := c.host.inspect(tenantUpgradeJournal); !errors.Is(err, fs.ErrNotExist) {
		return errTenantUpgradeWrite
	}
	return nil
}

func (c *command) emptyOrAbsent(dir string) bool {
	if _, err := c.host.inspect(dir); errors.Is(err, fs.ErrNotExist) {
		return true
	}
	empty, err := c.host.empty(dir)
	return err == nil && empty
}
