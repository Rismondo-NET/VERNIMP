package installer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

const (
	pending     = "pending-init"
	initialized = "initialized"
	installed   = "installed"
	removing    = "removing"
	purging     = "purging"
	removed     = "removed"
)

var instancePattern = regexp.MustCompile(`^inst_[a-z0-9]+$`)

type installState struct {
	// Resume a fresh preparation without enabling maintenance between
	// bootstrap and offline conversion. Cleared on completed install.
	PreparingTenant bool   `json:"preparing_tenant,omitempty"`
	Version         string `json:"version"`
	Manifest        string `json:"manifest_sha256"`
	Phase           string `json:"phase"`
	Instance        string `json:"instance_id,omitempty"`
	DataIdentity    string `json:"data_identity,omitempty"`
	DataCleared     bool   `json:"purge_data_cleared,omitempty"`
	Forced          bool   `json:"forced_unsupported"`
	// AllowDirty records that the operator declared this a lab installation with
	// --allow-dirty when it was installed. Only such an installation accepts a
	// release built from uncommitted changes.
	AllowDirty bool     `json:"allow_dirty,omitempty"`
	Answers    Answers  `json:"answers"`
	Files      []string `json:"release_files,omitempty"`
	// Firewall is the rule the person agreed to, recorded before anything is
	// done. A removal takes it back.
	Firewall *firewallRule `json:"firewall,omitempty"`
	// Unfinished is what is still to do once the console runs. The next run
	// does it. It is absent on a finished installation.
	Unfinished []string `json:"unfinished,omitempty"`
	// Restore is a confirmed restore of a backup, until its console answers.
	Restore *restoreRecord `json:"restore,omitempty"`
	// Prepared is the folder of a restore that was not confirmed. The next
	// restore or removal deletes it.
	Prepared string `json:"restore_prepared,omitempty"`
	// Units are still to be switched on after a restore that was given up.
	Units []formerUnit `json:"units_to_return,omitempty"`
}

const (
	openPort = "firewall"
	giveLink = "link"
)

func (s *installState) owes(what string) bool { return slices.Contains(s.Unfinished, what) }

func (s *installState) owe(what string) {
	if !s.owes(what) {
		s.Unfinished = append(s.Unfinished, what)
	}
}

func (s *installState) settle(what string) {
	s.Unfinished = slices.DeleteFunc(s.Unfinished, func(u string) bool { return u == what })
}

func (c *command) state() (*installState, error) {
	// Check an existing config directory before drawing conclusions from any
	// of its children, even when the state file appears to be absent.
	if _, err := c.host.inspect(configDir); err == nil {
		if err := c.host.trustedParent(statePath); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	raw, err := c.host.readTrusted(statePath, maxManifest, rootPrivate("installer state is not a root-owned private file"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s installState
	if decode(raw, &s) != nil || !versionPattern.MatchString(s.Version) || !hashPattern.MatchString(s.Manifest) || !slices.Contains([]string{pending, initialized, installed, restoring, removing, purging, removed}, s.Phase) || s.Answers.validate() != nil || s.Instance != "" && !instancePattern.MatchString(s.Instance) || slices.Contains([]string{initialized, installed}, s.Phase) && (s.Instance == "" || s.DataIdentity == "") || s.Phase == purging && s.Instance != "" && s.DataIdentity == "" {
		return nil, errors.New("installer state is invalid; inspect it before proceeding")
	}
	_, _, validData := dataIdentity(s.DataIdentity)
	if (s.DataIdentity != "" && !validData) || (s.DataCleared && s.Phase != purging) {
		return nil, errors.New("installer data identity or purge checkpoint is invalid")
	}
	if s.Firewall != nil && !s.Firewall.valid() || slices.ContainsFunc(s.Unfinished, func(u string) bool { return u != openPort && u != giveLink }) || s.owes(openPort) && s.Firewall == nil {
		return nil, errors.New("installer state is invalid; inspect it before proceeding")
	}
	if s.Phase == restoring && s.Restore == nil || s.Restore != nil && !s.Restore.valid(s.Answers.DataDir) || s.Prepared != "" && !restoreFolder(s.Answers.DataDir, s.Prepared) || slices.ContainsFunc(s.Units, foreignUnit) {
		return nil, errors.New("installer state is invalid; inspect it before proceeding")
	}
	for _, name := range s.Files {
		if !releasePath(name) {
			return nil, errors.New("installer state has an unsafe release path")
		}
	}
	return &s, nil
}

func jsonFile(value any) []byte {
	b, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		panic(err)
	} // Only fixed structs of JSON fields are passed.
	return append(b, '\n')
}

// caCertificate reads the installed public CA, a file only root may write.
func (c *command) caCertificate() ([]byte, error) {
	return c.host.readTrusted(caPath, 1<<16, func(st fileState) error {
		if st.owner.uid != 0 || !st.mode.IsRegular() || st.mode.Perm()&0o022 != 0 || st.links != 1 {
			return errors.New("the internal CA certificate file is unsafe; inspect it before continuing")
		}
		return nil
	})
}

func (c *command) save(s *installState) error {
	data := jsonFile(s)
	if len(data) > maxManifest {
		return errors.New("installer state exceeds its size limit")
	}
	return c.host.write(statePath, data, 0o600, rootOwner)
}

const overrideMarker = "Installation proceeded with --force-unsupported after a host support check failed.\n"

func (c *command) ensureOverrideMarker(s *installState, service owner) error {
	if !s.Forced {
		return nil
	}
	return c.ensureFile(forcedPath, []byte(overrideMarker), 0o640, owner{0, service.gid}, false)
}

func (c *command) ensureFile(name string, data []byte, mode fs.FileMode, own owner, replace bool) error {
	old, err := c.host.read(name, maxFile)
	if errors.Is(err, fs.ErrNotExist) {
		return c.host.write(name, data, mode, own)
	}
	if err != nil {
		return err
	}
	if !bytes.Equal(old, data) {
		if !replace {
			return fmt.Errorf("%s differs from the installation plan; nothing will overwrite it", name)
		}
		return c.host.write(name, data, mode, own)
	}
	return c.host.metadata(name, mode, own)
}

func executable(name string) fs.FileMode {
	if linuxAgentArch(name) != "" {
		return 0o755
	}
	if name == "vernimpd" || name == "vernimp-installer" || name == "vernimp-updater" || name == "deploy/install.sh" {
		return 0o755
	}
	return 0o644
}

func (c *command) copyRelease(b *Bundle, fresh bool) error {
	if err := c.placeRelease(b); err != nil {
		return err
	}
	if err := c.host.link(current, path.Join("releases", b.Version)); err != nil {
		return err
	}
	c.rememberReleases(releaseHistory{b.Version: {Manifest: b.Digest()}}, fresh)
	return nil
}

// placeRelease copies a verified bundle beside the current one without
// switching to it. Existing files are compared, never overwritten.
func (c *command) placeRelease(b *Bundle) error {
	releaseDir := path.Join(releases, b.Version)
	for _, d := range []string{optDir, releases, releaseDir} {
		if err := c.host.mkdir(d, 0o755, rootOwner); err != nil {
			return err
		}
	}
	names := make([]string, 0, len(b.Files)+1)
	for name := range b.Files {
		names = append(names, name)
	}
	slices.Sort(names)
	names = append(names, manifestName)
	for _, name := range names {
		parts := strings.Split(name, "/")
		dir := releaseDir
		for _, part := range parts[:len(parts)-1] {
			dir = path.Join(dir, part)
			if err := c.host.mkdir(dir, 0o755, rootOwner); err != nil {
				return err
			}
		}
		data, err := b.read(name)
		if err != nil {
			return err
		}
		if err := c.ensureFile(path.Join(releaseDir, name), data, executable(name), rootOwner, false); err != nil {
			return err
		}
	}
	local, err := c.host.installedBundle(releaseDir, b.Arch)
	if err != nil {
		return err
	}
	defer local.Close()
	if local.Digest() != b.Digest() {
		return errors.New("the copied release does not match the verified source manifest")
	}
	return nil
}

// RenderUnit adapts a release unit file to the recorded data directory. The
// installer and the updater both use it, so a refreshed unit is byte for byte
// what a fresh install would write.
func RenderUnit(name string, data []byte, dir string) ([]byte, error) {
	if name == units[2] || name == UpdaterService || name == UpdaterPath || dir == defaultData {
		return data, nil
	}
	const work = "WorkingDirectory=/var/lib/vernimp"
	const state = "StateDirectory=vernimp"
	s := strings.ReplaceAll(string(data), "\r\n", "\n")
	if !strings.Contains(s, "\n"+work+"\n") || !strings.Contains(s, "\n"+state+"\n") {
		return nil, errors.New("the unit cannot be rendered for a custom data directory")
	}
	s = strings.Replace(s, "\n"+work+"\n", "\nWorkingDirectory="+dir+"\n", 1)
	s = strings.Replace(s, "\n"+state+"\n", "\nReadWritePaths="+dir+"\n", 1)
	s = strings.Replace(s, "\nStateDirectoryMode=0750\n", "\n", 1)
	if name == units[1] {
		if !strings.Contains(s, " -out /var/lib/vernimp/backups ") {
			return nil, errors.New("backup unit has no known output-directory directive")
		}
		s = strings.Replace(s, " -out /var/lib/vernimp/backups ", " -out "+dir+"/backups ", 1)
	}
	return []byte(s), nil
}

func plannedUnit(b *Bundle, name, dataDir string) ([]byte, error) {
	data, err := b.read("deploy/" + name)
	if err != nil {
		return nil, err
	}
	return RenderUnit(name, data, dataDir)
}

func (c *command) writeUnits(b *Bundle, dataDir string) error {
	for _, name := range units {
		if b.Files["deploy/"+name] == "" && slices.Contains(units[3:], name) {
			continue
		}
		data, err := plannedUnit(b, name, dataDir)
		if err != nil {
			return err
		}
		if err := c.ensureFile(unitDir+name, data, 0o644, rootOwner, true); err != nil {
			return err
		}
	}
	return nil
}

func (c *command) layout(s *installState, service owner) error {
	dir := s.Answers.DataDir
	if s.DataIdentity == "" {
		if err := c.checkUnrecordedData(dir); err != nil {
			return err
		}
	} else if err := c.checkDataIdentity(dir, s); err != nil {
		return err
	}
	if err := c.host.mkdir(configDir, 0o750, owner{0, service.gid}); err != nil {
		return err
	}
	if s.Instance == "" {
		// Only transfer ownership after initialization and its identity are durable.
		if err := c.host.mkdir(dir, 0o700, rootOwner); err != nil {
			return err
		}
		if s.DataIdentity == "" {
			st, err := c.host.inspect(dir)
			if err != nil {
				return err
			}
			if err := c.markData(dir, st, s); err != nil {
				return err
			}
			return c.save(s)
		}
		return nil
	}
	return c.host.metadata(dir, 0o750, service)
}

// checkDirty refuses a release built from uncommitted changes unless the
// installation was declared a lab installation. The declaration is made once,
// at the first install, and recorded in root's state; a production installation
// refuses such a release outright, whatever flag is passed later.
func (c *command) checkDirty(s *installState, b *Bundle) error {
	if !b.Dirty {
		return nil
	}
	if s != nil {
		if s.AllowDirty {
			return nil
		}
		return fmt.Errorf("release %s was built from uncommitted changes (digest %s) and this installation was not installed as a lab installation; a production installation refuses it", b.Version, b.DirtyDigest)
	}
	if c.allowDirty {
		return nil
	}
	return fmt.Errorf("release %s was built from uncommitted changes (digest %s); it is for lab hosts only. Install a clean release, or pass --allow-dirty to declare this a lab installation", b.Version, b.DirtyDigest)
}

func switchedRelease(
	s *installState, b *Bundle) bool {
	return s.Version != b.Version || s.Manifest != b.Digest()
}

func checkInstallRelease(s *installState, b *Bundle) error {
	if !switchedRelease(s, b) {
		return nil
	}
	if s.Phase == removed {
		parts := func(v string) []string {
			base, _, _ := strings.Cut(v, "-")
			return strings.Split(base, ".")
		}
		old, next := parts(s.Version), parts(b.Version)
		for i, o := range old {
			a, _ := strconv.Atoi(o)
			b, _ := strconv.Atoi(next[i])
			if b > a {
				return nil
			}
			if b < a {
				return errors.New("this host records a different release; an older version cannot replace it after uninstall")
			}
		}
		if strings.Contains(s.Version, "-dev.") && !strings.Contains(b.Version, "-dev.") {
			return nil
		}
		return errors.New("this host records a different release; only a strictly newer version can replace it after uninstall")
	}
	return errors.New("this host records a different release; install does not update or replace it before uninstall")
}

func releaseInventory(b *Bundle) []string {
	files := make([]string, 0, len(b.Files))
	for name := range b.Files {
		files = append(files, name)
	}
	slices.Sort(files)
	return files
}

// installPlan is how a new installation deals with the person in front of it.
type installPlan struct {
	reviewKept bool // confirm a guided reinstall over retained data
	ask        bool // show the summary and require yes
	firewall   bool // the port may be opened without asking
}

func (c *command) install(ctx context.Context, i systemInfo, b *Bundle, candidate Answers, named settingsAnswers, explicit, force bool, initial *installState, prepareTenant bool, plan installPlan) error {
	check := func(s *installState) (Answers, error) {
		if s == nil {
			if err := c.checkDirty(nil, b); err != nil {
				return Answers{}, err
			}
			return candidate, nil
		}
		if s.Phase == removing || s.Phase == purging {
			return Answers{}, errors.New("an uninstall is unfinished; finish it before installing")
		}
		if err := c.checkDirty(s, b); err != nil {
			return Answers{}, err
		}
		if err := checkInstallRelease(s, b); err != nil {
			return Answers{}, err
		}
		recorded, err := c.readSettings()
		if err != nil {
			return Answers{}, err
		}
		// A non-purging uninstall retains the preparation intent. Reinstall
		// must still pass checkRemoved and keep maintenance disabled.
		if prepareTenant && (s.Phase != pending && s.Phase != initialized && s.Phase != removed || recorded.UpdateRepository != "") {
			return Answers{}, errTenantLayout
		}
		// Until the installation is finished its address and names may change:
		// the server can have another address after an interruption.
		answers := s.Answers
		if explicit && s.Phase != installed {
			answers.Listen, answers.AllowedHosts = candidate.Listen, candidate.AllowedHosts
		}
		if explicit && (!reflect.DeepEqual(candidate, answers) || !named.apply(recorded).equal(recorded)) {
			return Answers{}, errors.New(differing(candidate, answers, s.Phase == installed))
		}
		scan, err := c.readScanSettings()
		if err != nil {
			return Answers{}, err
		}
		if named.ScanAllowCIDRs != nil {
			// A retained configuration may predate the separate scan record.
			// Compare the policy in use without adopting or changing it.
			if s.Instance != "" {
				cfg, err := c.retainedConfig()
				if err != nil {
					return Answers{}, err
				}
				scan = cfg.ScanAllowCIDRs
			}
			current, err := normalizedScan(scan)
			if err != nil || !slices.Equal(current, named.ScanAllowCIDRs) {
				return Answers{}, errors.New("answers differ from the installed scan_allow_cidrs. Use reconfigure to change it")
			}
		}
		return answers, nil
	}
	a, err := check(initial)
	if err != nil {
		return err
	}
	var forced bool
	var rule *firewallRule
	if initial == nil && plan.ask {
		a, forced, rule, err = c.reviewPlan(ctx, i, b, a, named, force, plan.firewall)
		if err != nil {
			return err
		}
		candidate = a // the locked recheck must use the reviewed answers
	} else {
		forced, err = c.preflight(ctx, i, b, a, named, initial, force)
		if err != nil {
			return err
		}
		// What was agreed before an interruption is looked at again: the firewall may
		// be off by now, the port open, or the address another one.
		place := c.inUse(a)
		if place.Listen != a.Listen && initial != nil && initial.Phase == installed {
			// The service wrote that record. While it runs, a port is opened only
			// where its console really answers.
			if ca, err := c.caCertificate(); err != nil {
				place = a
			} else if _, err := c.host.consoleLeaf(ctx, c.clk, place, ca, b.Version); err != nil {
				place = a
			}
		}
		rule, err = c.planFirewall(ctx, place, plan.ask, plan.firewall || initial != nil && initial.owes(openPort))
		if err != nil {
			return err
		}
	}
	if initial != nil && initial.Phase == installed && strings.HasPrefix(initial.DataIdentity, "marker:") {
		if err := c.checkDataIdentity(a.DataDir, initial); err != nil {
			return err
		}
		return c.alreadyInstalled(ctx, initial, b.Version, rule)
	}
	if plan.reviewKept && initial != nil && initial.Phase == removed {
		c.say("Reinstall VERNIMP %s in %s.\nKeep %s, its key and data in %s.\n", b.Version, optDir, configDir, a.DataDir)
		c.say("Start VERNIMP on HTTPS %s.\n", a.Listen)
		if prepareTenant {
			c.say("Automatic backups and updates stay off.\n")
		} else {
			c.say("Enable daily backups and the updater.\n")
		}
		if rule != nil {
			c.say("%s opens port %d %s.\n", rule.Tool, rule.Port, rule.scope())
		} else {
			c.say("No new firewall rule.\n")
		}
		if switchedRelease(initial, b) {
			c.say("Replacing %s. Verify your backup and key first.\nGoing back requires restoring the older backup.\n", initial.Version)
		}
		yes, err := c.yesNo("Continue with kept data? [y/N]: ", false)
		if err != nil {
			return err
		}
		if !yes {
			return errStopped
		}
	}
	if initial != nil {
		c.say("Continuing the installation of VERNIMP %s.\n", b.Version)
	}
	lock, err := c.host.lock()
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := c.requireCombinedService(); err != nil {
		return err
	}
	s, err := c.state()
	if err != nil {
		return err
	}
	var rotation *updates.Rotation
	if c.media != nil {
		trust, err := c.installTrust(s)
		if err != nil {
			return err
		}
		if err := c.media.verify(trust); err != nil {
			return err
		}
		if p := c.media.proof; p != nil && p.Generation > trust.Generation() {
			rotation = p.Rotation
		}
	}
	a, err = check(s)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(initial, s) {
		return errors.New("installer state changed during preflight; rerun to observe the new state")
	}
	if s != nil && s.Phase == installed {
		if err := c.noInterruptedUpdate(); err != nil {
			return err
		}
		if err := c.upgradeDataIdentity(s); err != nil {
			return err
		}
		if err := c.save(s); err != nil {
			return err
		}
		c.say("Recorded the persistent data identity.\n")
		return c.alreadyInstalled(ctx, s, b.Version, rule)
	}
	if s == nil {
		// Recheck ownership before recording responsibility for these paths.
		if _, err := c.preflightLocked(ctx, a); err != nil {
			return err
		}
		c.changed = true
		c.say("Installing VERNIMP %s.\n", b.Version)
		c.detail("Recording fresh-install intent.\n")
		if err := c.host.mkdir(configDir, 0o750, rootOwner); err != nil {
			return err
		}
		s = &installState{Version: b.Version, Manifest: b.Digest(), Phase: pending, Forced: forced, AllowDirty: c.allowDirty && b.Dirty, Answers: a, Files: releaseInventory(b)}
		s.PreparingTenant = prepareTenant
		if err := c.agree(ctx, s, rule); err != nil {
			return err
		}
		// Recorded before the intent, so that a resume without --answers still
		// writes them. A record left by an earlier installation is replaced.
		if previous, err := c.readScanSettings(); err != nil {
			return err
		} else if previous != nil || named.ScanAllowCIDRs != nil {
			if err := c.writeScanSettings(named.ScanAllowCIDRs); err != nil {
				return err
			}
		}
		if set, err := c.freshSettings(named); err != nil {
			return err
		} else if set != nil {
			if err := c.writeSettings(*set); err != nil {
				return err
			}
		}
		if err := c.save(s); err != nil {
			return err
		}
	} else {
		if s.Phase == removed {
			if err := c.checkRemoved(ctx, s, b); err != nil {
				return err
			}
			if err := c.retireJournal(); err != nil {
				return err
			}
			s.Version, s.Manifest, s.Files = b.Version, b.Digest(), releaseInventory(b)
			s.Phase = pending
			if s.Instance != "" {
				s.Phase = initialized
			}
		}
		if err := c.agree(ctx, s, rule); err != nil {
			return err
		}
		s.Forced = s.Forced || forced
		if err := c.save(s); err != nil {
			return err
		}
	}
	c.changed = true
	if err := c.managedUnits(ctx); err != nil {
		return err
	}
	if err := c.readdress(ctx, s, a); err != nil {
		return err
	}
	c.say("Ensuring service account and directories.\n")
	service, found, err := c.host.account(ctx)
	if err != nil {
		return err
	}
	if !found {
		if err := c.host.createAccount(ctx, a.DataDir); err != nil {
			return err
		}
		service, found, err = c.host.account(ctx)
		if err != nil || !found {
			return errors.New("service account creation could not be confirmed; inspect the account and rerun")
		}
	}
	if err := c.layout(s, service); err != nil {
		return err
	}
	if rotation != nil {
		if err := c.host.write(updates.RotationPath, jsonFile(rotation), 0o644, rootOwner); err != nil {
			return err
		}
	}
	if err := c.ensureOverrideMarker(s, service); err != nil {
		return err
	}
	if err := c.installUpdater(b, service); err != nil {
		return err
	}
	c.say("Installing verified files, settings and systemd units.\n")
	if err := c.copyRelease(b, s.Instance == ""); err != nil {
		return err
	}
	if c.media != nil {
		if err := c.recordReleaseSignature(b.Version, c.media.proof); err != nil {
			return err
		}
	}
	cfg := a.config()
	if s.Instance == "" {
		set, err := c.readSettings()
		if err != nil {
			return err
		}
		set.applyTo(&cfg)
		cfg.PreparingTenants = prepareTenant
		if cfg.ScanAllowCIDRs, err = c.readScanSettings(); err != nil {
			return err
		}
		if err := c.ensureFile(configPath, jsonFile(cfg), 0o640, owner{0, service.gid}, false); err != nil {
			return err
		}
	} else if err := c.checkRetained(a); err != nil {
		// Readiness and unit layout must still refer to the retained installation.
		return err
	}
	if err := c.writeUnits(b, a.DataDir); err != nil {
		return err
	}
	if err := c.host.control(ctx, "daemon-reload", ""); err != nil {
		return err
	}

	if prepareTenant {
		cfg, err := c.retainedConfig()
		if err != nil || cfg.UpdateRepository != "" || cfg.Database != defaultData+"/"+dbName {
			return errTenantLayout
		}
		for _, name := range []string{units[2], UpdaterService, UpdaterPath} {
			u, err := c.host.unit(ctx, name)
			if err != nil || u.load != "loaded" || u.fragment != unitDir+name || u.active != "inactive" || u.enabled != "disabled" {
				return errTenantLayout
			}
		}
	}

	if s.Instance == "" {
		main, err := c.host.unit(ctx, units[0])
		if err != nil || !main.stopped() {
			return errors.New("the server is not confirmed stopped; do not initialize a running installation")
		}
		c.say("Initializing the instance.\n")
		identity, token, err := c.host.initialize(ctx, cfg, initRun{out: plainWriter{c.out}, details: c.detailWriter(), clk: c.clk, version: b.Version})
		if err != nil {
			return err
		}
		c.token, c.tokenUntil = token, c.clk.Now().Add(app.InitTokenLifetime)
		if !instancePattern.MatchString(identity.InstanceID) || len(identity.CAPEM) == 0 {
			return errors.New("init did not return a usable instance identity")
		}
		if err := c.ensureFile(caPath, identity.CAPEM, 0o644, rootOwner, false); err != nil {
			return err
		}
		if err := c.host.mkdir(path.Join(a.DataDir, "backups"), 0o750, service); err != nil {
			return err
		}
		// Hand over only known regular files, while the parent is still root-only.
		for _, tail := range []string{"", ".lock", ".audit-anchor", "-wal", "-shm", "-journal"} {
			p := cfg.Database + tail
			if _, err := c.host.inspect(p); errors.Is(err, fs.ErrNotExist) && tail != "" {
				continue
			} else if err != nil {
				return err
			}
			if err := c.host.metadata(p, 0o600, service); err != nil {
				return err
			}
		}
		s.Instance, s.Phase = identity.InstanceID, initialized
		if err := c.save(s); err != nil {
			return err
		}
		if err := c.layout(s, service); err != nil {
			return err
		}
	}
	ca, err := c.caCertificate()
	if err != nil {
		return err
	}
	c.say("Starting the service and waiting until the console answers.\n")
	if err := c.enableStart(ctx, units[0]); err != nil {
		return err
	}
	bootstrap, err := c.waitReady(ctx, a, ca, b.Version)
	if err != nil {
		return fmt.Errorf("%w\nThe console must be able to use %s. %s", err, c.inUse(a).Listen, c.elsewhere(ctx))
	}
	if bootstrap && c.token.IsZero() {
		// The token of an interrupted run was never seen, or is already lost.
		if err := c.renewToken(ctx, a, ca, b.Version); errors.Is(err, app.ErrAdministratorExists) {
			bootstrap = false
		} else if err != nil {
			return err
		}
	}
	if !prepareTenant {
		if err := c.enableStart(ctx, units[2]); err != nil {
			return err
		}
	}
	if err := c.upgradeDataIdentity(s); err != nil {
		return err
	}
	if !prepareTenant && b.Files["vernimp-updater"] != "" {
		if err := c.host.control(ctx, "enable", UpdaterService); err != nil {
			return err
		}
		if err := c.enableStart(ctx, UpdaterPath); err != nil {
			return err
		}
	}
	s.Phase = installed
	s.PreparingTenant = false
	// From here on the console works; what follows only hands it over.
	if err := c.dropRemovalTool(); err != nil {
		return err
	}
	if bootstrap {
		s.owe(giveLink)
	}
	if err := c.save(s); err != nil {
		return err
	}
	c.running = true
	c.say("\nVERNIMP %s is running.\n", b.Version)
	if !bootstrap && initial != nil && initial.Instance != "" {
		c.say("The instance already has an administrator; sign in with that account at %s. No setup token was issued.\n", c.origin(ctx, a))
	} else if !bootstrap {
		c.say("The instance already has an administrator; sign in with that account at %s. No setup token is needed.\n", c.origin(ctx, a))
	}
	if prepareTenant {
		c.say("The public CA certificate is at %s. Automatic backups and updates are disabled. Keep a verified offline copy before conversion.\n", caPath)
	} else {
		c.detail("The public CA certificate is at %s; the backup timer is enabled.\n", caPath)
	}
	return c.settleRest(ctx, s, ca, bootstrap)
}

// readdress brings the configuration and the record of an unfinished
// installation to the address and names in a: those given now, else the
// recorded ones. Whatever an interruption left in the two files, the next run
// makes them agree.
func (c *command) readdress(ctx context.Context, s *installState, a Answers) error {
	var cfg serverConfig
	stale := false
	if _, err := c.host.inspect(configPath); err == nil {
		if cfg, err = c.retainedConfig(); err != nil {
			return err
		}
		stale = cfg.Listen != a.Listen || !slices.Equal(cfg.AllowedHosts, a.AllowedHosts)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if !stale && reflect.DeepEqual(a, s.Answers) {
		return nil
	}
	c.say("The console gets the address %s and the names %s.\n", a.Listen, strings.Join(a.AllowedHosts, ", "))
	if stale {
		if u, err := c.host.unit(ctx, units[0]); err != nil {
			return err
		} else if !u.stopped() {
			if err := c.host.control(ctx, "stop", units[0]); err != nil {
				return err
			}
		}
		cfg.Listen, cfg.AllowedHosts = a.Listen, a.AllowedHosts
		if err := c.host.write(configPath, jsonFile(cfg.Config), cfg.st.mode.Perm(), cfg.st.owner); err != nil {
			return err
		}
	}
	s.Answers = a
	return c.save(s)
}

// agree records the firewall rule a person said yes to, or that none is needed
// any more. There is one record: another rule in it is closed first, and as long
// as that fails it stays there and the new one is not opened.
func (c *command) agree(ctx context.Context, s *installState, rule *firewallRule) error {
	if rule != nil && s.Firewall != nil && *rule != *s.Firewall {
		if err := c.closeAgreedPort(ctx, s); err != nil {
			return err
		}
		if s.Firewall != nil {
			c.firewallNote, rule = rule.closedNote(), nil
		}
	}
	if rule == nil {
		s.settle(openPort)
		return nil
	}
	s.Firewall = rule
	s.owe(openPort)
	return nil
}

// settleRest does what is left once the console runs: it opens the agreed port
// and hands over the link. Each is struck off the record when it is done. The
// caller holds the installer lock when there is something to do.
func (c *command) settleRest(ctx context.Context, s *installState, ca []byte, bootstrap bool) error {
	var closed error
	if s.owes(openPort) {
		r := *s.Firewall
		if err := c.host.firewallPort(ctx, r, true); err != nil {
			closed = fmt.Errorf("VERNIMP is running, but %s did not open port %d. Open it yourself: %s\nOr run the same command again", r.Tool, r.Port, r.shown(true))
		} else {
			c.say("%s opened port %d %s.\n", r.Tool, r.Port, r.scope())
			s.settle(openPort)
			if err := c.save(s); err != nil {
				return err
			}
		}
	}
	if s.owes(giveLink) {
		if bootstrap && c.token.IsZero() {
			// The token of an interrupted run was never seen.
			if err := c.renewToken(ctx, s.Answers, ca, s.Version); errors.Is(err, app.ErrAdministratorExists) {
				bootstrap = false
			} else if err != nil {
				return errors.Join(err, closed)
			}
		}
		if bootstrap {
			if err := c.handOver(ctx, s.Answers, ca, s.Version); err != nil {
				return errors.Join(fmt.Errorf("VERNIMP is running, but %w. Run the same command again, or make a new link with: sudo %s setup-link", err, installerCommand), closed)
			}
		}
		s.settle(giveLink)
		if err := c.save(s); err != nil {
			return errors.Join(err, closed)
		}
	}
	if c.firewallNote != "" {
		c.say("\n%s\n", c.firewallNote)
	}
	return closed
}

// alreadyInstalled answers a repeated installation. It succeeds only when the
// recorded version runs and answers, and after everything that an interrupted
// run left open is done. rule is a port to open that was agreed or asked for.
func (c *command) alreadyInstalled(ctx context.Context, s *installState, version string, rule *firewallRule) error {
	c.running = true
	u, err := c.host.unit(ctx, units[0])
	if err != nil {
		return err
	}
	if u.stopped() {
		return fmt.Errorf("VERNIMP %s is installed, but its service does not run. Start it with: sudo systemctl start %s", version, units[0])
	}
	ca, err := c.caCertificate()
	if err != nil {
		return err
	}
	bootstrap, err := c.waitReady(ctx, s.Answers, ca, version)
	if err != nil {
		return fmt.Errorf("VERNIMP %s is installed, but its console does not answer: %w", version, err)
	}
	unfinished := len(s.Unfinished) > 0
	if unfinished || rule != nil {
		lock, err := c.host.lock()
		if err != nil {
			return err
		}
		defer lock.Close()
		now, err := c.state()
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(now, s) {
			return errors.New("installer state changed in the meantime; run the same command again")
		}
		if err := c.requireCombinedService(); err != nil {
			return err
		}
		if err := c.noInterruptedUpdate(); err != nil {
			return err
		}
		if err := c.agree(ctx, s, rule); err != nil {
			return err
		}
		if err := c.save(s); err != nil {
			return err
		}
	}
	if unfinished {
		c.say("VERNIMP %s runs. What an interrupted run left open is done now.\n", version)
		return c.settleRest(ctx, s, ca, bootstrap)
	}
	c.say("VERNIMP %s is already installed and runs.\n", version)
	c.say("Newer versions are installed in the console, under Settings, Updates.\n")
	if bootstrap {
		c.say("It has no administrator yet. Make the link for the first one with: sudo %s setup-link\n", installerCommand)
	} else {
		c.say("Sign in at %s\n", c.origin(ctx, s.Answers))
	}
	return c.settleRest(ctx, s, ca, bootstrap)
}

// differing says which answers a repeated installation gives differently, and
// what to do.
func differing(asked, recorded Answers, finished bool) string {
	text, next := "the answers differ from the recorded installation", "Run the command again without them. Only the address and the names can still change before the installation is finished"
	if finished {
		next = "Run the command again without them; names are changed with: sudo " + installerCommand + " reconfigure"
	}
	for _, d := range []struct{ option, asked, recorded string }{
		{"--listen", asked.Listen, recorded.Listen},
		{"--names", strings.Join(asked.AllowedHosts, ", "), strings.Join(recorded.AllowedHosts, ", ")},
		{"--data-dir", asked.DataDir, recorded.DataDir},
	} {
		if d.asked != d.recorded {
			text += fmt.Sprintf("\n   %-11s %s is recorded, %s was given", d.option, d.recorded, d.asked)
		}
	}
	return text + ".\n" + next
}

func (c *command) checkRemoved(ctx context.Context, s *installState, b *Bundle) error {
	if err := c.managedUnits(ctx); err != nil {
		return err
	}
	if err := c.mustBeStopped(ctx); err != nil {
		return err
	}
	// An idle journal left by an earlier installer's uninstall does not block;
	// the switch retires it. One that is in flight does.
	if err := c.noInterruptedUpdate(); err != nil {
		return err
	}
	for _, name := range []string{current, s.Answers.DataDir + ".vernimp-purge"} {
		if _, err := c.host.inspect(name); !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%s is not confirmed absent after uninstall; inspect it before continuing", name)
		}
	}
	inbox := path.Join(updates.Directory, updates.Inbox)
	if _, err := c.host.inspect(inbox); err == nil {
		children, err := c.host.entries(inbox)
		if err != nil || len(children) != 0 {
			return errors.New("the retained updater inbox is not confirmed empty; inspect it before reinstalling")
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if switchedRelease(s, b) {
		dir := path.Join(releases, b.Version)
		if _, err := c.host.inspect(dir); !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("new release directory %s is not confirmed absent", dir)
		}
	}
	if s.DataIdentity != "" {
		if err := c.checkDataIdentity(s.Answers.DataDir, s); err != nil {
			return err
		}
	} else if err := c.checkUnrecordedData(s.Answers.DataDir); err != nil {
		return err
	}
	if s.Instance != "" {
		return c.checkRetained(s.Answers)
	}
	return nil
}

func (c *command) checkRetained(a Answers) error {
	rec, err := c.readNames()
	if err != nil {
		return err
	}
	if rec.Pending != nil {
		return ErrNamesUnfinished
	}
	cfg, err := c.retainedConfig()
	if err != nil {
		return err
	}
	if cfg.Listen != a.Listen {
		// The record decides about the address, and readdress writes it.
		cfg.Listen, cfg.AllowedHosts = a.Listen, a.AllowedHosts
	}
	if err := checkIdentity(cfg.Config, a); err != nil {
		return err
	}
	if !slices.Equal(cfg.AllowedHosts, a.AllowedHosts) {
		return fmt.Errorf("retained configuration has allowed_hosts %q, recorded %q; to record what is in the file run `vernimp-installer reconfigure --adopt`", cfg.AllowedHosts, a.AllowedHosts)
	}
	return nil
}

func (c *command) preflightLocked(ctx context.Context, a Answers) (bool, error) {
	if err := c.host.trustedParent(a.DataDir); err != nil {
		return false, err
	}
	for _, p := range []string{configPath, keyPath, caPath, optDir, a.DataDir, unitDir + units[0], unitDir + units[1], unitDir + units[2]} {
		if _, err := c.host.inspect(p); !errors.Is(err, fs.ErrNotExist) && !(p == optDir && c.emptyOwn(p)) {
			return false, fmt.Errorf("fresh-install path %s is not confirmed absent", p)
		}
	}
	if _, err := c.host.inspect(configDir); err == nil {
		if err := c.checkPreseededTrust(); err != nil {
			return false, err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	for _, name := range units {
		u, err := c.host.unit(ctx, name)
		if err != nil || u.load != "not-found" {
			return false, fmt.Errorf("systemd does not confirm that %s is absent", name)
		}
	}
	return true, nil
}

// emptyOwn says whether dir is an empty directory only root can write to, or
// holds only the record of a removal tool: what an interrupted removal leaves. Nothing in it can be overwritten or adopted.
func (c *command) emptyOwn(dir string) bool {
	st, err := c.host.inspect(dir)
	if err != nil || !st.mode.IsDir() || st.owner.uid != rootOwner.uid || st.mode.Perm()&0o022 != 0 {
		return false
	}
	names, err := c.host.entries(dir)
	names = slices.DeleteFunc(names, func(n string) bool { return path.Join(dir, n) == removalRecord })
	return err == nil && len(names) == 0
}

func (c *command) checkPreseededTrust() error {
	entries, err := c.host.entries(configDir)
	if err != nil {
		return err
	}
	pinned := false
	for _, name := range entries {
		switch name {
		case path.Base(updates.TrustPath), path.Base(updates.RotationPath):
			pinned = true
		case path.Base(historyPath), path.Base(writeTemp(historyPath)):
			// A damaged or unwritable cleanup record can outlive a purge.
			// Only releaseHistory may decide whether its contents are usable.
		case path.Base(scanSettingsPath):
			if _, err := c.readScanSettings(); err != nil {
				return err
			}
		case path.Base(writeTemp(scanSettingsPath)), path.Base(settingsPath), path.Base(writeTemp(settingsPath)), path.Base(writeTemp(statePath)):
			// A crash before fresh-install intent can leave these records.
		default:
			return errors.New("the existing configuration directory is not confirmed empty or limited to release trust files")
		}
	}
	if pinned {
		trust, err := c.releaseTrust()
		if err != nil || !trust.Available() {
			return updates.ErrTrust
		}
	}
	return nil
}

func (c *command) managedUnits(ctx context.Context) error {
	for _, name := range units {
		u, err := c.host.unit(ctx, name)
		if err != nil {
			return err
		}
		if u.load != "not-found" && u.fragment != unitDir+name {
			return fmt.Errorf("%s resolves outside the installer-managed unit path; inspect it before continuing", name)
		}
	}
	return nil
}

func (c *command) enableStart(ctx context.Context, name string) (result error) {
	defer func() {
		if result != nil && name == units[0] && ctx.Err() == nil {
			c.logTail(ctx)
		}
	}()
	u, err := c.host.unit(ctx, name)
	if err != nil {
		return err
	}
	if !u.wanted() {
		if err := c.host.control(ctx, "enable", name); err != nil {
			return err
		}
	}
	if u.stopped() {
		if err := c.host.control(ctx, "start", name); err != nil {
			return err
		}
	}
	u, err = c.host.unit(ctx, name)
	if err != nil || !u.wanted() || u.stopped() {
		return fmt.Errorf("cannot confirm %s was enabled and started; inspect systemd and rerun", name)
	}
	return nil
}

const readyLimit = 30 * time.Second

func (c *command) waitReady(ctx context.Context, a Answers, ca []byte, version string) (bool, error) {
	return c.waitReadyFor(ctx, readyLimit, a, ca, version)
}

func (c *command) waitReadyFor(ctx context.Context, limit time.Duration, a Answers, ca []byte, version string) (bool, error) {
	start := c.clk.Now()
	next := start.Add(5 * time.Second)
	for deadline := start.Add(limit); ; {
		if bootstrap, err := c.host.health(ctx, c.clk, a, ca, version); err == nil {
			return bootstrap, nil
		}
		now := c.clk.Now()
		if !now.Before(next) && c.outTerminal() {
			c.say("Waiting for verified HTTPS on %s (%s).\n", a.Listen, now.Sub(start).Round(time.Second))
			next = now.Add(5 * time.Second)
		}
		if !now.Before(deadline) {
			c.logTail(ctx)
			return false, cause.With(errors.New("HTTPS readiness could not be verified against the installed CA and version; see all log lines with: sudo journalctl -u vernimpd.service"), "installer_readiness_unverified", map[string]any{"version": version, "severity": "stop"})
		}
		if err := c.clk.Sleep(ctx, time.Second); err != nil {
			return false, err
		}
	}
}
