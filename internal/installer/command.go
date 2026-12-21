package installer

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path"
	"runtime"
	"slices"
	"strings"
	"syscall"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

const usage = `Usage: vernimp-installer COMMAND [flags]

  preflight     Read-only offline checks (--release DIR, --answers FILE, --force-unsupported,
                --allow-dirty).
  install       Install or resume (--release DIR, --answers FILE, --force-unsupported).
                --allow-dirty declares a lab installation that accepts a release built from
                uncommitted changes (+dirty); production installations refuse such releases.
                Requires --archive FILE --expect-sha256 HEX.
                With release signing keys configured, also requires --signature FILE.
  repair        Reconcile installed units, modes, ownership and the current link.
                --rebind-data binds the instance to its data directory after a restore or
                storage move (service stopped; type the instance ID).
  status        Report installed version, paths, systemd states and drift without writing.
  tenant-service Install the supervisor drop-in after offline conversion on Linux.
                 Requires stopped services and disabled triggers. Does not start the service.
  tenant-upgrade Change an installed tenant service to a newer stable release with the same
                 units (--archive FILE --expect-sha256 HEX, --signature FILE with signing keys,
                 --release DIR defaults to the current directory). Run the target's installer.
                 Requires stopped services, disabled triggers and /srv/vernimp-backup
                 matching the installation storage mode. Rerun the same command to resume. Does not start the service.
                 --rollback, with the same release and archive, returns an unfinished upgrade
                 to the old release if the service confirms the way back is still open.
  tenant-console ID Internal: converts to the tenant service with local storage after an
                 explicit console request. Started only by the updater; not for manual use.
  reconfigure   Change allowed_hosts, public_url, update_repository and device_allow_cidrs
                (--answers FILE, or a terminal), restarting vernimpd if it is running.
                --answers also accepts the optional host policy scan_allow_cidrs.
                --adopt records values edited by hand in the configuration, without changing it.
  uninstall     Remove units and releases, retaining configuration, data and key.
                --purge also removes managed configuration, data and key; type the instance ID.
  verify-release Verify an archive offline (--archive FILE --expect-sha256 HEX).
                 With release signing keys configured, also requires --signature FILE.
                 Use --trust FILE for independently obtained public pins and --rotation FILE
                 for the latest recovery-signed publisher rotation.
                 Add --release DIR to check unpacked files, optionally --arch amd64|arm64.

The listen address must be in allowed_hosts, and first. --allow-name-first (preflight,
install, reconfigure) accepts another first entry; on a terminal it still asks.
--answers skips setup prompts. First initialization still needs a terminal for the token.
For install and preflight, --release defaults to the current directory.
Restore is not implemented here; see vernimpd restore.
--allow-unsigned-development accepts development media only on an unpinned host.
`

type command struct {
	host  Host
	clk   clock.Clock
	in    *bufio.Scanner
	stdin io.Reader
	out   io.Writer
	// allowDirty is --allow-dirty: the operator declares a lab installation.
	allowDirty bool
	media      *signedMedia
	loadTrust  func() (updates.Trust, error)
}

// Run executes the CLI against the platform host. Verify and help need no root.
func Run(ctx context.Context, args []string, stdin io.Reader, out io.Writer, clk clock.Clock) error {
	return (&command{host: newHost(), in: bufio.NewScanner(stdin), stdin: stdin, out: out, clk: clk, loadTrust: updates.LoadTrust}).run(ctx, args)
}

// sayDirty states the uncommitted-changes fact of a release, or that it could
// not be established.
func (c *command) sayDirty(m *manifest) {
	switch {
	case m == nil:
		c.say("WARNING: the archive manifest could not be read, so whether the build included uncommitted changes is unknown.\n")
	case m.Dirty:
		c.say("DIRTY BUILD: %s includes uncommitted changes (digest %s). Its bytes are not proven to come from commit %s. Lab hosts only; production installations and the updater refuse it.\n", m.Version, m.DirtyDigest, m.Commit)
	}
}

func (c *command) say(format string, args ...any) { _, _ = fmt.Fprintf(c.out, format, args...) }

func (c *command) run(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" || args[0] == "help" {
		c.say("%s", usage)
		return nil
	}
	name := args[0]
	if name == "tenant-console" {
		// Started only by the updater's conversion unit. The identifier is the
		// one value accepted; it is not secret.
		if len(args) != 2 || !consoleID(args[1]) {
			return errors.New("invalid arguments for tenant-console")
		}
		i := c.host.info(ctx)
		if i.os != "linux" || !i.root {
			return errors.New("tenant-console runs as root on Linux only")
		}
		if err := c.host.checkEntrypoints(""); err != nil {
			return err
		}
		return c.tenantConsole(ctx, i, args[1])
	}
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	f.SetOutput(io.Discard) // Unknown flag values may contain secrets; do not echo them.
	var release, answerFile, arch, archive, expected, signature, pins, rotation string
	var force, purge, rebindData, adopt, allowNameFirst, allowDev, rollback bool
	switch name {
	case "preflight", "install":
		f.StringVar(&release, "release", ".", "")
		f.StringVar(&answerFile, "answers", "", "")
		f.BoolVar(&force, "force-unsupported", false, "")
		f.BoolVar(&c.allowDirty, "allow-dirty", false, "")
		f.BoolVar(&allowNameFirst, "allow-name-first", false, "")
	case "verify-release":
		f.StringVar(&release, "release", "", "")
		f.StringVar(&arch, "arch", runtime.GOARCH, "")
		f.StringVar(&pins, "trust", "", "")
		f.StringVar(&rotation, "rotation", "", "")
	case "uninstall":
		f.BoolVar(&purge, "purge", false, "")
	case "repair":
		f.BoolVar(&rebindData, "rebind-data", false, "")
	case "status", "tenant-service":
	case "tenant-upgrade":
		f.BoolVar(&rollback, "rollback", false, "")
		f.StringVar(&release, "release", ".", "")
		f.StringVar(&archive, "archive", "", "")
		f.StringVar(&expected, "expect-sha256", "", "")
		f.StringVar(&signature, "signature", "", "")
	case "reconfigure":
		f.StringVar(&answerFile, "answers", "", "")
		f.BoolVar(&adopt, "adopt", false, "")
		f.BoolVar(&allowNameFirst, "allow-name-first", false, "")
	default:
		return errors.New("unknown command; see --help")
	}
	if name == "install" || name == "verify-release" {
		f.StringVar(&archive, "archive", "", "")
		f.StringVar(&expected, "expect-sha256", "", "")
		f.StringVar(&signature, "signature", "", "")
		f.BoolVar(&allowDev, "allow-unsigned-development", false, "")
	}
	if err := f.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
		c.say("%s", usage)
		return nil
	} else if err != nil || f.NArg() != 0 {
		// Flag's raw error can include user-supplied values. Name recognized
		// options only; never echo an arbitrary flag name or its value.
		if err != nil {
			if raw, ok := strings.CutPrefix(err.Error(), "flag provided but not defined: -"); ok {
				if slices.Contains([]string{"release", "answers", "force-unsupported", "arch", "archive", "expect-sha256", "purge", "rebind-data", "allow-dirty", "adopt", "allow-name-first"}, raw) {
					return fmt.Errorf("%s does not accept --%s; see --help", name, raw)
				}
			}
		}
		return fmt.Errorf("invalid flags for %s; see --help", name)
	}
	if name == "verify-release" {
		media, m, err := readMedia(archive, expected, signature, allowDev)
		if err != nil {
			return err
		}
		trust, err := c.offlineTrust(pins, rotation)
		if err != nil {
			return err
		}
		if err := media.verify(trust); err != nil {
			return err
		}
		if media.proof != nil {
			c.say("Publisher signature accepted (key %s, generation %d).\n", media.proof.Key, media.proof.Generation)
		} else if media.dev {
			c.say("Unsigned development media accepted by explicit request.\n")
		} else {
			c.say("No release signing keys are configured.\n")
		}
		if release == "" {
			c.say("Archive SHA-256 matched the expected digest. Archive manifest SHA-256: %s.\n", media.manifest)
			c.sayDirty(m)
			return nil
		}
		b, err := verifyRelease(release, arch, media.manifest)
		if err != nil {
			return err
		}
		defer b.Close()
		c.say("Archive SHA-256 matched the expected digest. %d unpacked files match its manifest (%s, linux/%s, commit %s).\n", len(b.Files), b.Version, b.Arch, b.Commit)
		c.sayDirty(&b.manifest)
		return nil
	}
	i := c.host.info(ctx)
	if i.os != "linux" {
		return errors.New("STOP: Host commands need Linux. Use an amd64 or arm64 Linux systemd host")
	}
	if name != "preflight" && !i.root {
		return errors.New("run the installer as root on the target host; managed state is private to root")
	}
	if i.root {
		if err := c.host.checkEntrypoints(release); err != nil {
			return err
		}
	}
	if name == "status" {
		return c.status(ctx, i.arch)
	}
	if name == "tenant-service" {
		return c.tenantService(ctx, i)
	}
	if name == "tenant-upgrade" {
		return c.tenantUpgradeCommand(ctx, i, release, archive, expected, signature, rollback)
	}
	if name == "reconfigure" {
		return c.reconfigure(ctx, reconfigureRequest{answers: answerFile, adopt: adopt, terminal: purgeTerminal(c.stdin), allowNameFirst: allowNameFirst})
	}
	if name == "repair" {
		if rebindData {
			if !purgeTerminal(c.stdin) {
				return errors.New("the instance ID must be typed on a terminal; piped input is refused")
			}
			return c.rebind(ctx)
		}
		return c.repair(ctx, i)
	}
	if name == "uninstall" {
		if purge && !purgeTerminal(c.stdin) {
			return errors.New("purge confirmation must be typed on a terminal; piped input is refused")
		}
		return c.uninstall(ctx, purge)
	}

	if !supportedArch(i.arch) {
		return errors.New("STOP: The host architecture is unsupported. Use a Linux amd64 or arm64 host")
	}
	s, err := c.state()
	if err != nil {
		return err
	}
	var pin string
	if name == "install" {
		media, _, err := readMedia(archive, expected, signature, allowDev)
		if err != nil {
			return err
		}
		trust, err := c.installTrust(s)
		if err != nil {
			return err
		}
		if err := media.verify(trust); err != nil {
			return err
		}
		pin, c.media = media.manifest, &media
	}
	b, err := verifyRelease(release, i.arch, pin)
	if err != nil {
		return fmt.Errorf("STOP: %w. Obtain and verify a fresh release for this architecture", err)
	}
	defer b.Close()
	a := defaults()
	if s != nil && answerFile == "" {
		a = s.Answers
	}
	var named settingsAnswers
	var prepareTenant *bool
	if answerFile != "" {
		data, err := c.readAnswersFile(answerFile, i.root)
		if err != nil {
			return err
		}
		given := struct {
			*Answers
			settingsAnswers
			PrepareTenant *bool `json:"prepare_tenant_service"`
		}{Answers: &a}
		if decode(data, &given) != nil {
			return errors.New("answers must be a JSON object with only listen, allowed_hosts, data_dir, update_repository, device_allow_cidrs, scan_allow_cidrs and prepare_tenant_service")
		}
		named = given.settingsAnswers
		prepareTenant = given.PrepareTenant
	} else if name == "install" && s == nil {
		if err := c.prompt(&a); err != nil {
			return err
		}
	}
	if err := a.validate(); err != nil {
		return err
	}
	first := s != nil && s.PreparingTenant
	if prepareTenant != nil {
		if s != nil && *prepareTenant != first {
			return errors.New("tenant preparation can be selected only on a fresh installation")
		}
		first = *prepareTenant
	}
	if first {
		if a.DataDir != defaultData || s == nil && named.UpdateRepository == nil || named.UpdateRepository != nil && *named.UpdateRepository != "" {
			return errors.New("tenant preparation requires the standard data directory and an explicitly empty update_repository on first install")
		}
		c.say("Preparing for offline tenant conversion. Automatic backups and updates will remain disabled. Stop after creating the administrator, before signing in.\n")
	}
	if err := validateSettings(a.config(), freshSet(named)); err != nil {
		return fmt.Errorf("STOP: %w. Nothing was changed", err)
	}
	if named.ScanAllowCIDRs != nil {
		if named.ScanAllowCIDRs, err = normalizedScan(named.ScanAllowCIDRs); err != nil {
			return fmt.Errorf("STOP: %w. Nothing was changed", err)
		}
		c.say("Requested scan_allow_cidrs %s for owner-authorized certificate inventory only. Device permissions are separate.\n", showScan(named.ScanAllowCIDRs))
	}
	// The rule judges the answers of a new installation. Recorded answers were
	// accepted when they were recorded; reconfigure changes them.
	if s == nil {
		if err := c.judgeInstallNames(a, allowNameFirst, name == "install" && purgeTerminal(c.stdin)); err != nil {
			return err
		}
	}
	if name == "preflight" {
		_, err := c.preflight(ctx, i, b, a, named, s, force)
		return err
	}
	return c.install(ctx, i, b, a, named, answerFile != "", force, s, first)
}

// judgeInstallNames applies the name rule to a new installation; with ask, a
// first entry that is not the listen address is also confirmed.
func (c *command) judgeInstallNames(a Answers, allowNameFirst, ask bool) error {
	if err := consoleNameRule(a.Listen, a.AllowedHosts, allowNameFirst); err != nil {
		return fmt.Errorf("STOP: %w. Nothing was changed", err)
	}
	address, err := netip.ParseAddrPort(a.Listen)
	if err != nil || !ask || a.AllowedHosts[0] == address.Addr().String() {
		return nil
	}
	c.say("WARNING: the first console name is %q, not the listen address. The readiness check of an update can fail once a managed certificate answers for it.\n", a.AllowedHosts[0])
	if typed, err := c.input("Install with this name first? Type yes: "); err != nil || typed != "yes" {
		return errors.New("not confirmed; nothing was changed")
	}
	return nil
}

func purgeTerminal(in io.Reader) bool {
	f, ok := in.(*os.File)
	return ok && app.CheckInitTerminal(f) == nil
}

func (c *command) input(prompt string) (string, error) {
	c.say("%s", prompt)
	if !c.in.Scan() {
		return "", errors.New("could not read input; use a terminal or supply --answers for setup")
	}
	return strings.TrimSpace(c.in.Text()), nil
}

func (c *command) prompt(a *Answers) error {
	if s, err := c.input("Listen address [127.0.0.1:8443]: "); err != nil {
		return err
	} else if s != "" {
		a.Listen = s
	}
	if s, err := c.input("Console host names, comma separated, the listen IP first [listen IP]: "); err != nil {
		return err
	} else if s != "" {
		a.AllowedHosts = strings.Split(s, ",")
	}
	if s, err := c.input("Data directory [/var/lib/vernimp]: "); err != nil {
		return err
	} else if s != "" {
		a.DataDir = s
	}
	return nil
}

func (c *command) status(ctx context.Context, arch string) error {
	s, stateErr := c.state()
	if stateErr != nil {
		c.say("Installation state unavailable: %v\n", stateErr)
	} else if s == nil {
		c.say("No installer-managed installation is recorded.\n")
	} else {
		c.say("Version: %s (%s); forced unsupported: %t\n", s.Version, s.Phase, s.Forced)
		if s.AllowDirty {
			c.say("Lab installation: the installer accepts releases built from uncommitted changes; the platform updater never does.\n")
		}
		if strings.HasSuffix(s.Version, "+dirty") {
			c.say("WARNING: this version was built from uncommitted changes; its bytes are not proven to come from the named commit.\n")
		}
		c.say("Instance ID: %s\nConfiguration: %s\nData: %s\nKey: %s\nPublic CA: %s\nReleases: %s\n", s.Instance, configPath, s.Answers.DataDir, keyPath, caPath, releases)
		c.reportRebinds()
	}
	link, linkErr := c.host.inspect(current)
	if linkErr == nil && link.mode&fs.ModeSymlink != 0 {
		c.say("Current link: %s -> %s\n", current, link.target)
	} else if errors.Is(linkErr, fs.ErrNotExist) {
		c.say("Current link: absent\n")
	} else {
		c.say("Current link: unconfirmed or not a link\n")
	}
	var unitErr error
	for _, name := range units {
		u, err := c.host.unit(ctx, name)
		if err != nil {
			unitErr = errors.Join(unitErr, err)
			c.say("%s: systemd state unavailable\n", name)
			continue
		}
		c.say("%s: load=%s active=%s enabled=%s\n", name, u.load, u.active, u.enabled)
	}
	var driftErr error
	if s != nil && s.Phase == installed {
		driftErr = c.statusDrift(ctx, s, arch, link, linkErr)
	}
	if s != nil && (s.Phase == installed || s.Phase == removed) {
		// Drift that repair can mend keeps its own advice.
		if err := c.namesDrift(s); err != nil && driftErr == nil {
			driftErr = err
		}
	}
	if stateErr != nil || unitErr != nil {
		return errors.New("status is incomplete; see the reported findings")
	}
	return driftErr
}

func (c *command) repair(ctx context.Context, i systemInfo) error {
	lock, err := c.host.lock()
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := c.noInterruptedUpdate(); err != nil {
		return err
	}
	s, err := c.state()
	if err != nil {
		return err
	}
	if s == nil || s.Phase != installed {
		return errors.New("no completed managed installation to repair; resume install first")
	}
	if err := c.managedUnits(ctx); err != nil {
		return err
	}
	b, err := c.repairSource(s, i.arch)
	if err != nil {
		return err
	}
	defer b.Close()
	service, found, err := c.host.account(ctx)
	if err != nil || !found {
		return errors.New("service account is missing or unsafe; restore it before repair")
	}
	if err := c.layout(s, service); err != nil {
		return err
	}
	if err := c.ensureOverrideMarker(s, service); err != nil {
		return err
	}
	if err := c.host.metadata(configPath, 0o640, owner{0, service.gid}); err != nil {
		return err
	}
	if err := c.host.metadata(caPath, 0o644, rootOwner); err != nil {
		return err
	}
	if err := c.installUpdater(b, service); err != nil {
		return err
	}
	if err := c.copyRelease(b); err != nil {
		return err
	}
	if err := c.writeUnits(b, s.Answers.DataDir); err != nil {
		return err
	}
	if err := c.host.control(ctx, "daemon-reload", ""); err != nil {
		return err
	}
	if !strings.HasPrefix(s.DataIdentity, "marker:") {
		if err := c.upgradeDataIdentity(s); err != nil {
			return err
		}
		if err := c.save(s); err != nil {
			return err
		}
	}
	c.say("Repaired units, layout permissions and current link. Configuration values, database and key were not changed; review service state before restarting.\n")
	return nil
}

func (c *command) uninstall(ctx context.Context, purge bool) error {
	lock, err := c.host.lock()
	if err != nil {
		return err
	}
	defer lock.Close()
	s, err := c.state()
	if err != nil {
		return err
	}
	if err := c.noInterruptedUpdate(); err != nil {
		return err
	}
	if s == nil {
		c.say("No installer-managed installation; nothing was removed.\n")
		return nil
	}
	legacyInventory := len(s.Files) == 0 && s.Phase != removed
	if legacyInventory {
		// A legacy intent has no file inventory. Pin its intact manifest and
		// persist the derived names before starting a resumable removal.
		dir := path.Join(releases, s.Version)
		manifestPath := path.Join(dir, manifestName)
		if err := c.host.trustedParent(manifestPath); err == nil {
			if raw, err := c.host.read(manifestPath, maxManifest); err == nil && digest(raw) == s.Manifest {
				var m manifest
				if decode(raw, &m) == nil && m.Version == s.Version {
					for name := range m.Files {
						if !releasePath(name) {
							return errors.New("recorded release manifest contains an unsafe file name")
						}
						s.Files = append(s.Files, name)
					}
					slices.Sort(s.Files)
				}
			}
		}
	}
	data, quarantine := s.Answers.DataDir, s.Answers.DataDir+".vernimp-purge"
	if s.Phase == purging && !purge {
		_, qerr := c.host.inspect(quarantine)
		if s.DataCleared || !errors.Is(qerr, fs.ErrNotExist) || c.checkDataIdentity(data, s) != nil {
			return errors.New("purge can no longer be abandoned; rerun uninstall --purge and confirm the instance ID again")
		}
	}
	if err := c.managedUnits(ctx); err != nil {
		return err
	}
	if purge {
		if s.Instance == "" {
			return errors.New("no recorded instance ID; refusing to purge this unfinished initialization")
		}
		if err := c.mustBeStopped(ctx); err != nil {
			return err
		}
		confirmed, err := c.input("Permanently remove managed data, configuration, key and releases. Verify an off-host backup and its key first. Type instance ID " + s.Instance + ": ")
		if err != nil || confirmed != s.Instance {
			return errors.New("instance ID did not match; nothing was removed")
		}
	} else if s.Phase == removed {
		// An earlier installer left its updater journal behind. Nothing is in
		// flight (checked above, under the lock), so retire it here as well.
		if err := c.retireJournal(); err != nil {
			return err
		}
		c.kept(s)
		return nil
	}

	var quarantineExists, dataExists bool
	if purge {
		_, qerr := c.host.inspect(quarantine)
		quarantineExists = qerr == nil
		_, derr := c.host.inspect(data)
		dataExists = derr == nil
		if qerr != nil && !errors.Is(qerr, fs.ErrNotExist) || derr != nil && !errors.Is(derr, fs.ErrNotExist) {
			return errors.New("cannot establish the purge directory state")
		}
		if quarantineExists && (dataExists || s.Phase != purging) || !dataExists && s.Phase != purging || dataExists && s.DataCleared {
			return errors.New("unexpected directories in the purge layout; inspect them before continuing")
		}
		if dataExists {
			if err := c.checkDataIdentity(data, s); err != nil {
				return err
			}
			// Hold the DB lock until the tree is no longer at the live path.
			dataLock, err := c.host.lockData(data)
			if err != nil {
				return err
			}
			defer dataLock.Close()
		}
		if quarantineExists && !s.DataCleared {
			if err := c.checkDataIdentity(quarantine, s); err != nil {
				return err
			}
		}
		if err := c.mustBeStopped(ctx); err != nil {
			return err
		}
	}
	phase := removing
	if purge {
		phase = purging
	}
	if s.Phase != phase || legacyInventory && len(s.Files) != 0 {
		s.Phase = phase
		if err := c.save(s); err != nil {
			return err
		}
	}
	for _, name := range []string{UpdaterPath, UpdaterService, UpdateBackup, UpdateRestore, units[2], units[1], units[0]} {
		u, err := c.host.unit(ctx, name)
		if err != nil {
			return err
		}
		if !u.stopped() {
			if purge {
				return errors.New("a unit started during purge; no data was removed")
			}
			if err := c.host.control(ctx, "stop", name); err != nil {
				return err
			}
		}
		if u.enabled == "enabled" || u.enabled == "enabled-runtime" {
			if err := c.host.control(ctx, "disable", name); err != nil {
				return err
			}
		}
	}
	if err := c.mustBeStopped(ctx); err != nil {
		return err
	}
	for _, name := range units {
		if err := c.host.remove(unitDir+name, false); err != nil {
			return err
		}
	}
	if err := c.host.control(ctx, "daemon-reload", ""); err != nil {
		return err
	}
	if slices.Contains(s.Files, "vernimp-updater") {
		// After ordinary uninstall or a purge retry even /opt/vernimp may
		// be gone. Native remove requires the parent to exist.
		if _, err := c.host.inspect(UpdaterExecutable); err == nil {
			if err := c.host.remove(UpdaterExecutable, false); err != nil {
				return err
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	// The updater is stopped and its journal was confirmed idle under the
	// shared lock. Retiring its inventory prevents a reinstall inheriting a
	// version fence from the previous release.
	if err := c.retireJournal(); err != nil {
		return err
	}
	if err := c.removeRelease(s); err != nil {
		return err
	}
	if slices.Contains(s.Files, "vernimp-updater") {
		if err := c.retireUpdateFiles(ctx); err != nil {
			return err
		}
	}
	if !purge {
		s.Phase = removed
		if err := c.save(s); err != nil {
			return err
		}
		c.kept(s)
		return nil
	}
	if err := c.mustBeStopped(ctx); err != nil {
		return err
	}
	if dataExists {
		if err := c.checkDataIdentity(data, s); err != nil {
			return err
		}
		if err := c.host.moveData(data, quarantine); err != nil {
			return err
		}
		quarantineExists = true
	}
	if quarantineExists {
		if !s.DataCleared {
			if err := c.checkDataIdentity(quarantine, s); err != nil {
				return err
			}
			// Retain the marker until all other data has been durably deleted;
			// a partial deletion must not strand retries without identity.
			if err := c.host.clearQuarantine(quarantine); err != nil {
				return err
			}
			s.DataCleared = true
			if err := c.save(s); err != nil {
				return err
			}
		}
		if err := c.finishDataPurge(quarantine, s); err != nil {
			return err
		}
	}
	for _, name := range []string{configPath, keyPath, caPath, forcedPath, rebindPath, namesPath, settingsPath, scanSettingsPath, statePath} {
		if err := c.host.remove(name, false); err != nil {
			return err
		}
	}
	c.say("Purged managed data at %s and managed configuration, CA and key at %s. The service account and any other files were kept.\n", s.Answers.DataDir, configDir)
	return nil
}

// retireJournal removes the updater journal. Callers hold the installer lock and
// have passed noInterruptedUpdate, so the journal is absent or idle.
func (c *command) retireJournal() error {
	if _, err := c.host.inspect(UpdaterJournal); err == nil {
		return c.host.remove(UpdaterJournal, false)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func (c *command) retireUpdateFiles(ctx context.Context) error {
	service, found, err := c.host.account(ctx)
	if err != nil {
		return err
	}
	if !found {
		service = owner{-1, -1} // the service never ran here: only root's own could be left
	}
	if err := c.retireRuntime(service); err != nil {
		return err
	}
	// Downloads and unpacked candidates of earlier preparations are root-only
	// leftovers of this installation; the next install makes a fresh directory.
	// A host that never prepared an update has none, and removeRelease may
	// already have retired the then empty /opt/vernimp; native remove requires
	// the parent to exist.
	if _, err := c.host.inspect(UpdateStaging); err == nil {
		if err := c.host.remove(UpdateStaging, true); err != nil {
			return err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	// Do not let a stale status or queued request carry across an uninstall.
	// Root never follows a path into a service-writable inbox to delete it;
	// a nonempty inbox is retained and blocks the next install.
	for _, name := range []string{updates.StatusFile, "transaction.json"} {
		p := path.Join(updates.Directory, name)
		if _, err := c.host.inspect(p); err == nil {
			if err := c.host.remove(p, false); err != nil {
				return err
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	for _, name := range []string{path.Join(updates.Directory, updates.Inbox), updates.Directory} {
		if _, err := c.host.inspect(name); errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		// rmdir cannot follow a link or recursively delete inbox contents.
		if err := c.host.removeEmptyDir(name); errors.Is(err, syscall.ENOTEMPTY) {
			c.say("Left %q: directory is not empty. Inspect it before reinstalling.\n", name)
		} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (c *command) removeRelease(s *installState) error {
	if err := c.host.checkMounts(optDir); err != nil {
		return err
	}
	if st, err := c.host.inspect(current); err == nil {
		if st.mode&fs.ModeSymlink != 0 && st.target == path.Join("releases", s.Version) {
			if err := c.host.remove(current, false); err != nil {
				return err
			}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	dir := path.Join(releases, s.Version)
	if len(s.Files) == 0 {
		// Older intent records do not prove which files were installed. Retain
		// their tree rather than guessing after an interrupted copy or removal.
		if _, err := c.host.inspect(dir); err == nil {
			c.say("Left %q: this older installation has no recorded file inventory.\n", dir)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	} else {
		if err := c.removeReleaseSignature(s.Version); err != nil {
			return err
		}
		dirs := map[string]bool{dir: true}
		for _, name := range append(slices.Clone(s.Files), manifestName) {
			p := path.Join(dir, name)
			for parent := path.Dir(p); parent != dir; parent = path.Dir(parent) {
				dirs[parent] = true
			}
			for _, file := range []string{p, writeTemp(p)} {
				st, err := c.host.inspect(file)
				if errors.Is(err, fs.ErrNotExist) {
					continue
				}
				if err != nil {
					return err
				}
				if st.mode.IsRegular() && st.owner == rootOwner && st.links == 1 {
					if err := c.host.remove(file, false); err != nil {
						return err
					}
				}
			}
		}
		order := make([]string, 0, len(dirs))
		for name := range dirs {
			order = append(order, name)
		}
		slices.Sort(order)
		slices.Reverse(order) // Children before parents.
		for _, name := range order {
			if err := c.retireDirectory(name); err != nil {
				return err
			}
		}
	}
	for _, name := range []string{releases, optDir} {
		if err := c.retireDirectory(name); err != nil {
			return err
		}
	}
	return nil
}

func (c *command) retireDirectory(name string) error {
	st, err := c.host.inspect(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !st.mode.IsDir() || st.owner != rootOwner || st.mode.Perm()&0o022 != 0 {
		c.say("Left %q: not a root-controlled release directory.\n", name)
		return nil
	}
	children, err := c.host.entries(name)
	if err != nil {
		return err
	}
	if len(children) == 0 {
		if err := c.host.removeEmptyDir(name); !errors.Is(err, syscall.ENOTEMPTY) {
			return err
		}
		children, err = c.host.entries(name)
		if err != nil {
			return err
		}
	}
	slices.Sort(children)
	for _, child := range children {
		c.say("Left %q.\n", path.Join(name, child))
	}
	return nil
}

func (c *command) mustBeStopped(ctx context.Context) error {
	for _, name := range units {
		u, err := c.host.unit(ctx, name)
		if err != nil || !u.stopped() {
			return fmt.Errorf("%s is not confirmed stopped; run ordinary uninstall first or stop the units before purging", name)
		}
	}
	return nil
}

func (c *command) kept(s *installState) {
	c.say("Units and releases removed. Kept configuration at %s, data at %s and key at %s, where present. The service account was kept.\n", configPath, s.Answers.DataDir, keyPath)
}
