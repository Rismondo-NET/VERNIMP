package installer

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"path"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const usage = `Usage: vernimp-installer COMMAND [flags]

  preflight     Read-only offline checks (--release DIR, --answers FILE, --force-unsupported,
                --allow-dirty, --unattended, --listen, --names, --data-dir).
  install       Install, or continue an interrupted installation (--release DIR). On a terminal
                review the proposed settings. Type a number to edit or y to install.
                Enter cancels at the review. These replace the questions:
                --listen ADDRESS:PORT, --names NAME[,NAME], --data-dir DIR, or --answers FILE.
                --unattended asks nothing: it uses the proposals and writes the one-time link for
                the first administrator to /etc/vernimp/setup-link, readable by root only.
                --open-firewall opens the console port in ufw or firewalld.
                --verbose shows every check and step. --force-unsupported overrides the distribution check.
                --allow-dirty declares a lab installation that accepts a release built from
                uncommitted changes (+dirty); production installations refuse such releases.
                Requires --archive FILE --expect-sha256 HEX.
                With release signing keys configured, also requires --signature FILE.
  setup-link    Make a new one-time link for the first administrator, when the first one expired
                or was lost. Restarts the service. --unattended writes it to the file above.
  repair        Reconcile installed units, modes, ownership and the current link.
                --rebind-data binds the instance to its data directory after a restore or
                storage move (service stopped; type the instance ID).
  status        Report installed version, paths, systemd states and drift without writing.
                --redacted prints version, phase, integrity and service checks for support.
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
  restore       Bring a lost server back from its backup (--archive FILE), on a server on which
                VERNIMP is installed. On a terminal it asks for the key file, checks both
                completely, shows what it found and asks before it changes anything. The former
                data and key of this server are kept in a folder, never deleted. After an
                interruption the same command continues.
  uninstall     Remove the services and current program. Keep configuration, data and key.
                --purge also removes recorded older releases, configuration, data, local
                backups and key. Type the instance ID to confirm. Both commands require
                a server without separate tenants. To remove the data kept by uninstall,
                run /opt/vernimp/vernimp-installer uninstall --purge.
  verify-release Verify an archive offline (--archive FILE --expect-sha256 HEX).
                 With release signing keys configured, also requires --signature FILE.
                 Use --trust FILE for independently obtained public pins and --rotation FILE
                 for the latest recovery-signed publisher rotation.
                 Add --release DIR to check unpacked files, optionally --arch amd64|arm64.

The listen address must be in allowed_hosts, and first. --allow-name-first (preflight,
install, reconfigure) accepts another first entry; on a terminal it still asks.
Without a terminal, and with --unattended, the one-time link goes to /etc/vernimp/setup-link.
For install and preflight, --release defaults to the current directory.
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
	verbose    bool
	// interrupted is closed by Ctrl+C; nil waits forever.
	interrupted <-chan struct{}
	// linkToFile hands the one-time link over in a file of root instead of on
	// the terminal. token is that of the first administrator, held only
	// between its issue and the last screen.
	linkToFile    bool
	token         vault.Secret
	tokenUntil    time.Time
	firewallNote  string
	changed       bool // something was written by this installation
	running       bool // the console runs; what follows only hands it over
	historyFailed bool // leave the optional release history alone for the rest of this run
	media         *signedMedia
	loadTrust     func() (updates.Trust, error)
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

func (c *command) run(ctx context.Context, args []string) (err error) {
	c.interrupted = ctx.Done()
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
	var redacted, force, purge, rebindData, adopt, allowNameFirst, allowDev, rollback bool
	var setup setupFlags
	switch name {
	case "preflight", "install":
		f.StringVar(&release, "release", ".", "")
		f.StringVar(&answerFile, "answers", "", "")
		f.BoolVar(&force, "force-unsupported", false, "")
		f.BoolVar(&c.allowDirty, "allow-dirty", false, "")
		f.BoolVar(&allowNameFirst, "allow-name-first", false, "")
		f.BoolVar(&setup.unattended, "unattended", false, "")
		f.StringVar(&setup.listen, "listen", "", "")
		f.StringVar(&setup.names, "names", "", "")
		f.StringVar(&setup.dataDir, "data-dir", "", "")
		if name == "install" {
			f.BoolVar(&setup.firewall, "open-firewall", false, "")
			f.BoolVar(&c.verbose, "verbose", c.verbose, "")
		} else {
			c.verbose = true // a report that was asked for shows everything
		}
	case "setup-link":
		f.BoolVar(&c.linkToFile, "unattended", false, "")
	case "verify-release":
		f.StringVar(&release, "release", "", "")
		f.StringVar(&arch, "arch", runtime.GOARCH, "")
		f.StringVar(&pins, "trust", "", "")
		f.StringVar(&rotation, "rotation", "", "")
	case "uninstall":
		f.BoolVar(&purge, "purge", false, "")
	case "repair":
		f.BoolVar(&rebindData, "rebind-data", false, "")
	case "restore":
		f.StringVar(&archive, "archive", "", "")
	case "status":
		f.BoolVar(&redacted, "redacted", false, "")
	case "tenant-service":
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
				if slices.Contains([]string{"release", "answers", "force-unsupported", "arch", "archive", "expect-sha256", "purge", "rebind-data", "allow-dirty", "adopt", "allow-name-first", "unattended", "listen", "names", "data-dir", "open-firewall", "verbose"}, raw) {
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
	if i.root {
		if err := c.unfinishedRestore(name); err != nil {
			return err
		}
		// Restore settles outstanding units under its own lock, after
		// checking update protection and before inspecting the backup.
		if !slices.Contains([]string{"preflight", "status", "uninstall", "restore"}, name) {
			// The command may be what cures a unit, so it runs in any case.
			c.returnUnits(ctx)
			defer func() {
				if err == nil {
					c.returnUnits(ctx)
				}
			}()
		}
	}
	if name == "restore" {
		return c.restore(ctx, archive)
	}
	if name == "status" {
		if redacted {
			return c.supportStatus(ctx, i.arch)
		}
		return c.status(ctx, i.arch)
	}
	if name == "tenant-service" {
		return c.tenantService(ctx, i)
	}
	if name == "tenant-upgrade" {
		return c.tenantUpgradeCommand(ctx, i, release, archive, expected, signature, rollback)
	}
	if name == "setup-link" {
		return c.setupLink(ctx)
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

	return c.explain(ctx, c.setup(ctx, i, installRequest{name: name, release: release, answers: answerFile, archive: archive, expected: expected, signature: signature,
		flags: setup, force: force, allowNameFirst: allowNameFirst, allowDev: allowDev}))
}

// installRequest is what the command line of preflight or install asks for.
type installRequest struct {
	name, release, answers, archive, expected, signature string
	flags                                                setupFlags
	force, allowNameFirst, allowDev                      bool
}

// setup is preflight and install: it verifies the release, settles the answers
// and hands over to the installation proper.
func (c *command) setup(ctx context.Context, i systemInfo, req installRequest) error {
	if !supportedArch(i.arch) {
		return errors.New("STOP: The host architecture is unsupported. Use a Linux amd64 or arm64 host")
	}
	installing := req.name == "install"
	if req.answers != "" && req.flags.given() {
		return errors.New("give the answers either with --answers or with --listen, --names and --data-dir, not both")
	}
	s, err := c.state()
	if err != nil {
		return err
	}
	asking := installing && s == nil && req.answers == "" && !req.flags.unattended
	if asking && !c.attended() {
		return errNoTerminal
	}
	c.linkToFile = req.flags.unattended
	var pin string
	// The installed program can answer a repeated installation without a new
	// archive: it compares, and completes what an interrupted run left open.
	again := installing && req.archive == "" && s != nil && s.Phase == installed && c.host.runsFrom(path.Join(releases, s.Version))
	if installing && !again {
		media, _, err := readMedia(req.archive, req.expected, req.signature, req.allowDev)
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
	var b *Bundle
	if again {
		if b, err = c.repairSource(s, i.arch); err != nil {
			return fmt.Errorf("the installed program is damaged: %w. Mend it with: sudo %s repair", err, installerCommand)
		}
	} else if b, err = verifyRelease(req.release, i.arch, pin); err != nil {
		return fmt.Errorf("STOP: %w. Obtain and verify a fresh release for this architecture", err)
	}
	defer b.Close()
	a := defaults()
	if s != nil && req.answers == "" {
		a = s.Answers
	}
	explicit := req.answers != ""
	var named settingsAnswers
	var prepareTenant *bool
	switch {
	case req.answers != "":
		data, err := c.readAnswersFile(req.answers, i.root)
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
	case s == nil && (installing || req.flags.given() || req.flags.unattended):
		// Nobody should answer questions for a server that cannot be used.
		if installing {
			if err := c.checkDirty(nil, b); err != nil {
				return err
			}
			for {
				err = c.preflightHost(ctx, i, b, req.force)
				if err == nil {
					break
				}
				if !asking || !errors.Is(err, errPreflightBlocked) {
					return err
				}
				again, e := c.yesNo("Fix the STOP items. Check again? [y/N]: ", false)
				if e != nil {
					return e
				}
				if !again {
					return err
				}
				i = c.host.info(ctx)
			}
			if asking {
				c.say("Passed: release files, root and disk space.\nPassed: systemd can manage the supplied service files.\nNo managed installation or conflicting service found.\n")
				if distroSupported(i) {
					c.say("Passed: %s %s (%s).\n", i.distro, i.distroVersion, i.arch)
				}
				c.say("STOP blocks installation. Review warnings before first use.\n")
			}
		}
		if asking {
			a, err = c.questions(ctx, req.flags, b.Version)
		} else {
			a, _, _, err = c.proposals(ctx, req.flags)
		}
		if err != nil {
			return err
		}
		if proposal, err := netip.ParseAddrPort(a.Listen); err == nil && !asking && req.flags.listen == "" {
			c.say("%s", usedPortNote(proposal))
		}
	case req.flags.given():
		// A repeated command line must describe what was recorded.
		explicit = true
		if a, err = recordedWith(a, req.flags); err != nil {
			return err
		}
		if s.Phase != installed && req.flags.names == "" {
			// The address is one of the names. It moves with the listener.
			was, now := netip.MustParseAddrPort(s.Answers.Listen).Addr().String(), netip.MustParseAddrPort(a.Listen).Addr().String()
			if was != now && slices.Contains(a.AllowedHosts, was) {
				a.AllowedHosts = slices.DeleteFunc(a.AllowedHosts, func(name string) bool { return name == now })
				a.AllowedHosts[slices.Index(a.AllowedHosts, was)] = now
			}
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
	// The rule judges new answers. Recorded ones were accepted when they were
	// recorded; reconfigure changes them.
	if s == nil || s.Phase != installed && !reflect.DeepEqual(a, s.Answers) {
		if err := c.judgeInstallNames(a, req.allowNameFirst, installing && !req.flags.unattended && purgeTerminal(c.stdin)); err != nil {
			return err
		}
	}
	if !installing {
		_, err := c.preflight(ctx, i, b, a, named, s, req.force)
		return err
	}
	return c.install(ctx, i, b, a, named, explicit, req.force, s, first, installPlan{ask: asking, firewall: req.flags.firewall, reviewKept: s != nil && s.Phase == removed && req.answers == "" && !req.flags.unattended && purgeTerminal(c.stdin) && c.outTerminal()})
}

// recordedWith puts the values of a repeated command line over the recorded ones.
func recordedWith(a Answers, f setupFlags) (Answers, error) {
	a.AllowedHosts = slices.Clone(a.AllowedHosts)
	if f.listen != "" {
		recorded, err := netip.ParseAddrPort(a.Listen)
		if err != nil {
			return a, err
		}
		ap, problem := parseListen(f.listen, recorded, nil)
		if problem != "" {
			return a, fmt.Errorf("--listen: %s", problem)
		}
		a.Listen = ap.String()
	}
	if f.names != "" {
		names, problem := parseNames(f.names, a.Listen)
		if problem != "" {
			return a, fmt.Errorf("--names: %s", problem)
		}
		a.AllowedHosts = names
	}
	if f.dataDir != "" {
		a.DataDir = f.dataDir
	}
	return a, nil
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

// input asks and waits for one line. Ctrl+C ends the wait: a blocked read does
// not see it, so the read runs beside the wait.
func (c *command) input(prompt string) (string, error) {
	c.say("%s", prompt)
	type line struct {
		text string
		ok   bool
	}
	read := make(chan line, 1)
	go func() {
		ok := c.in.Scan()
		read <- line{c.in.Text(), ok}
	}()
	select {
	case l := <-read:
		if !l.ok {
			c.say("\n")
			return "", errors.New("could not read input; use a terminal or supply --answers for setup")
		}
		return strings.TrimSpace(l.text), nil
	case <-c.interrupted:
		c.say("\n")
		return "", errStopped
	}
}

// Allow only validated version and phase, fixed unit names and booleans.
// Never copy paths, identifiers, logs or underlying errors into this output.
func (c *command) supportStatus(ctx context.Context, arch string) error {
	s, err := c.state()
	incomplete := err != nil
	switch {
	case err != nil:
		c.say("Installation state unavailable.\n")
	case s == nil:
		c.say("No installer-managed installation is recorded.\n")
		incomplete = true
	default:
		c.say("Version: %s (%s)\n", s.Version, s.Phase)
		if s.Phase != installed || s.Restore != nil {
			c.say("Installation or restore is incomplete.\n")
			incomplete = true
		} else {
			// Run the ordinary integrity checks without exposing their details.
			quiet := *c
			quiet.out = io.Discard
			link, linkErr := c.host.inspect(current)
			if quiet.statusDrift(ctx, s, arch, link, linkErr) != nil || quiet.namesDrift(s) != nil {
				c.say("Installed files or settings are missing, changed or unverifiable.\n")
				incomplete = true
			}
		}
		if c.noUpdatePhase() != nil {
			c.say("Update unfinished or state unavailable.\n")
			incomplete = true
		}
	}
	for _, name := range units {
		u, e := c.host.unit(ctx, name)
		if e != nil {
			incomplete = true
			c.say("%s: state unavailable\n", name)
			continue
		}
		state := u.active
		if !slices.Contains([]string{"active", "inactive", "activating", "deactivating", "reloading", "failed"}, state) {
			state = "unknown"
		}
		if state == "failed" || name == units[0] && (state != "active" || u.load != "loaded") {
			incomplete = true
		}
		c.say("%s: loaded=%t active=%t enabled=%t state=%s\n", name, u.load == "loaded", state == "active", u.enabled == "enabled", state)
	}
	if incomplete {
		return errors.New("status is incomplete; see the reported findings")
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
		// The console asks people to compare this value before they trust the CA.
		print := "unavailable"
		if pem, err := c.caCertificate(); err == nil {
			if cert, err := parseCA(pem); err == nil {
				print = spelledFingerprint(digest(cert.Raw))
			}
		}
		c.say("CA fingerprint (SHA-256): %s\n", print)
		c.reportRebinds()
		if s.Restore != nil {
			c.say("Unfinished restore of the backup of %s. Finish it with: sudo %s restore --archive FILE\n", shownTime(s.Restore.Created), installerCommand)
		}
		if len(s.Units) > 0 {
			c.say("An earlier restore was given up, and not every unit it stopped is back. Every installer command that changes something tries it again, for example: sudo %s repair\n", installerCommand)
		}
		if s.Prepared != "" {
			c.say("Left by an interrupted restore that changed nothing: %s. The next restore or removal deletes it.\n", s.Prepared)
		}
		c.consoleValues(s.Answers.DataDir, s.Version)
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
	if err := c.copyRelease(b, false); err != nil {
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
	if err := c.requireCombinedService(); err != nil {
		if !errors.Is(err, errTenantDrop) {
			return fmt.Errorf("nothing was removed. %w", err)
		}
		return fmt.Errorf("nothing was removed. The installer cannot remove a server with separate tenants. Check %s with sudo systemctl cat vernimpd.service. To take all tenants offline once their jobs have finished, run sudo systemctl disable --now vernimpd.service", tenantDrop)
	}
	if err := c.noUpdatePhase(); err != nil {
		return err
	}
	if s == nil {
		if purge {
			// The last steps of an interrupted removal: the recorded tool, or
			// one of the empty directories, is all that is left.
			_, err := c.host.inspect(removalRecord)
			if err == nil || c.emptyOwn(optDir) || c.emptyOwn(configDir) {
				return c.finishRemoval(ctx)
			}
		}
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
	if err := c.checkRemovalPlace(); err != nil {
		return err
	}
	if purge {
		if err := c.confirmPurge(s); err != nil {
			return err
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
	early := s.Instance == "" && s.DataIdentity == ""
	if purge {
		_, qerr := c.host.inspect(quarantine)
		quarantineExists = qerr == nil
		_, derr := c.host.inspect(data)
		dataExists = derr == nil
		if qerr != nil && !errors.Is(qerr, fs.ErrNotExist) || derr != nil && !errors.Is(derr, fs.ErrNotExist) {
			return errors.New("cannot establish the purge directory state")
		}
		// An installation that stopped early may not have made its data yet.
		if quarantineExists && (dataExists || s.Phase != purging) || !dataExists && s.Phase != purging && !early || dataExists && s.DataCleared {
			return errors.New("unexpected directories in the purge layout; inspect them before continuing")
		}
		if dataExists && early {
			if err := c.checkUnrecordedData(data); err != nil {
				return err
			}
		} else if dataExists {
			if err := c.checkDataIdentity(data, s); err != nil {
				return err
			}
		}
		if quarantineExists && !s.DataCleared {
			if err := c.checkDataIdentity(quarantine, s); err != nil {
				return err
			}
		}
	}
	// Reserve the recovery program before taking a working service offline.
	// A full disk can otherwise strand it without units or an updater.
	if err := c.host.checkMounts(optDir); err != nil {
		return err
	}
	if err := c.keepRemovalTool(s); err != nil {
		return fmt.Errorf("could not save %s. Check free space and permissions in %s, then run the same command again: %w", removalTool, optDir, err)
	}
	if purge {
		stopped, err := c.stopForPurge(ctx)
		if err != nil {
			return purgeHalted(stopped, err)
		}
		if dataExists && early {
			st, err := c.host.inspect(data)
			if err == nil {
				err = c.markData(data, st, s)
			}
			if err != nil {
				return err
			}
		}
		if dataExists && s.Instance != "" {
			// Hold the DB lock until the tree is no longer at the live path. A
			// service that never started has no lock to hold.
			dataLock, err := c.host.lockData(data)
			if err != nil {
				return purgeHalted(stopped, err)
			}
			defer dataLock.Close()
		}
	}
	phase := removing
	if purge {
		phase = purging
	}
	if err := c.dropPrepared(s); err != nil {
		return err
	}
	if s.Phase != phase || legacyInventory && len(s.Files) != 0 {
		// A restored server that never answered is no longer waited for.
		s.Phase, s.Restore, s.Units = phase, nil, nil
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
	releaseErr := c.removeRelease(s)
	if releaseErr != nil && !errors.Is(releaseErr, errReleaseInterrupted) {
		return releaseErr
	}
	if err := c.closeAgreedPort(ctx, s); err != nil {
		return err
	}
	if err := c.dropSetupLink(); err != nil {
		return err
	}
	if slices.Contains(s.Files, "vernimp-updater") {
		if err := c.retireUpdateFiles(ctx); err != nil {
			return err
		}
	}
	if !purge {
		s.Phase, s.Unfinished = removed, nil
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
	for _, name := range []string{configPath, keyPath, caPath, forcedPath, rebindPath, namesPath, settingsPath, scanSettingsPath} {
		if err := c.host.remove(name, false); err != nil {
			return err
		}
	}
	// A partial release still needs the two records and the saved installer.
	// By now even a busy release has not prevented the confirmed data purge.
	if releaseErr != nil {
		if c.usableRemovalTool() != "" {
			return fmt.Errorf("%w. Managed data and the key were purged. Run sudo %s uninstall --purge again to finish removing the program", releaseErr, removalTool)
		}
		return fmt.Errorf("%w. Managed data and the key were purged. From the original verified archive, run sudo ./vernimp-installer uninstall --purge again", releaseErr)
	}
	if there, err := c.historyScratch(); err == nil && there {
		tmp := writeTemp(historyPath)
		if err := c.host.remove(tmp, false); err != nil {
			c.say("Left %q. Check its permissions before reinstalling.\n", tmp)
		}
	}
	if pins, err := c.releaseHistory(); err == nil && pins != nil {
		if err := c.host.remove(historyPath, false); err != nil {
			return err
		}
	}
	if err := c.host.remove(statePath, false); err != nil {
		return err
	}
	c.say("Purged managed data at %s and managed configuration, CA and key at %s.\n", s.Answers.DataDir, configDir)
	c.sayAside(data)
	return c.finishRemoval(ctx)
}

// confirmPurge asks for the instance ID, or for a word when an installation
// stopped before it had one.
func (c *command) confirmPurge(s *installState) error {
	expected, what := s.Instance, "Type instance ID "+s.Instance+": "
	c.say("This stops VERNIMP and permanently removes its data and local backups in %s, its configuration, its key and the program.\n", s.Answers.DataDir)
	c.say("Only recorded releases that still match will be removed from %s.\n", releases)
	if expected == "" {
		expected, what = "remove", "This installation was never finished and holds no data yet. Type remove: "
	} else {
		c.say("Without a backup kept elsewhere, and its key, nothing can be brought back.\n")
	}
	confirmed, err := c.input(what)
	if err != nil || confirmed != expected {
		return errors.New("the confirmation did not match; nothing was removed")
	}
	return nil
}

// stopForPurge stops and disables the units, so that one command removes a
// running installation. It reports whether it stopped or disabled anything.
func (c *command) stopForPurge(ctx context.Context) (bool, error) {
	acted := false
	for _, name := range []string{UpdaterPath, UpdaterService, UpdateBackup, UpdateRestore, units[2], units[1], units[0]} {
		u, err := c.host.unit(ctx, name)
		if err != nil {
			return acted, err
		}
		if u.enabled == "enabled" || u.enabled == "enabled-runtime" {
			acted = true
			if err := c.host.control(ctx, "disable", name); err != nil {
				return acted, err
			}
		}
		if !u.stopped() {
			acted = true
			if err := c.host.control(ctx, "stop", name); err != nil {
				return acted, err
			}
		}
	}
	return acted, c.mustBeStopped(ctx)
}

// purgeHalted says what a purge that got no further than stopping has done.
func purgeHalted(stopped bool, err error) error {
	if !stopped {
		return fmt.Errorf("%w; nothing was removed", err)
	}
	return fmt.Errorf("%w; the services were stopped, but nothing was removed. To use this installation again: sudo systemctl enable --now %s %s %s && sudo systemctl enable %s", err, units[0], units[2], UpdaterPath, UpdaterService)
}

// finishRemoval deletes the program itself last, then the empty directories,
// and names everything that is still there.
func (c *command) finishRemoval(ctx context.Context) error {
	if err := c.dropRemovalTool(); err != nil {
		return err
	}
	for _, dir := range []string{optDir, configDir} {
		st, err := c.host.inspect(dir)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		children, err := c.host.entries(dir)
		if err != nil {
			return err
		}
		if len(children) == 0 && st.mode.IsDir() {
			if err := c.host.removeEmptyDir(dir); err != nil && !errors.Is(err, syscall.ENOTEMPTY) {
				return err
			}
			continue
		}
		slices.Sort(children)
		for _, child := range children {
			note := ""
			if strings.HasPrefix(child, path.Base(keyPath)+".orphan-") {
				note = " It is a key; a database made with it can be read only with it."
			}
			c.say("Left %q.%s\n", path.Join(dir, child), note)
		}
	}
	for _, p := range []string{tenantRoot, tenantBackupRoot, tenantConversionDir} {
		if _, err := c.host.inspect(p); err == nil {
			c.say("Left %q. Check for tenant records and backups before retiring this server.\n", p)
		}
	}
	if _, found, err := c.host.account(ctx); err != nil || found {
		c.say("The system account %s was kept. Remove it with: sudo userdel %s\n", account, account)
	}
	c.say("Log lines stay in the system journal until it rotates.\n")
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
	pins, err := c.releaseHistory()
	if err != nil {
		c.say("The release history could not be read. Older releases and signatures will stay. Check %s.\n", historyPath)
	}
	if err := c.unlinkCurrent(s.Version); err != nil {
		return err
	}
	if s.Phase == purging && (s.Instance != "" || pins[s.Version].Manifest != "") {
		return c.purgeReleases(s, pins)
	}
	// A keep-data removal or a copy interrupted before initialization
	// uses the recorded file list. The latter can lack a complete bundle.
	return c.removeInventory(s, pins[s.Version])
}

func (c *command) unlinkCurrent(version string) error {
	if st, err := c.host.inspect(current); err == nil {
		if st.mode&fs.ModeSymlink != 0 && st.target == path.Join("releases", version) {
			if err := c.host.remove(current, false); err != nil {
				return err
			}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func (c *command) removeInventory(s *installState, pin releasePin) error {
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
		if err := c.host.trustedParent(dir); err == nil {
			if err := c.removeReleaseSignature(s.Version, pin.Signature); err != nil {
				c.say("Left the signature. %v.\n", err)
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if err := c.removeReleaseFiles(dir, s.Files, true); err != nil {
			return err
		}
	}
	for _, name := range []string{releases, optDir} {
		if err := c.retireDirectory(name); err != nil {
			return err
		}
	}
	return nil
}

// Keep the manifest until all other files and subdirectories are gone so
// the same command can recheck every remaining byte after interruption.
// Only the installer inventory covers temporary files of an unfinished copy.
func (c *command) removeReleaseFiles(dir string, files []string, includeTemps bool) error {
	remove := func(p string) error {
		paths := []string{p}
		if includeTemps {
			paths = append(paths, writeTemp(p))
		}
		for _, file := range paths {
			if err := c.host.trustedParent(file); errors.Is(err, fs.ErrNotExist) {
				continue
			} else if err != nil {
				return err
			}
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
		return nil
	}
	dirs := map[string]bool{}
	for _, name := range files {
		p := path.Join(dir, name)
		for parent := path.Dir(p); parent != dir; parent = path.Dir(parent) {
			dirs[parent] = true
		}
		if err := remove(p); err != nil {
			return err
		}
	}
	order := slices.Sorted(maps.Keys(dirs))
	slices.Reverse(order) // Children before parents.
	for _, name := range order {
		if err := c.retireDirectory(name); err != nil {
			return err
		}
	}
	if len(files) != 0 {
		if err := remove(path.Join(dir, manifestName)); err != nil {
			return err
		}
	}
	return c.retireDirectory(dir)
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
		if p := path.Join(name, child); p != removalTool && p != removalRecord {
			c.say("Left %q.\n", p)
		}
	}
	return nil
}

func (c *command) mustBeStopped(ctx context.Context) error {
	for _, name := range units {
		u, err := c.host.unit(ctx, name)
		if err != nil || !u.stopped() {
			return fmt.Errorf("%s is not confirmed stopped; stop it with systemctl and run the command again", name)
		}
	}
	return nil
}

func (c *command) kept(s *installState) {
	c.say("The console no longer runs on this server. These parts were kept:\n\n   Settings   %s\n   Data       %s\n   Key        %s\n   Account    %s\n\n", configPath, s.Answers.DataDir, keyPath, account)
	c.say("Installing the same or a newer version again continues with this data.\n")
	c.sayAside(s.Answers.DataDir)
	if c.usableRemovalTool() != "" {
		c.say("To remove what was kept as well: sudo %s uninstall --purge\n", removalTool)
	} else {
		c.say("To remove what was kept as well, run sudo ./vernimp-installer uninstall --purge from the original verified archive.\n")
	}
}
