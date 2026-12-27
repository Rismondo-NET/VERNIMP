//go:build linux

package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/linuxservices"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
	"golang.org/x/sys/unix"
)

const linuxCLI = "/usr/local/bin/vernimp-agent"

// linuxEngineSockets hides the container engines from the agent service. Only
// the root service with its fixed commands talks to them. This is a second
// line: an engine that starts later makes a new socket, which stays visible.
const linuxEngineSockets = "InaccessiblePaths=-/run/docker.sock -/run/podman/podman.sock\n"

const linuxScopeDropIn = linuxUnitDir + "/" + linuxServiceName + ".d/10-local-scope.conf"

var linuxUnitNames = []string{linuxServiceName, linuxWatchdogName, linuxWatchdogPath, linuxConfigTestPrefix + ".service"}

// linuxPaths names every file and directory installation writes. Tests use a
// temporary layout. The service and administration commands use linuxSystemPaths.
type linuxPaths struct {
	state, configDir, config, root, unitDir, launcher, adminImage, serviceImage, cli, scopeDropIn string
	// The receipts of trusted roots, which the service can only read, and the
	// lock of the root step, see linuxHost.holdRoots.
	roots, rootsLock string
}

var linuxSystemPaths = linuxPaths{state: linuxState, configDir: linuxConfigDir, config: linuxConfigPath, root: linuxRootPath, unitDir: linuxUnitDir,
	launcher: linuxLauncher, adminImage: linuxAdminImage, serviceImage: linuxServiceImage, cli: linuxCLI, scopeDropIn: linuxScopeDropIn,
	roots: linuxTrustedRoots, rootsLock: "/run/vernimp-agent-roots.lock"}

func (p linuxPaths) units() []string {
	units := make([]string, 0, len(linuxUnitNames))
	for _, name := range linuxUnitNames {
		units = append(units, filepath.Join(p.unitDir, name))
	}
	return units
}

// installed lists the files outside protected state that installation creates.
func (p linuxPaths) installed() []string {
	return append([]string{p.root, p.config, p.launcher, p.adminImage, p.cli, p.serviceImage, p.scopeDropIn}, p.units()...)
}

// linuxHost holds the host operations of install and uninstall, so tests can
// run the same code against a temporary layout and a simulated systemd.
type linuxHost struct {
	paths     linuxPaths
	manage    func(context.Context, ...string) error
	directory func(path string, private, create bool) error
	image     func() ([]byte, error)
	hostname  func() (string, error)
	mounts    func() ([]byte, error)
	system    string                                          // the root directory, for tests. Empty: /
	run       func(context.Context, []string) error           // of the root step, for tests
	show      func(context.Context, []string) ([]byte, error) // of systemd/docker, for tests
	installed func([]string) bool                             // of service tests, for tests
	uid       uint32                                          // expected owner of scope dirs, 0 (root) in production
}

func (h linuxHost) rootDir() string {
	if h.system != "" {
		return h.system
	}
	return "/"
}

func (h linuxHost) showFunc() func(context.Context, []string) ([]byte, error) {
	if h.show != nil {
		return h.show
	}
	return linuxUnitShow
}

func (h linuxHost) runFunc() func(context.Context, []string) error {
	if h.run != nil {
		return h.run
	}
	return linuxCommand
}

func (h linuxHost) installedFunc() func([]string) bool {
	if h.installed != nil {
		return h.installed
	}
	return linuxInstalled
}

var linuxSystemHost = linuxHost{paths: linuxSystemPaths, manage: linuxSystemd, directory: linuxDirectory, hostname: os.Hostname,
	mounts: func() ([]byte, error) { return os.ReadFile("/proc/self/mountinfo") },
	image:  func() ([]byte, error) { return linuxReadLimited("/proc/self/exe", agentrelease.MaxBinary) }}

func linuxReadLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("agent installation input is too large")
	}
	return data, nil
}

type linuxInstallOptions struct {
	setup, server, hostname, root, rootSHA256, codeFile string
	silent                                              bool
}

// linuxParseInstall checks the argument combination before any file is read.
func linuxParseInstall(args []string) (linuxInstallOptions, error) {
	var o linuxInstallOptions
	flags := linuxFlags("install")
	flags.StringVar(&o.setup, "setup", "", "setup file downloaded from the console")
	flags.StringVar(&o.server, "server", "", "worker HTTPS origin")
	flags.StringVar(&o.hostname, "hostname", "", "enrolled hostname")
	flags.StringVar(&o.root, "root", "", "pinned installation root PEM")
	flags.StringVar(&o.rootSHA256, "root-sha256", "", "independently obtained SHA-256 of the installation root")
	flags.StringVar(&o.codeFile, "code-file", "", "protected file holding a one-use enrollment code")
	flags.BoolVar(&o.silent, "silent", false, "install and request enrollment without prompts")
	if flags.Parse(args) != nil || flags.NArg() != 0 || (o.setup == "") == (o.root == "") || o.setup != "" && o.server != "" {
		return o, errLinuxInstallUsage
	}
	o.rootSHA256 = strings.ToLower(o.rootSHA256)
	// Silent installation replaces the typed confirmation with the pin, and
	// only a silent installation enrolls in the same command.
	if o.silent && o.rootSHA256 == "" || o.codeFile != "" && !o.silent || o.rootSHA256 != "" && !agentrelease.ValidSHA256(o.rootSHA256) {
		return o, errLinuxInstallUsage
	}
	return o, nil
}

func linuxInstall(ctx context.Context, c clock.Clock, version string, args []string, input io.Reader, out io.Writer) error {
	o, err := linuxParseInstall(args)
	if err != nil {
		return err
	}
	return linuxSystemHost.install(ctx, c, version, o, input, out)
}

// prepare reads and checks every input. It writes nothing.
func (h linuxHost) prepare(o linuxInstallOptions) (linuxConfig, linuxSetup, error) {
	var setup linuxSetup
	if o.setup != "" {
		var err error
		if setup, err = linuxReadSetup(o.setup); err != nil {
			return linuxConfig{}, setup, err
		}
		if o.hostname == "" {
			if o.hostname, err = linuxDefaultHostname(h.hostname); err != nil {
				return linuxConfig{}, setup, err
			}
		}
	} else {
		setup.server = o.server
	}
	config := linuxConfig{Server: setup.server, Hostname: o.hostname, Paths: []string{}, Units: map[string]linuxUnit{}}
	if err := config.validate(); err != nil {
		return config, setup, err
	}
	if o.setup == "" {
		rootPEM, err := linuxReadLimited(o.root, 16<<10)
		if err != nil {
			return config, setup, errors.New("could not read pinned installation root")
		}
		certs, err := pki.ParseCertificatesPEM(rootPEM)
		if err != nil || len(certs) != 1 || certs[0].CheckSignatureFrom(certs[0]) != nil {
			return config, setup, errors.New("invalid pinned installation root")
		}
		setup.rootPEM, setup.sha256 = rootPEM, pki.Fingerprint(certs[0])
	}
	// The setup file vouches only for itself. The administrator's separately
	// obtained digest is the pin.
	if o.rootSHA256 != "" && o.rootSHA256 != setup.sha256 {
		return config, setup, errors.New("the installation root does not match --root-sha256. Compare it with Agents > Install an agent in the trusted console. Nothing was written")
	}
	if o.codeFile != "" {
		code, err := linuxReadCodeFile(o.codeFile)
		clear(code)
		if err != nil {
			return config, setup, err
		}
	}
	return config, setup, nil
}

func (h linuxHost) install(ctx context.Context, c clock.Clock, version string, o linuxInstallOptions, input io.Reader, out io.Writer) error {
	seen := h.seen()
	found, old, err := h.existing()
	if err != nil {
		return err
	}
	if h.halfReleased() != nil {
		return errors.New("a release of this computer did not come to its end. Nothing was changed. " + linuxReleaseStep(o.silent))
	}
	if old != nil && o.hostname == "" {
		o.hostname = old.Hostname
	}
	config, setup, err := h.prepare(o)
	if err != nil {
		return err
	}
	image, err := h.image()
	if err != nil {
		return errors.New("could not read agent executable")
	}
	if old != nil {
		if version != old.InstalledVersion && !linuxVersionIncreases(old.InstalledVersion, version) {
			return fmt.Errorf("the agent on this computer has version %s, and this is %s. Download the current one under Agents in the console. Nothing was changed", old.InstalledVersion, version)
		}
		// The local grants stay, and nothing else of the previous configuration.
		config.Paths, config.PathRules, config.Units, config.ServicesOff, config.TrustRoots = old.Paths, old.PathRules, old.Units, old.ServicesOff, old.TrustRoots
	}
	config.InstalledDigest, config.InstalledVersion = linuxDigest(image), version
	if found && old == nil && o.silent {
		return errors.New("This agent cannot go on with its identity: its configuration is missing or cannot be read (" + h.paths.config + "). Nothing was changed. " + linuxReleaseStep(o.silent))
	}
	again := "" // why the agent cannot go on, for the question before a new key
	if found {
		other, otherRoot, err := h.otherServer(ctx, c, config, old, setup.sha256, o.silent)
		switch {
		case err != nil:
			return err
		case otherRoot:
			return errors.New(linuxOtherRoot + " Nothing was changed.\n" + other + h.advice(o.silent))
		case other != "" && o.silent:
			return errors.New("This agent cannot go on with its identity: " + other + ". Nothing was changed. " + linuxReleaseStep(o.silent))
		case other != "":
			again = "This agent cannot go on with its identity: " + other + "."
		}
	}
	in := bufio.NewReaderSize(input, 64) // one for both questions
	switch {
	case o.silent:
		_, _ = fmt.Fprintf(out, "Agent address:    %s\nHostname:         %s\nRoot SHA-256:     %s (matches --root-sha256)\n", config.Server, config.Hostname, setup.sha256)
	case o.setup != "":
		if found {
			_, _ = fmt.Fprintln(out, "This computer already has an agent. The setup updates it. Its key, its identity and what it may change on this computer stay.")
		}
		// Nothing is written before the administrator confirms the pins.
		if err := linuxConfirmSetup(in, out, setup, config.Hostname); err != nil {
			return err
		}
	}
	unlock, err := h.lock(ctx, c)
	if err != nil {
		return err
	}
	enrolled := false
	switch {
	case h.seen() != seen: // the checks and the answers were about another state
		err = errors.New("the agent on this computer changed while the setup was waiting. Nothing was changed. Run the setup again")
	case found:
		enrolled, err = h.replace(ctx, c, config, old, again, setup.rootPEM, image, o.silent, in, out)
	default:
		var free func()
		if free, err = h.holdRoots(ctx, c); err == nil {
			err = h.write(ctx, config, setup.rootPEM, image)
			free()
		}
	}
	unlock()
	if err != nil {
		return err
	}
	if enrolled {
		_, err = fmt.Fprintln(out, "Updated the agent to version", version+". Configuration is in", h.paths.config, "and protected state is in", h.paths.state+".")
		return err
	}
	if !o.silent {
		_, err = fmt.Fprintln(out, "Installed the agent, systemd service and update watchdog. Configuration is in", h.paths.config, "and protected state is in", h.paths.state+". Next, run vernimp-agent enroll to ask to join with a code, or vernimp-agent enroll --adopt without one.")
		return err
	}
	_, _ = fmt.Fprintln(out, "Installed the agent, systemd service and update watchdog. Configuration is in", h.paths.config, "and protected state is in", h.paths.state+".")
	enrol := []string{"--adopt"}
	if o.codeFile != "" {
		enrol = []string{"--code-file", o.codeFile}
	}
	e := linuxEnrolment{state: h.paths.state, rootPath: h.paths.root, manage: h.manage}
	if err := e.run(ctx, c, config, nil, out, enrol...); err != nil {
		hint := "vernimp-agent enroll --adopt"
		if o.codeFile != "" {
			hint = "vernimp-agent enroll --code-file PATH"
		}
		return fmt.Errorf("the agent is installed, but it has not joined: %w. Check Agents in the console and resume with %s", err, hint)
	}
	what := "This computer asked to join"
	if o.codeFile != "" {
		what = "This computer asked to join with the code"
	}
	_, err = fmt.Fprintln(out, what+". An administrator confirms it under Agents in the console. It only inspects until you allow delivery on its page.")
	return err
}

// lock creates the protected directories and keeps other administration out.
func (h linuxHost) lock(ctx context.Context, c clock.Clock) (func(), error) {
	for _, dir := range []string{h.paths.state, h.paths.configDir} {
		if err := h.directory(dir, true, true); err != nil {
			return nil, err
		}
	}
	return linuxAdminLock(ctx, c, filepath.Join(h.paths.configDir, "admin.lock"))
}

// write puts the program, its units and its configuration in place, over what a
// previous installation left. If that is interrupted, the previous agent or the
// new one runs, and the setup can run again.
func (h linuxHost) write(ctx context.Context, config linuxConfig, rootPEM, image []byte) error {
	p := h.paths
	if err := os.Mkdir(filepath.Dir(p.launcher), 0755); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	for _, dir := range []string{filepath.Dir(p.launcher), p.unitDir, filepath.Dir(p.cli)} {
		if err := h.directory(dir, false, false); err != nil {
			return err
		}
	}
	if config.TrustRoots {
		if err := h.directory(p.roots, true, true); err != nil {
			return err
		}
	}
	target, err := os.Readlink(p.cli)
	linked := err == nil && target == p.adminImage
	if !linked && !linuxMissing(p.cli) {
		return fmt.Errorf("%s exists and is not the command of the agent. Move it away and run the setup again", p.cli)
	}
	var created []string
	var installed bool
	defer func() {
		if !installed {
			// Only files that were absent before. State directory cleanup is
			// left to the administrator if installation is interrupted.
			for _, path := range created {
				_ = linuxRemove(path)
			}
		}
	}()
	write := func(path string, data []byte, mode os.FileMode) error {
		if linuxMissing(path) {
			created = append(created, path)
		}
		return linuxAtomic(path, data, mode)
	}
	if old, err := h.config(); err == nil {
		// Both programs may run until the new configuration is in place.
		old.UpdateDigests, old.UpdateVersions = []string{config.InstalledDigest}, nil
		if err := linuxWriteJSON(p.config, old); err != nil {
			return err
		}
	}
	if err := write(p.serviceImage, image, 0700); err != nil {
		return err
	}
	if err := write(p.launcher, image, 0700); err != nil {
		return err
	}
	if err := write(p.adminImage, image, 0755); err != nil {
		return err
	}
	if linuxMissing(filepath.Join(p.state, "identity.json")) { // it belongs to the root it came from
		if err := write(p.root, rootPEM, 0600); err != nil {
			return err
		}
	}
	for _, name := range linuxUnitNames {
		data, err := deploy.AgentUnits.ReadFile(name)
		if err != nil {
			return err
		}
		if err := write(filepath.Join(p.unitDir, name), data, 0644); err != nil {
			return err
		}
	}
	if len(config.Paths)+len(config.Units) != 0 || !linuxMissing(p.scopeDropIn) {
		if err := h.directory(filepath.Dir(p.scopeDropIn), false, true); err != nil {
			return err
		}
		if err := write(p.scopeDropIn, []byte(linuxScopeUnit(config)), 0644); err != nil {
			return err
		}
	}
	configJSON, err := json.Marshal(config)
	if err != nil {
		return err
	}
	if err := write(p.config, configJSON, 0600); err != nil {
		return err
	}
	if !linked {
		if err := os.Symlink(p.adminImage, p.cli); err != nil {
			return err
		}
	}
	installed = true // keep the intact local installation if systemd is unavailable
	if err := h.manage(ctx, "daemon-reload"); err != nil {
		return err
	}
	if err := h.manage(ctx, "enable", linuxServiceName, linuxWatchdogPath); err != nil {
		return err
	}
	return h.manage(ctx, "start", linuxWatchdogPath)
}

func linuxMissing(path string) bool {
	_, err := os.Lstat(path)
	return errors.Is(err, os.ErrNotExist)
}

// linuxSystemd manages the units of the agent. systemd refuses a unit that
// started five times in ten seconds, and leaves it stopped. A few "allow"
// commands in a row do that, so the count is reset before each start.
func linuxSystemd(ctx context.Context, args ...string) error {
	if reset := linuxResetStarts(args); reset != nil {
		_ = linuxCommand(ctx, append([]string{linuxSystemctl, "--no-ask-password"}, reset...))
	}
	if linuxCommand(ctx, append([]string{linuxSystemctl, "--no-ask-password"}, args...)) != nil {
		return errors.New("systemd agent management failed")
	}
	return nil
}

func linuxResetStarts(args []string) []string {
	if len(args) < 2 || args[0] != "start" && args[0] != "restart" {
		return nil
	}
	return append([]string{"reset-failed", "--"}, args[1:]...)
}

func linuxPrintJSON(out io.Writer, value any) error {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(value)
}

func (h linuxHost) allow(ctx context.Context, c clock.Clock, args []string, out io.Writer) error {
	flags := linuxFlags("allow")
	path := flags.String("path", "", "certificate directory")
	name := flags.String("unit", "", "systemd unit")
	profile := flags.String("profile", "", "service profile")
	action := flags.String("action", "reload", "reload or restart, or watch for OpenClaw Gateway")
	haproxy := flags.String("haproxy-config", "", "local HAProxy configuration")
	digest := flags.String("update-sha256", "", "trusted update digest")
	updateVersion := flags.String("update-version", "", "numbered release for the trusted update digest")
	remove := flags.Bool("remove", false, "remove the scope entry")
	replace := flags.Bool("replace", false, "replace an existing entry on purpose")
	recursive := flags.Bool("recursive", false, "also allow subdirectories")
	uids := flags.String("uids", "", "additional numeric file owners, comma-separated")
	gids := flags.String("gids", "", "additional numeric file groups, comma-separated")
	service := flags.String("service", "", "service from vernimp-agent services, with its fixed profile and configuration test")
	database := flags.String("database-account", "", "with --service mysql: vernimp (default) or root")
	container := flags.String("container", "", "one Docker container that a delivery may restart")
	quadlet := flags.String("quadlet", "", "systemd unit of one Podman Quadlet container that a delivery may restart")
	inspection := flags.String("service-inspection", "", "on or off: read service configurations during an inspection")
	trust := flags.String("trust-roots", "", "on or off: let VERNIMP add trusted root certificates and remove those it added")
	if flags.Parse(args) != nil {
		return errors.New("invalid allowlist arguments")
	}
	actionSet := linuxFlagSet(flags, "action")
	var serviceUnit linuxUnit
	if *database != "" && *service == "" {
		return errors.New("--database-account needs --service mysql")
	}
	if *service != "" {
		if *remove || *haproxy != "" || flags.NArg() != 0 {
			return errors.New("--service sets the configuration test. Remove a grant with --unit NAME --remove")
		}
		chosen := linuxServiceOptions{id: *service, unit: *name, profile: *profile, user: *database}
		if actionSet {
			chosen.action = *action
		}
		grantCtx, cancel := clock.WithTimeout(ctx, requestBudget)
		var err error
		*name, serviceUnit, err = chosen.grant(grantCtx, h.showFunc(), h.installedFunc())
		cancel()
		if err != nil {
			return err
		}
		*profile, *action = serviceUnit.Profile, serviceUnit.Action
	}
	if *container != "" || *quadlet != "" {
		if *container != "" && *quadlet != "" || *name != "" || *service != "" || *profile != "" || *haproxy != "" || *uids != "" || *gids != "" || flags.NArg() != 0 {
			return errors.New("--container and --quadlet name one container and take no other option than --action restart, --replace or --remove")
		}
		if actionSet && *action != "restart" {
			return errors.New("the only action for a container is restart. No signal is known to load new files in every image")
		}
		if *name = *quadlet; *container != "" {
			if *name = linuxservices.ContainerUnit(*container); *name == "" {
				return errors.New("invalid container name. It has at most 83 letters, digits, underscores, periods and hyphens")
			}
		}
		if !linuxservices.QuadletUnit(*quadlet) && *quadlet != "" {
			return errors.New("invalid unit name")
		}
		if !*remove {
			var err error
			containers := linuxContainers{clock: c, state: h.paths.state, root: h.system, show: h.showFunc(), run: h.runFunc()}
			if serviceUnit, err = containers.allow(ctx, *name, *quadlet != ""); err != nil {
				return err
			}
		}
	}
	if *profile == linuxbinding.OpenClaw && !actionSet {
		// New gateways watch the TLS files. Restart is a local opt-in.
		*action = "watch"
	}
	entries := 0
	if *inspection != "" && *inspection != "on" && *inspection != "off" || *inspection != "" && *remove {
		return errors.New("--service-inspection takes on or off")
	}
	if *trust != "" && *trust != "on" && *trust != "off" || *trust != "" && *remove {
		return errors.New("--trust-roots takes on or off")
	}
	if *replace && (*remove || *inspection != "" || *trust != "" || *digest != "") {
		return errors.New("--replace applies only when changing an existing --path, --unit, --service, --container or --quadlet entry")
	}
	for _, v := range []string{*path, *name, *digest, *inspection, *trust} {
		if v != "" {
			entries++
		}
	}
	if entries != 1 || flags.NArg() != 0 && *name == "" {
		return errors.New("specify one of --path, --unit, --service, --container, --quadlet, --service-inspection, --trust-roots or --update-sha256")
	}
	if *path == "" && *name == "" && (*recursive || *uids != "" || *gids != "") || *path == "" && *recursive {
		return errors.New("directory recursion requires --path and UID/GID options require --path or --unit")
	}
	if *digest == "" && *updateVersion != "" || *digest != "" && !*remove && *updateVersion == "" {
		return errors.New("authorizing an update digest requires --update-version")
	}
	if *path != "" && !linuxbinding.Path(*path) || *name != "" && !linuxbinding.Unit(*name) || *digest != "" && !agentrelease.ValidSHA256(*digest) {
		return errors.New("invalid allowlist entry")
	}
	if !*remove && linuxAsideName.MatchString(*path) {
		return errors.New("this directory holds an agent that was set aside. No agent may use it")
	}
	if _, ok := h.trust(c, linuxConfig{}).store(); !ok && *trust == "on" {
		return errors.New("VERNIMP changes trusted roots only on Debian, Ubuntu, Red Hat Enterprise Linux and systems based on them, with the package ca-certificates installed. Nothing was changed")
	}
	unlock, err := linuxAdminLock(ctx, c, filepath.Join(h.paths.configDir, "admin.lock"))
	if err != nil {
		return err
	}
	defer unlock()
	config, err := h.load()
	if err != nil {
		return err
	}
	var entry string
	if *path != "" {
		entry = *path
		if *remove {
			config.Paths = linuxScopeEntry(config.Paths, *path, true)
			delete(config.PathRules, *path)
		} else {
			owners, err := linuxParseIDs(*uids)
			if err != nil {
				return err
			}
			groups, err := linuxParseIDs(*gids)
			if err != nil {
				return err
			}
			rule := linuxPathRule{Recursive: *recursive, UIDs: owners, GIDs: groups}
			if slices.Contains(config.Paths, *path) {
				old := config.PathRules[*path]
				if !old.equal(rule) && !*replace {
					return linuxPathConflict(*path, "", old, rule)
				}
			} else if ancestor := linuxbinding.ScopeDirectory(config.Paths, *path); ancestor != "" && config.PathRules[ancestor].Recursive && !*replace {
				return linuxPathConflict(*path, ancestor, config.PathRules[ancestor], rule)
			}
			scope := linuxScope{root: h.rootDir(), uid: h.uid}
			probe, err := scope.openLocal(*path + "/.vernimp-scope-check")
			if err != nil {
				return err
			}
			probe.close()
			config.Paths = linuxScopeEntry(config.Paths, *path, false)
			if config.PathRules == nil {
				config.PathRules = make(map[string]linuxPathRule)
			}
			config.PathRules[*path] = rule
		}
	} else if *name != "" {
		entry = *name
		if config.Units == nil {
			config.Units = make(map[string]linuxUnit)
		}
		if *remove {
			delete(config.Units, *name)
		} else {
			var unit linuxUnit
			if serviceUnit.Container != nil {
				unit = serviceUnit
			} else {
				owners, err := linuxParseIDs(*uids)
				if err != nil || len(owners) > 1 {
					return errors.New("a unit requires a single numeric --uids value")
				}
				groups, err := linuxParseIDs(*gids)
				if err != nil || len(groups) > 1 {
					return errors.New("a unit requires a single numeric --gids value")
				}
				if (len(owners) == 0) != (len(groups) == 0) {
					return errors.New("unit ownership overrides require both --uids and --gids")
				}
				uid, gid, err := linuxUnitAccounts(ctx, *name, *profile, owners, groups, h.showFunc())
				if err != nil {
					return err
				}
				unit = linuxUnit{Profile: *profile, Action: *action, HAProxyConfig: *haproxy, Test: flags.Args()}
				if *service != "" {
					unit = serviceUnit
				}
				unit.UID, unit.GID = uid, gid
			}
			if old, exists := config.Units[*name]; exists && !old.equal(unit) && !old.sameContainerKind(unit) && !*replace {
				return linuxUnitConflict(*name, old, unit)
			}
			config.Units[*name] = unit
		}
		delete(config.left, *name)
	} else if *inspection != "" {
		entry = "service inspection " + *inspection
		config.ServicesOff = *inspection == "off"
	} else if *trust != "" {
		entry = "trusted root changes " + *trust
		config.TrustRoots = *trust == "on"
	} else {
		entry = *digest
		config.UpdateDigests = linuxScopeEntry(config.UpdateDigests, *digest, *remove)
		if config.UpdateVersions == nil {
			config.UpdateVersions = make(map[string]string)
		}
		delete(config.UpdateVersions, *digest)
		if !*remove {
			config.UpdateVersions[*digest] = *updateVersion
		}
	}
	if err := config.validate(); err != nil {
		return err
	}
	if _, err := os.Lstat(filepath.Join(h.paths.state, "update-ready")); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("update in progress. Retry after %s", c.Now().Add(30*time.Second).UTC().Format(time.RFC3339))
	}
	if err := h.directory(filepath.Dir(h.paths.scopeDropIn), false, true); err != nil {
		return err
	}
	write := func() error {
		// A root step that began before this ends before the permission changes.
		free, err := h.holdRoots(ctx, c)
		if err != nil {
			return fmt.Errorf("%w. Nothing was changed", err)
		}
		defer free()
		if _, err := os.Lstat(filepath.Join(h.paths.state, "update-ready")); !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("update in progress. Retry after %s", c.Now().Add(30*time.Second).UTC().Format(time.RFC3339))
		}
		if *trust == "on" {
			if err := h.directory(h.paths.roots, true, true); err != nil {
				return fmt.Errorf("%s: %w", h.paths.roots, err)
			}
		}
		if err := linuxAtomic(h.paths.scopeDropIn, []byte(linuxScopeUnit(config)), 0644); err != nil {
			return err
		}
		if err := linuxWriteJSON(h.paths.config, config); err != nil {
			return err
		}
		if err := appendTaskOutcome(h.paths.state, c.Now(), "allowlist", map[bool]string{true: "removed", false: "added"}[*remove]+" "+entry); err != nil {
			return err
		}
		return h.manage(ctx, "daemon-reload")
	}
	err = h.manage(ctx, "stop", linuxWatchdogPath, linuxServiceName)
	if err == nil {
		err = write()
	}
	if err := errors.Join(err, h.manage(ctx, "start", linuxWatchdogPath, linuxServiceName)); err != nil {
		return err
	}
	switch *trust {
	case "on":
		_, err = fmt.Fprintln(out, "VERNIMP can now change the trusted roots of this computer. An administrator approves each root in the console, which shows this computer as ready within a few minutes.")
		return err
	case "off":
		_, err = fmt.Fprintln(out, "VERNIMP can no longer change the trusted roots of this computer. Roots that it added stay trusted.")
		return err
	}
	return linuxPrintJSON(out, config.advertise(runtime.GOARCH))
}

// linuxScopeUnit lets the service write to the allowed directories alone.
func linuxScopeUnit(config linuxConfig) string {
	return "[Service]\nReadWritePaths=" + strings.Join(append([]string{linuxState}, config.Paths...), " ") + "\n" + linuxEngineSockets
}

func linuxParseIDs(list string) ([]int, error) {
	if list == "" {
		return nil, nil
	}
	values := strings.Split(list, ",")
	if len(values) > 16 {
		return nil, errors.New("at most 16 numeric IDs are allowed")
	}
	ids := make([]int, 0, len(values))
	for _, value := range values {
		id, err := strconv.Atoi(value)
		if err != nil || !linuxValidID(id) || strconv.Itoa(id) != value {
			return nil, errors.New("invalid numeric file ownership ID")
		}
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return slices.Compact(ids), nil
}

var errLinuxUnitAccount = errors.New("unit_account_unresolved: use --uids and --gids with the service's numeric IDs")

func linuxUnitShow(ctx context.Context, args []string) ([]byte, error) {
	return linuxExec(ctx, args).Output()
}

func linuxUnitAccounts(ctx context.Context, name, profile string, owners, groups []int, show func(context.Context, []string) ([]byte, error)) (int, int, error) {
	ctx, cancel := clock.WithTimeout(ctx, requestBudget)
	defer cancel()
	args := []string{linuxSystemctl, "--no-ask-password", "show", "--property=LoadState,User,Group,DynamicUser", "--", name}
	raw, err := show(ctx, args)
	if err != nil {
		return 0, 0, errLinuxUnit
	}
	values := make(map[string]string)
	for _, line := range strings.Split(string(raw), "\n") {
		if field, value, ok := strings.Cut(line, "="); ok {
			values[field] = value
		}
	}
	if values["LoadState"] != "loaded" {
		return 0, 0, errLinuxUnit
	}
	if profile == linuxbinding.OpenClaw && values["DynamicUser"] == "yes" {
		return 0, 0, errors.New("OpenClaw TLS requires a static service account so the key stays readable after a restart")
	}
	override := len(owners) == 1 && len(groups) == 1
	if override && profile != linuxbinding.OpenClaw {
		return owners[0], groups[0], nil
	}
	if values["DynamicUser"] == "yes" {
		return 0, 0, nil
	}
	username := values["User"]
	if username == "" {
		username = "root"
	}
	var account *user.User
	if _, err := strconv.Atoi(username); err == nil {
		account, err = user.LookupId(username)
		if err != nil {
			return 0, 0, errLinuxUnitAccount
		}
	} else {
		account, err = user.Lookup(username)
		if err != nil {
			return 0, 0, errLinuxUnitAccount
		}
	}
	group := account.Gid
	if explicit := values["Group"]; explicit != "" {
		if _, err := strconv.Atoi(explicit); err == nil {
			group = explicit
		} else {
			named, err := user.LookupGroup(explicit)
			if err != nil {
				return 0, 0, errLinuxUnitAccount
			}
			group = named.Gid
		}
	}
	uid, uErr := strconv.Atoi(account.Uid)
	gid, gErr := strconv.Atoi(group)
	if uErr != nil || gErr != nil || !linuxValidID(uid) || !linuxValidID(gid) {
		return 0, 0, errLinuxUnitAccount
	}
	// The gateway reads the key itself. Its file access check must use the
	// service identity, even when the administrator supplied explicit IDs.
	if override && (owners[0] != uid || groups[0] != gid) {
		return 0, 0, errors.New("OpenClaw TLS requires the unit's systemd user and group. Omit --uids and --gids to use them")
	}
	return uid, gid, nil
}

func linuxScopeEntry(entries []string, entry string, remove bool) []string {
	entries = slices.DeleteFunc(entries, func(s string) bool { return s == entry })
	if !remove {
		entries = append(entries, entry)
	}
	slices.Sort(entries)
	return entries
}

// sameLinuxIDs ignores order and repetition, which a file written by hand can have.
func sameLinuxIDs(a, b []int) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(slices.Compact(a), slices.Compact(b))
}

func (r linuxPathRule) equal(other linuxPathRule) bool {
	return r.Recursive == other.Recursive && sameLinuxIDs(r.UIDs, other.UIDs) && sameLinuxIDs(r.GIDs, other.GIDs)
}

func (u linuxUnit) equal(other linuxUnit) bool {
	sameContainer := (u.Container == nil) == (other.Container == nil) &&
		(u.Container == nil || *u.Container == *other.Container)
	return u.Profile == other.Profile && u.Action == other.Action &&
		u.HAProxyConfig == other.HAProxyConfig && slices.Equal(u.Test, other.Test) &&
		u.UID == other.UID && u.GID == other.GID && u.Service == other.Service && u.Account == other.Account && sameContainer
}

// sameContainerKind reports whether both grants are for the same container
// mechanism (Docker or Podman Quadlet), so renewing a recreated container works
// without --replace while a collision with a non-container unit is refused.
func (u linuxUnit) sameContainerKind(other linuxUnit) bool {
	return u.Container != nil && other.Container != nil && (u.Container.Quadlet != "") == (other.Container.Quadlet != "")
}

func linuxJoinPlain(items []string) string {
	switch len(items) {
	case 0:
		return ""
	case 1:
		return items[0]
	default:
		return strings.Join(items[:len(items)-1], ", ") + " and " + items[len(items)-1]
	}
}

func linuxJoinIDs(ids []int) string {
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = strconv.Itoa(id)
	}
	return strings.Join(parts, ", ")
}

func linuxDescribePathRule(r linuxPathRule) string {
	parts := []string{"this directory only"}
	if r.Recursive {
		parts[0] = "this directory and its subdirectories"
	}
	if len(r.UIDs) == 0 && len(r.GIDs) == 0 {
		parts = append(parts, "owners: root and the service's account")
	} else {
		if len(r.UIDs) == 0 {
			parts = append(parts, "UID: root and the service's account")
		} else {
			parts = append(parts, "UID "+linuxJoinIDs(r.UIDs))
		}
		if len(r.GIDs) == 0 {
			parts = append(parts, "GID: root and the service's account")
		} else {
			parts = append(parts, "GID "+linuxJoinIDs(r.GIDs))
		}
	}
	return strings.Join(parts, "; ")
}

func linuxDiffIDs(label string, oldIDs, nextIDs []int) (lost, added string) {
	switch {
	case sameLinuxIDs(oldIDs, nextIDs):
		return "", ""
	case len(oldIDs) == 0 && len(nextIDs) != 0:
		return "default service " + label + " access", ""
	case len(oldIDs) != 0 && len(nextIDs) == 0:
		return "explicit " + label + "s (" + linuxJoinIDs(oldIDs) + ")", ""
	}
	var drop, add []int
	for _, id := range oldIDs {
		if !slices.Contains(nextIDs, id) {
			drop = append(drop, id)
		}
	}
	for _, id := range nextIDs {
		if !slices.Contains(oldIDs, id) {
			add = append(add, id)
		}
	}
	if len(drop) > 0 {
		lost = label + " " + linuxJoinIDs(drop)
	}
	if len(add) > 0 {
		added = "add " + label + " " + linuxJoinIDs(add)
	}
	return lost, added
}

func linuxPathConflict(target, ancestor string, old, next linuxPathRule) error {
	var lost, added []string
	if old.Recursive && !next.Recursive {
		lost = append(lost, "access to subdirectories (--recursive)")
	} else if !old.Recursive && next.Recursive {
		added = append(added, "also allow subdirectories (--recursive)")
	}
	if l, a := linuxDiffIDs("UID", old.UIDs, next.UIDs); l != "" {
		lost = append(lost, l)
	} else if a != "" {
		added = append(added, a)
	}
	if l, a := linuxDiffIDs("GID", old.GIDs, next.GIDs); l != "" {
		lost = append(lost, l)
	} else if a != "" {
		added = append(added, a)
	}
	if ancestor != "" {
		if len(lost) > 0 {
			return fmt.Errorf("%s is already covered by %s (%s). Adding a separate rule for %s would override it there and lose %s. Nothing was changed. To override it on purpose, run the command again with --replace.",
				target, ancestor, linuxDescribePathRule(old), target, linuxJoinPlain(lost))
		}
		return fmt.Errorf("%s is already covered by %s (%s). Adding a separate rule for %s would override it there. Nothing was changed. To add it anyway, run the command again with --replace.",
			target, ancestor, linuxDescribePathRule(old), target)
	}
	if len(lost) > 0 {
		return fmt.Errorf("%s is already allowed (%s). Replacing it would lose %s. Nothing was changed. To replace it on purpose, run the command again with --replace (include every option you want to keep).",
			target, linuxDescribePathRule(old), linuxJoinPlain(lost))
	}
	return fmt.Errorf("%s is already allowed (%s). This command would widen it to %s. Nothing was changed. To change it on purpose, run the command again with --replace.",
		target, linuxDescribePathRule(old), linuxJoinPlain(added))
}

func linuxDescribeUnit(u linuxUnit) string {
	if u.Container != nil {
		if u.Container.Quadlet != "" {
			return fmt.Sprintf("Podman Quadlet container (%s, action %s)", u.Container.Quadlet, u.Action)
		}
		if u.Container.Project != "" {
			return fmt.Sprintf("Docker Compose container (%s/%s, action %s)", u.Container.Project, u.Container.Service, u.Action)
		}
		return fmt.Sprintf("Docker container (action %s)", u.Action)
	}
	parts := []string{"profile " + u.Profile, "action " + u.Action}
	if u.Service != "" {
		parts = append(parts, "service "+u.Service)
	}
	if u.Account != "" {
		parts = append(parts, "database account "+u.Account)
	}
	if u.HAProxyConfig != "" {
		parts = append(parts, "HAProxy config "+u.HAProxyConfig)
	}
	if len(u.Test) > 0 {
		parts = append(parts, "test "+strings.Join(u.Test, " "))
	}
	parts = append(parts, fmt.Sprintf("account %d:%d", u.UID, u.GID))
	return strings.Join(parts, "; ")
}

func linuxOrNone(name string) string {
	if name == "" {
		return "none"
	}
	return name
}

func linuxUnitConflict(name string, old, next linuxUnit) error {
	var lost []string
	switch {
	case old.Container != nil && next.Container == nil:
		lost = append(lost, "the container restart grant")
	case old.Container == nil && next.Container != nil:
		lost = append(lost, fmt.Sprintf("the %s grant (%s)", old.Profile, linuxDescribeUnit(old)))
	default:
		if old.Profile != next.Profile {
			lost = append(lost, fmt.Sprintf("profile %s (would become %s)", old.Profile, next.Profile))
		}
		if old.Action != next.Action {
			lost = append(lost, fmt.Sprintf("action %s (would become %s)", old.Action, next.Action))
		}
		if old.Service != next.Service {
			if old.Service != "" {
				lost = append(lost, "service command for "+old.Service)
			} else {
				lost = append(lost, "plain unit activation (would use service "+next.Service+")")
			}
		}
		if old.Account != next.Account {
			lost = append(lost, fmt.Sprintf("database account %s (would become %s)", linuxOrNone(old.Account), linuxOrNone(next.Account)))
		}
		if old.HAProxyConfig != next.HAProxyConfig {
			if old.HAProxyConfig != "" {
				lost = append(lost, "HAProxy config "+old.HAProxyConfig)
			} else {
				lost = append(lost, "previous configuration (would set HAProxy config "+next.HAProxyConfig+")")
			}
		}
		if !slices.Equal(old.Test, next.Test) {
			if len(old.Test) > 0 {
				lost = append(lost, fmt.Sprintf("test command %q", strings.Join(old.Test, " ")))
			} else {
				lost = append(lost, fmt.Sprintf("built-in test (would use %q)", strings.Join(next.Test, " ")))
			}
		}
		if old.UID != next.UID || old.GID != next.GID {
			lost = append(lost, fmt.Sprintf("account %d:%d (would become %d:%d)", old.UID, old.GID, next.UID, next.GID))
		}
	}
	return fmt.Errorf("%s is already allowed (%s). Replacing it would lose %s. Nothing was changed. To replace it on purpose, run the command again with --replace.",
		name, linuxDescribeUnit(old), linuxJoinPlain(lost))
}

func linuxRecoverFiles(ctx context.Context, c clock.Clock, out io.Writer) error {
	unlock, err := linuxAdminLock(ctx, c, filepath.Join(linuxConfigDir, "admin.lock"))
	if err != nil {
		return err
	}
	defer unlock()
	config, err := linuxSystemHost.load()
	if err != nil {
		return err
	}
	files := linuxFiles{scope: config.scope(), state: linuxState, units: config.Units, show: linuxUnitShow}
	return files.recover(ctx, out, linuxSystemd)
}

func (files linuxFiles) recover(ctx context.Context, out io.Writer, manage func(context.Context, ...string) error) error {
	if err := manage(ctx, "stop", linuxServiceName); err != nil {
		return err
	}
	tx, err := linuxReadTransaction(files.pending())
	defer tx.zero()
	if errors.Is(err, os.ErrNotExist) {
		return manage(ctx, "start", linuxServiceName)
	}
	if err != nil {
		return errors.Join(fmt.Errorf("%s cannot be read, so no file was restored: %w", files.pending(), err), manage(ctx, "start", linuxServiceName))
	}
	if tx.Phase == "applied" {
		return errors.Join(errors.New("transaction is already applied and will be settled on the next delivery poll"),
			manage(ctx, "start", linuxServiceName))
	}
	if tx.database() {
		text := "The server presents the new certificate and uses the files of the delivery. The delivery is complete, and no file was restored."
		err := files.settleDatabase(ctx, tx, errLinuxActivation, true)
		switch {
		case errors.Is(err, errLinuxActivation):
			text, err = "Restored the previous files. The server was not asked to load them. If it is stopped, you can start it now.", nil
			if tx.From != tx.Live {
				text += " Before the delivery, it presented another certificate than the one in these files."
			}
		case err != nil:
			text = "The delivery is still open, and no file was restored. It settles by itself when the reason below ends. To give it up instead, stop the server at a planned time, run this command again, then start the server."
		}
		_, _ = fmt.Fprintln(out, text)
		return errors.Join(err, manage(ctx, "start", linuxServiceName))
	}
	if err := files.restore(tx); err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, "Restored the previous files. The agent remains stopped while you check and reload the affected service.")
	return err
}

// linuxSetupLimit bounds the console's setup file. It carries only the worker
// origin and the public installation root: no code, key or other secret.
const linuxSetupLimit = 32 << 10

var errLinuxInstallUsage = errors.New("usage: vernimp-agent install --setup FILE [--hostname NAME] [--root-sha256 HEX], " +
	"vernimp-agent install --setup FILE --silent --root-sha256 HEX [--hostname NAME] [--code-file FILE], " +
	"or vernimp-agent install --server URL --hostname NAME --root FILE [--silent --root-sha256 HEX [--code-file FILE]]")

type linuxSetup struct {
	server  string
	rootPEM []byte
	sha256  string
}

// linuxReadSetup reads a setup file without following links or blocking on
// special files, and accepts exactly the four documented fields.
func linuxReadSetup(path string) (linuxSetup, error) {
	invalid := errors.New("invalid setup file. Download a new vernimp-setup.json from the console")
	info, err := os.Lstat(path)
	if err != nil {
		return linuxSetup{}, errors.New("could not read the setup file")
	}
	if !info.Mode().IsRegular() || info.Size() > linuxSetupLimit {
		return linuxSetup{}, errors.New("the setup file must be a regular file of at most 32 KiB")
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return linuxSetup{}, errors.New("could not read the setup file")
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || !os.SameFile(info, st) {
		return linuxSetup{}, errors.New("the setup file changed while it was read")
	}
	raw, err := io.ReadAll(io.LimitReader(f, linuxSetupLimit+1))
	if err != nil || len(raw) > linuxSetupLimit {
		return linuxSetup{}, errors.New("the setup file must be a regular file of at most 32 KiB")
	}
	fields, err := linuxSetupFields(raw)
	if err != nil {
		return linuxSetup{}, invalid
	}
	if string(fields["version"]) != "1" {
		return linuxSetup{}, errors.New("unsupported setup file version. Download a new vernimp-setup.json from the console")
	}
	var server, rootPEM, digest string
	for name, dst := range map[string]*string{"serverUrl": &server, "rootPem": &rootPEM, "rootSha256": &digest} {
		if json.Unmarshal(fields[name], dst) != nil {
			return linuxSetup{}, invalid
		}
	}
	if consoleOrigin(server) != server || server == "" || strings.HasSuffix(server, "/") {
		return linuxSetup{}, errors.New("invalid worker address in the setup file")
	}
	if !agentrelease.ValidSHA256(digest) {
		return linuxSetup{}, errors.New("invalid root SHA-256 in the setup file")
	}
	block, rest := pem.Decode([]byte(rootPEM))
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return linuxSetup{}, errors.New("invalid pinned installation root")
	}
	certs, err := pki.ParseCertificatesPEM([]byte(rootPEM))
	if err != nil || len(certs) != 1 || certs[0].CheckSignatureFrom(certs[0]) != nil {
		return linuxSetup{}, errors.New("invalid pinned installation root")
	}
	if pki.Fingerprint(certs[0]) != digest {
		return linuxSetup{}, errors.New("the root SHA-256 in the setup file does not match its certificate. Download a new vernimp-setup.json from the console")
	}
	return linuxSetup{server: server, rootPEM: pki.EncodeCertificatesPEM(certs[0]), sha256: digest}, nil
}

// linuxSetupFields decodes one JSON object with exactly the expected keys.
// Keys match case-sensitively and may not repeat.
func linuxSetupFields(raw []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, errors.New("not an object")
	}
	fields := make(map[string]json.RawMessage, 4)
	for dec.More() {
		tok, err := dec.Token()
		key, ok := tok.(string)
		if err != nil || !ok {
			return nil, errors.New("invalid key")
		}
		switch key {
		case "version", "serverUrl", "rootPem", "rootSha256":
		default:
			return nil, errors.New("unknown field")
		}
		if _, seen := fields[key]; seen {
			return nil, errors.New("repeated field")
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, err
		}
		fields[key] = value
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, errors.New("unterminated object")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data")
	}
	if len(fields) != 4 {
		return nil, errors.New("missing field")
	}
	return fields, nil
}

// linuxDefaultHostname never guesses a domain. A short name is usable only
// when the administrator selects it explicitly with --hostname.
func linuxDefaultHostname(lookup func() (string, error)) (string, error) {
	name, err := lookup()
	name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if err != nil || !strings.Contains(name, ".") || !internalca.ValidDNSName(name) {
		return "", errors.New("the system does not report a full DNS name. Run the command again with --hostname NAME using the name entered under Agents")
	}
	return name, nil
}

// linuxConfirmSetup shows the proposed settings and reads a confirmation
// from standard input before installation writes any files.
func linuxConfirmSetup(in io.Reader, out io.Writer, setup linuxSetup, hostname string) error {
	_, _ = fmt.Fprintf(out, "Agent address:    %s\nHostname:         %s\nRoot SHA-256:     %s\n", setup.server, hostname, setup.sha256)
	_, _ = fmt.Fprint(out, "Compare the address and root SHA-256 with Agents > Install an agent in the trusted console. Type yes to continue: ")
	line, err := bufio.NewReaderSize(in, 64).ReadSlice('\n')
	_, _ = fmt.Fprintln(out)
	if err != nil && !errors.Is(err, io.EOF) || string(bytes.TrimSpace(line)) != "yes" {
		return errors.New("installation cancelled. Nothing was written")
	}
	return nil
}
