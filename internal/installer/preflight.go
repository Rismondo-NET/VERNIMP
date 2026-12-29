package installer

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

// Answers contains no secrets; unset values use the safe local defaults.
type Answers struct {
	Listen       string   `json:"listen"`
	AllowedHosts []string `json:"allowed_hosts"`
	DataDir      string   `json:"data_dir"`
}

var dataPath = regexp.MustCompile(`^(/[A-Za-z0-9_-][A-Za-z0-9_.-]*){2,}$`)

func defaults() Answers { return Answers{Listen: "127.0.0.1:8443", DataDir: defaultData} }

func (a *Answers) validate() error {
	address, err := netip.ParseAddrPort(a.Listen)
	if err != nil || address.Port() < 1024 || address.Addr().Zone() != "" {
		return errors.New("listen must be a private or loopback IP literal with a port from 1024 to 65535")
	}
	ip := address.Addr().Unmap()
	if !(ip.IsPrivate() || ip.IsLoopback()) {
		return errors.New("listen must be a private or loopback IP literal")
	}
	if err := (netguard.Policy{Hosts: []string{ip.String()}, AllowLoopback: true, PrivateOnly: true}).Check(ip.String(), ip); err != nil {
		return errors.New("listen is not an allowed local address")
	}
	a.Listen = netip.AddrPortFrom(ip, address.Port()).String()
	if len(a.AllowedHosts) == 0 {
		a.AllowedHosts = []string{ip.String()}
	}
	if len(a.AllowedHosts) > 32 {
		return errors.New("use at most 32 console host names")
	}
	for i := range a.AllowedHosts {
		a.AllowedHosts[i] = strings.ToLower(strings.TrimSpace(a.AllowedHosts[i]))
		if v, err := netip.ParseAddr(strings.Trim(a.AllowedHosts[i], "[]")); err == nil {
			if v.Zone() != "" {
				return errors.New("console IP addresses cannot contain a zone")
			}
			a.AllowedHosts[i] = v.Unmap().String()
		}
	}
	if _, _, err := internalca.SplitHosts(a.AllowedHosts); err != nil {
		return errors.New("allowed_hosts must contain unique DNS names or IP literals for the console certificate")
	}
	if !dataPath.MatchString(a.DataDir) || a.DataDir != path.Clean(a.DataDir) || len(a.DataDir) > 240 || !(strings.HasPrefix(a.DataDir, "/var/lib/") || strings.HasPrefix(a.DataDir, "/srv/") || strings.HasPrefix(a.DataDir, "/mnt/") || strings.HasPrefix(a.DataDir, "/opt/")) || a.DataDir == optDir || strings.HasPrefix(a.DataDir, optDir+"/") {
		return errors.New("data_dir must be a dedicated directory under /var/lib, /srv, /mnt or /opt, outside the release tree, without spaces or special characters")
	}
	return nil
}

func (a Answers) config() app.Config {
	return app.Config{Listen: a.Listen, AllowedHosts: a.AllowedHosts, Database: path.Join(a.DataDir, dbName), KEKFile: "/run/credentials/vernimpd.service/kek", KEKSourceFile: keyPath, ServiceUser: account, StaticDir: current + "/web/static", BrandDir: current + "/web/brand"}
}

// credentialProbeArgs is a service with the account rules and the credential of
// the server, for a file that everybody may read. The Debian 13 image from
// linuxcontainers.org removes credentials from every service with a rule of
// its own, and some containers refuse the mount that systemd needs.
// The script has its own exit code, so that a manager that could not start it
// is not taken for a refusal. systemd names the unit, because two checks may
// run at the same time.
func credentialProbeArgs() []string {
	return []string{
		"--quiet", "--wait", "--collect", "--service-type=exec",
		"--property=User=nobody", "--property=LoadCredential=check:/etc/passwd", "--property=RuntimeMaxSec=20s",
		"--property=ProtectSystem=strict", "--property=ProtectHome=yes", "--property=PrivateTmp=yes", "--property=NoNewPrivileges=yes",
		"--", "/bin/sh", "-c", `[ -r "$CREDENTIALS_DIRECTORY/check" ] || exit 42`,
	}
}

var errNoCredential = errors.New("the service got no credential")

// credentialAnswer reads the exit code of the test service: 42 from its
// script, 243 from systemd when it cannot set up credentials.
func credentialAnswer(err error) error {
	var exit interface{ ExitCode() int }
	if errors.As(err, &exit) && (exit.ExitCode() == 42 || exit.ExitCode() == 243) {
		return errNoCredential
	}
	return err
}

type finding struct{ severity, what, action string }

func distroSupported(i systemInfo) bool {
	switch i.distro {
	case "debian":
		return i.distroVersion == "12" || i.distroVersion == "13"
	case "ubuntu":
		return i.distroVersion == "22.04" || i.distroVersion == "24.04" || i.distroVersion == "26.04"
	case "rhel", "centos", "rocky", "almalinux", "ol", "eurolinux":
		var major int
		_, err := fmt.Sscanf(i.distroVersion, "%d", &major)
		return err == nil && major >= 9
	}
	return false
}

// Minimum systemd versions for service directives in the shipped profiles.
// Version checks do not establish that this kernel/container permits them.
var serviceDirectives = map[string]int{
	"Type": 1, "ExecCondition": 243, "TimeoutStartSec": 1, "PrivateNetwork": 209, "User": 1, "Group": 1, "ExecStart": 1, "WorkingDirectory": 1, "Restart": 1, "RestartSec": 1, "TimeoutStopSec": 1, "SyslogIdentifier": 1, "UMask": 1, "LimitNOFILE": 1,
	"LoadCredential": 247, "StateDirectory": 235, "StateDirectoryMode": 235, "ReadWritePaths": 231, "ProtectSystem": 214, "ProtectHome": 214, "PrivateTmp": 183, "NoNewPrivileges": 187,
	"CapabilityBoundingSet": 1, "AmbientCapabilities": 229, "RestrictAddressFamilies": 211, "LockPersonality": 235, "MemoryDenyWriteExecute": 231, "RestrictRealtime": 231,
	"RestrictSUIDSGID": 242, "RestrictNamespaces": 233, "SystemCallArchitectures": 209, "SystemCallFilter": 187, "SystemCallErrorNumber": 209,
}

func unitSupport(b *Bundle, version int) (string, error) {
	for _, name := range []string{units[0], units[1], UpdaterService, UpdateBackup, UpdateRestore} {
		if b.Files["deploy/"+name] == "" {
			continue
		}
		data, err := b.read("deploy/" + name)
		if err != nil {
			return "", err
		}
		inService := false
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "[") {
				inService = line == "[Service]"
				continue
			}
			if !inService || line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
				continue
			}
			key, value, _ := strings.Cut(line, "=")
			key = strings.TrimSpace(key)
			minVersion, ok := serviceDirectives[key]
			if key == "ProtectSystem" && strings.TrimSpace(value) == "strict" {
				minVersion = 232
			}
			if !ok {
				return "The unit contains a directive whose minimum systemd version is unknown.", nil
			}
			if version < minVersion {
				return fmt.Sprintf("systemd %d does not support %s in %s (needs %d).", version, key, name, minVersion), nil
			}
		}
	}
	return "", nil
}

// preflight checks the server and the answers. An installation shows what
// needs attention; the preflight command and --verbose show everything.
func (c *command) preflight(ctx context.Context, i systemInfo, b *Bundle, a Answers, named settingsAnswers, s *installState, force bool) (bool, error) {
	findings, forced, err := c.examine(ctx, i, b, &a, named, s, force)
	if err != nil {
		return forced, err
	}
	return forced, c.report(findings)
}

// preflightHost checks a new server before the first question is asked. It
// speaks only when the installation cannot go on.
func (c *command) preflightHost(ctx context.Context, i systemInfo, b *Bundle, force bool) error {
	findings, _, err := c.examine(ctx, i, b, nil, settingsAnswers{}, nil, force)
	if err != nil || !slices.ContainsFunc(findings, func(f finding) bool { return f.severity == "STOP" }) {
		return err
	}
	return c.report(findings)
}

var errPreflightBlocked = errors.New("this server is not ready for the installation; see the lines marked STOP")

func (c *command) report(findings []finding) error {
	blocked := false
	for _, f := range findings {
		blocked = blocked || f.severity == "STOP"
		if f.severity != "INFO" || c.verbose {
			c.say("%s: %s %s\n", f.severity, f.what, f.action)
		}
	}
	if blocked {
		return cause.With(errPreflightBlocked, "installer_preflight_blocked", map[string]any{"severity": "stop"})
	}
	return nil
}

// examine collects the findings. Without answers only what does not depend on
// them is checked.
func (c *command) examine(ctx context.Context, i systemInfo, b *Bundle, a *Answers, named settingsAnswers, s *installState, force bool) ([]finding, bool, error) {
	var findings []finding
	add := func(sev, what, action string) { findings = append(findings, finding{sev, what, action}) }
	forced := false
	unsupported := func(what, action string) {
		if force {
			forced = true
			add("WARNING", what, action+" The override will be recorded.")
		} else {
			add("STOP", what, action+" Use --force-unsupported only after assessing the risk.")
		}
	}
	if i.os != "linux" || !supportedArch(i.arch) {
		add("STOP", "This operating system or architecture is not supported.", "Use Linux on amd64 or arm64.")
	} else {
		add("INFO", "The architecture is linux/"+i.arch+".", "Use the release built for this architecture.")
	}
	if !i.root {
		add("STOP", "The installer is not running as root.", "Run it as root on the target host.")
	}
	if b.Dirty {
		if err := c.checkDirty(s, b); err != nil {
			add("STOP", err.Error()+".", "Install a clean release built from a tagged commit.")
		} else {
			add("WARNING", fmt.Sprintf("Release %s was built from uncommitted changes (digest %s).", b.Version, b.DirtyDigest), "Lab hosts only; it carries no proof that its bytes came from the named commit.")
		}
	}
	if !distroSupported(i) {
		unsupported("This Linux distribution and release are outside the supported set. Found "+i.distro+" "+i.distroVersion+".", "Use a supported guest: Debian 12/13, Ubuntu 22.04/24.04/26.04 LTS, or RHEL-family 9 or later.")
	} else {
		add("INFO", "The distribution is supported.", "Keep it patched.")
	}
	if !i.systemdPID1 {
		add("STOP", "Cannot confirm systemd as PID 1 in this guest.", "Use a supported guest booted with systemd.")
	}
	if i.managerVersion == 0 {
		add("STOP", "A running systemd manager could not be queried.", "Use a supported guest with systemd as PID 1.")
	} else {
		problem, err := unitSupport(b, i.managerVersion)
		if err != nil {
			return nil, false, err
		}
		if problem != "" {
			if s != nil && (force || s.Forced) {
				forced = true
				add("WARNING", problem, "Continuing an existing installation with the support override.")
			} else {
				add("STOP", problem, "Use a supported guest with a newer systemd.")
			}
		} else if !i.seccomp {
			add("STOP", "Cannot confirm systemd seccomp support for SystemCallFilter.", "Use a supported guest with systemd built with +SECCOMP.")
		} else {
			add("INFO", fmt.Sprintf("systemd %d supports the shipped service directives.", i.managerVersion), "Service startup also depends on guest policy.")
		}
	}
	// An installation that runs has its key. Ask before the first one only.
	if i.root && i.systemdPID1 && i.managerVersion >= serviceDirectives["LoadCredential"] && (s == nil || s.Phase != installed) {
		switch err := c.host.serviceCredential(ctx); {
		case errors.Is(err, errNoCredential) && i.virtualization == "lxc":
			add("STOP", "systemd cannot hand the encryption key to the service on this server.", "This LXC container refuses service credentials or removes them. Ask its provider for a container made from the Proxmox VE Debian template, or for a virtual machine.")
		case errors.Is(err, errNoCredential):
			add("STOP", "systemd cannot hand the encryption key to the service on this server.", "Look for the reason with: sudo journalctl -b -t systemd")
		case err != nil:
			add("WARNING", "The test whether systemd can hand the encryption key to the service did not finish.", "Check again. If the service does not start later, look for the reason with: sudo journalctl -b -t systemd")
		}
	}
	places := []string{optDir, configDir}
	if a != nil {
		places = append(places, a.DataDir)
	}
	for _, p := range places {
		if free, err := c.host.space(p); err != nil || free < neededSpace {
			add("STOP", fmt.Sprintf("Could not establish 512 MiB free for %s (reported %s).", p, size(free)), "Free space inside the guest or use a supported guest with more disk space.")
		} else {
			add("INFO", fmt.Sprintf("At least 512 MiB is free for %s.", p), "Allow additional space for backups and database growth.")
		}
	}
	if a == nil {
		// The data directory is asked for later.
	} else if err := c.host.trustedParent(a.DataDir); err != nil {
		add("STOP", "The data directory does not have an existing root-controlled parent path.", "Choose a dedicated path whose parents are directories owned by root and not writable by others.")
	}
	if i.synchronized == "yes" {
		add("INFO", "The host reports that its clock is synchronised.", "Keep time synchronisation enabled.")
	} else {
		add("WARNING", "Clock synchronisation could not be confirmed.\n", "Check time before issuing certificates: timedatectl\n To enable sync: sudo timedatectl set-ntp true.")
	}
	add("INFO", i.security, "Check the host's labels and network policy if access is blocked; the installer does not change policy.")
	if i.virtualization != "" {
		add("INFO", "Virtualisation detected by systemd: "+i.virtualization+".", "The installer does not install the optional vernimpd.hardening.conf drop-in.")
	} else {
		add("INFO", "Virtualisation could not be determined.", "The installer does not install the optional vernimpd.hardening.conf drop-in.")
	}

	if b.Files["vernimp-updater"] != "" {
		c.preflightRuntime(ctx, add)
	}
	main, err := c.host.unit(ctx, units[0])
	if err != nil {
		add("STOP", "The service's current state could not be established.", "Make sure the running systemd manager can report unit state.")
	}
	if s == nil {
		add("INFO", "No installer-managed installation is recorded.", "Use install for a fresh installation; existing manual installations must not be overwritten.")
		addUpdateSource(add, freshSet(named), false)
		if _, err := c.host.inspect(configDir); err == nil {
			if err := c.checkPreseededTrust(); err != nil {
				add("STOP", "The existing configuration directory is not confirmed empty or limited to valid release trust files.", "Inspect it before installing; the installer will not adopt other files.")
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			add("STOP", "The configuration directory could not be inspected.", "Check ownership and access to the configuration path.")
		}
		fixed := []string{configPath, keyPath, caPath, optDir, unitDir + units[0], unitDir + units[1], unitDir + units[2]}
		if a != nil {
			fixed = append(fixed, a.DataDir)
		}
		for _, p := range fixed {
			if _, err := c.host.inspect(p); !errors.Is(err, fs.ErrNotExist) && !(p == optDir && c.emptyOwn(p)) {
				action := "Choose an unused data path or inspect the existing installation; nothing will be adopted."
				if p == optDir && c.usableRemovalTool() != "" {
					action = "An earlier removal was interrupted. Finish it with: sudo " + removalTool + " uninstall --purge"
				}
				add("STOP", fmt.Sprintf("The fresh-install path %s already exists or cannot be inspected.", p), action)
			}
		}
		for _, name := range units {
			u, e := c.host.unit(ctx, name)
			if e != nil {
				add("STOP", "The state of "+name+" could not be established.", "Check that systemd can report this unit.")
			} else if u.load != "not-found" {
				add("STOP", name+" is already known to systemd.", "Remove the conflicting manual unit outside the installer after reviewing it.")
			}
		}
	} else {
		add("INFO", fmt.Sprintf("Installer state records version %s (%s).", s.Version, s.Phase), "Use status for details and repair for installed files.")
		// Without an instance, install writes the configuration from the record.
		if s.Instance == "" {
			if set, err := c.readSettings(); err == nil {
				addUpdateSource(add, set, true)
			}
		}
		if err := checkInstallRelease(s, b); err != nil {
			add("STOP", err.Error()+".", "Use the original media to resume, or complete ordinary uninstall before installing a newer release.")
		} else if s.Phase == removed {
			if err := c.checkRemoved(ctx, s, b); err != nil {
				add("STOP", err.Error()+".", "Inspect the retained installation before continuing.")
			} else if switchedRelease(s, b) {
				add("INFO", "Installing a newer release on the retained data.", "Verify a usable backup and its matching key before proceeding.")
			}
		}
		if s.Phase == removing || s.Phase == purging {
			add("STOP", "The previous uninstall is incomplete.", "Finish that uninstall before installing again.")
		}
	}

	if a == nil {
		return findings, forced, nil
	}
	if err == nil && s != nil && s.Instance != "" && a.Listen == s.Answers.Listen && main.live() && main.fragment == unitDir+units[0] {
		add("INFO", "The managed service may already own the listen port.", "Readiness will be checked against the saved internal CA when resuming.")
	} else if listen := c.inUse(*a).Listen; c.host.port(ctx, listen) != nil {
		action := "Choose an available local address and port or stop its previous owner."
		if s != nil && s.Phase != installed {
			action = "Another program uses it, or this server no longer has this address. " + c.elsewhere(ctx)
		}
		add("STOP", "The listener cannot bind "+listen+".", action)
	} else {
		add("INFO", "The listener can bind "+listen+".", "Keep the address and port free until startup.")
	}

	return findings, forced, nil
}

// elsewhere says how an unfinished installation continues at another address.
func (c *command) elsewhere(ctx context.Context) string {
	other, _, _, _ := c.proposals(ctx, setupFlags{}) // without flags it always has one
	return "To continue with another address or port, run the same command with: --listen " + other.Listen + " (or change listen and allowed_hosts in the answers file)."
}

// preflightRuntime refuses a squatted update runtime directory before anything
// is installed; install and repair refuse it again when they get there.
func (c *command) preflightRuntime(ctx context.Context, add func(sev, what, action string)) {
	service := owner{-1, -1} // no service account yet: only a missing directory is acceptable
	if o, found, err := c.host.account(ctx); err == nil && found {
		service = o
	}
	rs, err := c.host.runtimeDirState()
	switch {
	case errors.Is(err, fs.ErrNotExist):
		add("INFO", updates.Runtime+" does not exist yet.", "The installer creates it, private to the service account, and a tmpfiles.d entry recreates it at boot.")
	case err != nil:
		add("STOP", updates.Runtime+" could not be inspected.", "Check /dev/shm.")
	default:
		if verdict, why := judgeRuntime(rs, service, 0); verdict == runtimeForeign {
			add("STOP", updates.Runtime+" "+why+".", "It may have been created by another user to block updates; the installer will not delete it. Inspect it and, if it is not VERNIMP's, remove it as root (rm -r "+updates.Runtime+"), then run again.")
		} else {
			add("INFO", updates.Runtime+" exists and can be used.", "Install or repair sets its owner and mode if they are wrong.")
		}
	}
}
