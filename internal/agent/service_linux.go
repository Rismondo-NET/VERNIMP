//go:build linux

package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/linuxservices"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
	"golang.org/x/sys/unix"
)

const (
	linuxState        = "/var/lib/vernimp-agent"
	linuxTrustedRoots = "/var/lib/vernimp-agent-roots"
	linuxConfigDir    = "/etc/vernimp-agent"
	linuxConfigPath   = linuxConfigDir + "/config.json"
	linuxRootPath     = linuxConfigDir + "/installation-root.pem"
	linuxUnitDir      = "/etc/systemd/system"
	linuxServiceName  = "vernimp-agent.service"
	linuxWatchdogName = "vernimp-agent-watchdog.service"
	linuxWatchdogPath = "vernimp-agent-watchdog.path"
	linuxLauncher     = "/usr/local/lib/vernimp-agent/watchdog"
	linuxAdminImage   = "/usr/local/lib/vernimp-agent/vernimp-agent"
	linuxServiceImage = "/usr/local/lib/vernimp-agent/service"
)

type linuxAdvertisement = linuxbinding.HostScope

type linuxConfig struct {
	Server           string                   `json:"server"`
	Hostname         string                   `json:"hostname"`
	Paths            []string                 `json:"paths"`
	PathRules        map[string]linuxPathRule `json:"path_rules,omitempty"`
	Units            map[string]linuxUnit     `json:"units"` // see MarshalJSON
	UpdateDigests    []string                 `json:"update_sha256,omitempty"`
	UpdateVersions   map[string]string        `json:"update_versions,omitempty"`
	InstalledDigest  string                   `json:"installed_sha256,omitempty"`
	InstalledVersion string                   `json:"installed_version,omitempty"`
	ServicesOff      bool                     `json:"service_inspection_off,omitempty"`
	TrustRoots       bool                     `json:"trust_roots,omitempty"`
	// withheld leaves units without a live check out of the poll, because the
	// server does not know them. It would refuse the whole poll, and the host
	// would go offline. It is never stored, see linuxTransport.observeFeatures.
	withheld bool
	// left are stored grants that this agent does not act on, because they need
	// something else than it knows. They stay in the file until an administrator
	// allows or removes the unit, and status and services name them.
	left map[string]json.RawMessage
}

// allowAgain lists the units whose stored grant has no effect.
func (c linuxConfig) allowAgain() []string { return slices.Sorted(maps.Keys(c.left)) }

// linuxStoredConfig is the configuration file. Grants with a command of their
// own have a key that an earlier agent ignores. It would otherwise read such
// a grant without the command and reload or restart the unit itself, which for
// GitLab is the whole package. The same holds for a unit without a live check,
// whose profile an earlier agent does not know.
type linuxStoredConfig struct {
	linuxPlainConfig
	OwnUnits map[string]json.RawMessage `json:"own_units,omitempty"`
}

type linuxPlainConfig linuxConfig

func (c linuxConfig) MarshalJSON() ([]byte, error) {
	stored := linuxStoredConfig{linuxPlainConfig: linuxPlainConfig(c)}
	stored.Units = make(map[string]linuxUnit)
	if len(c.left) != 0 {
		stored.OwnUnits = maps.Clone(c.left)
	}
	for name, unit := range c.Units {
		if !unit.apart() {
			stored.Units[name] = unit
			continue
		}
		raw, err := json.Marshal(unit)
		if err != nil {
			return nil, err
		}
		if stored.OwnUnits == nil {
			stored.OwnUnits = make(map[string]json.RawMessage)
		}
		stored.OwnUnits[name] = raw
	}
	return json.Marshal(stored)
}

// UnmarshalJSON leaves out a grant whose command this agent does not know, for
// example after a rollback, or whose grant is no longer complete, as after an
// update that needs more for a service. The unit is then not allowed, and the
// other grants keep working. See left.
func (c *linuxConfig) UnmarshalJSON(raw []byte) error {
	var stored linuxStoredConfig
	if err := json.Unmarshal(raw, &stored); err != nil {
		return err
	}
	var left map[string]json.RawMessage
	for name, entry := range stored.OwnUnits {
		var unit linuxUnit
		decoder := json.NewDecoder(bytes.NewReader(entry))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&unit) != nil || !unit.apart() || unit.ownFault(name) {
			delete(stored.Units, name)
			if left == nil {
				left = make(map[string]json.RawMessage)
			}
			left[name] = entry
			continue
		}
		if stored.Units == nil {
			stored.Units = make(map[string]linuxUnit)
		}
		stored.Units[name] = unit
	}
	*c = linuxConfig(stored.linuxPlainConfig)
	c.left = left
	return nil
}

// ownFault reports a grant whose own command or action does not fit the unit.
func (u linuxUnit) ownFault(name string) bool {
	return u.actionFault(name) != nil || u.Service != "" && len(u.activateArgs(name)) == 0 && !u.mysql(name) ||
		u.Account != "" && !u.mysql(name) || u.Container != nil && !u.containerGrant(name)
}

// actionFault reports a grant without a live check whose action does not do for
// a known service what the console says about it.
func (u linuxUnit) actionFault(name string) error {
	if u.Profile != linuxbinding.Unchecked {
		return nil
	}
	for _, row := range linuxservices.Catalogue() {
		if row.Delivery.Unchecked() && row.Matches(name) && row.Refusal(name) == "" {
			if row.Delivery.Local != "" && !u.mysql(name) {
				// Without the account, nothing would prove what the server
				// loaded, and the console says that the agent does.
				return fmt.Errorf("a delivery to %s signs in to the server. Allow it with: vernimp-agent allow --service %s --unit %s", row.Label, row.ID, name)
			}
			if row.Delivery.Local == linuxservices.LocalMySQL && u.UID == 0 {
				return errDatabaseReader
			}
			return linuxUncheckedAction(&row, u.Action)
		}
	}
	return nil
}

func (c linuxConfig) advertise(arch string) linuxAdvertisement {
	units := make([]string, 0, len(c.Units))
	for name, unit := range c.Units {
		if c.withheld && unit.Profile == linuxbinding.Unchecked {
			continue
		}
		units = append(units, name)
	}
	slices.Sort(units)
	var pkcs12Units, openClawUnits, uncheckedUnits []string
	for _, name := range units {
		switch c.Units[name].Profile {
		case linuxbinding.PFXUnit:
			pkcs12Units = append(pkcs12Units, name)
		case linuxbinding.OpenClaw:
			openClawUnits = append(openClawUnits, name)
		case linuxbinding.Unchecked:
			uncheckedUnits = append(uncheckedUnits, name)
		}
	}
	var direct []string
	for _, path := range c.Paths {
		if !c.PathRules[path].Recursive {
			direct = append(direct, path)
		}
	}
	return linuxAdvertisement{Arch: arch, Paths: append([]string{}, c.Paths...), Units: units, DirectPaths: direct, PKCS12Units: pkcs12Units,
		OpenClawUnits: openClawUnits, UncheckedUnits: uncheckedUnits}
}

// linuxReserved keeps the service, config and identity, and directories that
// other software shares, outside certificate scope.
func linuxReserved(path string) bool {
	return slices.ContainsFunc([]string{
		linuxState, linuxTrustedRoots, linuxConfigDir, "/etc/systemd", filepath.Dir(linuxLauncher), "/usr/local/bin", "/proc", "/sys", "/dev", "/run", "/home", "/root",
		"/etc/ssl", "/etc/pki", "/etc/ca-certificates", "/etc/openssl", "/etc/libressl", "/usr/local/etc/ssl", "/usr/local/etc/pki",
		"/usr/local/share/ca-certificates", "/usr/share/ca-certificates", "/usr/share/pki", "/usr/lib/ssl", "/var/lib/ca-certificates", "/var/lib/pki", "/var/lib/ca-trust",
		"/etc/ca-trust", "/usr/share/ca-trust", "/usr/share/ssl", "/run/current-system", "/nix/store",
		"/etc/docker/certs.d", "/etc/containerd/certs.d", "/etc/containers/certs.d",
	}, func(reserved string) bool {
		return path == reserved || linuxWithin(path, reserved) || linuxWithin(reserved, path)
	})
}

func (c linuxConfig) validate() error {
	if consoleOrigin(c.Server) != c.Server || c.Server == "" || strings.HasSuffix(c.Server, "/") || !internalca.ValidDNSName(c.Hostname) || !c.advertise(runtime.GOARCH).Valid() {
		return errors.New("invalid agent host, server or allowlist")
	}
	for _, path := range c.Paths {
		if linuxReserved(path) {
			return errLinuxPath
		}
	}
	for path, rule := range c.PathRules {
		if !slices.Contains(c.Paths, path) || !linuxValidIDs(rule.UIDs) || !linuxValidIDs(rule.GIDs) {
			return errLinuxPath
		}
	}
	for name, unit := range c.Units {
		if name == linuxServiceName || name == linuxWatchdogName || strings.HasPrefix(name, linuxConfigTestPrefix) ||
			!linuxValidID(unit.UID) || !linuxValidID(unit.GID) ||
			(unit.Action != "reload" && unit.Action != "restart" && !(unit.Profile == linuxbinding.OpenClaw && unit.Action == "watch")) {
			return errLinuxUnit
		}
		if err := unit.actionFault(name); err != nil {
			return err
		}
		if unit.ownFault(name) || unit.Container == nil && strings.HasPrefix(name, linuxservices.ContainerUnitPrefix) {
			return errLinuxUnit
		}
		if unit.Container != nil {
			continue
		}
		switch unit.Profile {
		case linuxbinding.Nginx, linuxbinding.Apache:
		case linuxbinding.HAProxy:
			if !linuxbinding.Path(unit.HAProxyConfig) {
				return errLinuxUnit
			}
		case linuxbinding.Generic, linuxbinding.PFXUnit, linuxbinding.Unchecked:
			if len(unit.Test) == 0 || len(unit.Test) > 16 || !linuxbinding.Path(unit.Test[0]) {
				return errLinuxUnit
			}
		case linuxbinding.OpenClaw:
			// TLS validation is built in. Never run the gateway CLI as root.
			if unit.Action == "reload" || unit.HAProxyConfig != "" || len(unit.Test) != 0 {
				return errLinuxUnit
			}
		default:
			return errLinuxUnit
		}
	}
	for _, digest := range c.UpdateDigests {
		if !agentrelease.ValidSHA256(digest) {
			return errors.New("invalid local update SHA-256")
		}
	}
	for digest, version := range c.UpdateVersions {
		if !slices.Contains(c.UpdateDigests, digest) || !linuxVersionIncreases(c.InstalledVersion, version) {
			return errors.New("invalid locally approved update version")
		}
	}
	// Check the encoded size before allow stops the service. Long test
	// arguments or many update approvals can exceed the startup read limit.
	if data, err := json.Marshal(c); err != nil || len(data) > linuxJSONLimit {
		return errors.New("agent configuration exceeds the protected state size limit")
	}
	return nil
}

func linuxValidID(id int) bool { return id >= 0 && id <= 2147483647 }

func linuxValidIDs(ids []int) bool {
	return len(ids) <= 16 && slices.IsSorted(ids) && !slices.ContainsFunc(ids, func(id int) bool { return !linuxValidID(id) })
}

func (c linuxConfig) scope() linuxScope {
	return linuxScope{root: "/", paths: c.Paths, rules: c.PathRules}
}

func linuxOwned(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Geteuid()) && (info.IsDir() || st.Nlink == 1)
}

func linuxDirectory(path string, private bool, create bool) error {
	if create {
		if err := os.Mkdir(path, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || !linuxOwned(info) || info.Mode().Perm()&0022 != 0 || private && info.Mode().Perm() != 0700 {
		return errors.New("agent directory must be protected and owned by root")
	}
	scope := linuxScope{root: "/"}
	probe, err := scope.openLocal(filepath.Join(path, ".vernimp-directory-check"))
	if err != nil {
		return err
	}
	probe.close()
	return nil
}

func linuxLock(name string) (func(), error) {
	dir := linuxState
	if name == "admin.lock" {
		dir = linuxConfigDir
	}
	return linuxTryLock(filepath.Join(dir, name))
}

func linuxTryLock(path string) (func(), error) {
	fd, err := unix.Open(path, unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	// A release moves the lock that it holds away with its directory. Whoever
	// opened it before that has to look again.
	var held, now unix.Stat_t
	if unix.Fstat(fd, &held) != nil || unix.Lstat(path, &now) != nil || held.Dev != now.Dev || held.Ino != now.Ino {
		linuxUnlock(fd)
		return nil, unix.EWOULDBLOCK
	}
	return func() { linuxUnlock(fd) }, nil
}

// linuxUnlock releases the lock itself. Closing alone leaves it held as long as
// a program that is just being started has a copy of the descriptor.
func linuxUnlock(fd int) {
	_ = unix.Flock(fd, unix.LOCK_UN)
	_ = unix.Close(fd)
}

func linuxAdminLock(ctx context.Context, c clock.Clock, path string) (func(), error) {
	return linuxWaitLock(ctx, c, path, 30*time.Second)
}

func linuxWaitLock(ctx context.Context, c clock.Clock, path string, wait time.Duration) (func(), error) {
	deadline := c.Now().Add(wait)
	for {
		unlock, err := linuxTryLock(path)
		if !errors.Is(err, unix.EWOULDBLOCK) {
			return unlock, err
		}
		remaining := deadline.Sub(c.Now())
		if remaining <= 0 {
			return nil, fmt.Errorf("update in progress or local administration busy. Retry after %s", c.Now().Add(30*time.Second).UTC().Format(time.RFC3339))
		}
		if err := c.Sleep(ctx, min(remaining, 250*time.Millisecond)); err != nil {
			return nil, err
		}
	}
}

func (h linuxHost) load() (linuxConfig, error) {
	if err := h.halfReleased(); err != nil {
		return linuxConfig{}, err
	}
	for _, dir := range []string{h.paths.state, h.paths.configDir} {
		if err := h.directory(dir, true, false); err != nil {
			return linuxConfig{}, err
		}
	}
	return h.config()
}

func (h linuxHost) config() (linuxConfig, error) {
	var config linuxConfig
	if err := linuxLoadJSON(h.paths.config, &config); err != nil {
		return config, err
	}
	if !agentrelease.ValidSHA256(config.InstalledDigest) || !agentVersionPattern.MatchString(config.InstalledVersion) {
		return config, errors.New("installed agent trust information is missing or invalid")
	}
	return config, config.validate()
}

func linuxCacheVault() (*vault.Vault, error) {
	path := filepath.Join(linuxState, "cache.key")
	key, err := linuxReadPrivate(path, vault.KeySize)
	if errors.Is(err, os.ErrNotExist) {
		key = make([]byte, vault.KeySize)
		if _, err = rand.Read(key); err == nil {
			err = linuxAtomic(path, key, 0600)
		}
	}
	defer clear(key)
	if err != nil {
		return nil, err
	}
	return vault.New(1, key)
}

type linuxStatus struct {
	Status
	Paths       []string                 `json:"allowed_paths"`
	Units       []string                 `json:"allowed_units"`
	PKCS12Units []string                 `json:"pkcs12_units,omitempty"`
	OpenClaw    []string                 `json:"openclaw_units,omitempty"`
	Unchecked   []string                 `json:"unchecked_units,omitempty"`
	Accounts    map[string]string        `json:"database_accounts,omitempty"`
	AllowAgain  []string                 `json:"allow_again,omitempty"`
	Arch        string                   `json:"arch"`
	PathRules   map[string]linuxPathRule `json:"path_rules,omitempty"`
	TrustRoots  string                   `json:"trust_roots"`
}

func linuxRun(ctx context.Context, c clock.Clock, version string, config linuxConfig) error {
	unlock, err := linuxLock("service.lock")
	if err != nil {
		return err
	}
	defer unlock()
	if err := linuxCleanStateTemps(linuxState); err != nil {
		return err
	}
	key, id, err := linuxLoadIdentity(linuxState)
	if err != nil {
		return err
	}
	root, err := linuxReadPrivate(linuxRootPath, 16<<10)
	if err != nil {
		return err
	}
	t, err := openLinuxTransport(ctx, c, config, linuxState, root, key, id)
	if err != nil {
		return err
	}
	v, err := linuxCacheVault()
	if err != nil {
		return err
	}
	t.delivery = linuxDelivery{clock: c, vault: v, fetch: t.fetch, units: config.Units, servicesOff: config.ServicesOff, trust: linuxSystemHost.trust(c, config), cacheChanged: make(chan struct{}, 1), cacheMu: new(sync.Mutex),
		files: linuxFiles{clock: c, scope: config.scope(), state: linuxState, run: linuxCommand, show: linuxUnitShow, units: config.Units}}
	if err := t.delivery.files.scope.cleanTemporaryFiles(); err != nil {
		return err
	}
	refused := func(code string) { _, _ = fmt.Fprintln(os.Stderr, code) }
	t.delivery.files.log = linuxDatabaseLogger(refused)
	cacheCtx, cancelCache := context.WithCancel(ctx)
	defer cancelCache()
	go t.delivery.reapExpiredObjects(cacheCtx, refused)
	u := linuxUpdater{ctx: ctx, state: linuxState, clock: c, version: version, trustPath: linuxConfigPath, activePath: linuxServiceImage, download: t.download, proof: t.proof, run: linuxCommand, log: refused}
	initial := Reply{Hostname: config.Hostname, Server: config.Server, Expiry: id.Expiry}
	loop := NewLoop(c, t.exchange, version, initial)
	loop.updater, loop.updateLog, loop.root = &u, refused, "ready"
	statusPath := filepath.Join(linuxState, "status.json")
	status := Status{Hostname: config.Hostname, Server: config.Server, Version: version, Mode: modeInspect, Condition: "connecting"}
	var old Status
	if linuxLoadJSON(statusPath, &old) == nil {
		status.LastContact = old.LastContact
	}
	if err := linuxWriteJSON(statusPath, status); err != nil {
		return err
	}
	t.afterIdentity = func(action string, reply Reply) error {
		if action == "claim" {
			return linuxPublishIdentity(statusPath, &status, reply, refused)
		}
		if reply.Status == http.StatusOK {
			return nil // the next poll says how it goes on
		}
		return linuxPublishIdentity(statusPath, &status, reply, func(string) {})
	}
	for _, name := range config.allowAgain() {
		refused("unit_must_be_allowed_again " + name)
	}
	codes := linuxRequestCodeStore{path: linuxRequestCodePath(linuxState), log: refused}
	codes.clear()
	defer codes.clear()
	t.withheld = func() { refused("unchecked_units_not_known_to_server") }
	rootsRecovered := false
	t.afterPoll = func(reply Reply) error {
		codes.observe(reply, c.Now())
		status.Mode, status.Condition, status.ClockOffset = modeInspect, linuxPollCondition(reply, t.identity.Expiry, c.Now()), reply.ClockOffset
		if reply.Status == http.StatusOK || reply.Status == http.StatusNoContent {
			status.LastContact, status.Condition = c.Now().UTC(), "connected"
			if status.ClockOffset != 0 {
				status.Condition = "clock_wrong"
			}
			if reply.Mode == modeDeliver {
				status.Mode = modeDeliver
				switch err := t.delivery.files.pollFiles(ctx); err {
				case nil, errLinuxActivation:
				case errDatabasePending:
					status.Condition = "database_unconfirmed"
				case errDatabaseAttention, errLinuxNotSeen:
					status.Condition = "needs_attention"
				default:
					status.Condition = "local_hold"
				}
				if !rootsRecovered {
					rootsRecovered = true
					if err := t.delivery.trust.recover(ctx); errors.Is(err, errLinuxTrustRecord) {
						refused("trust_record_unclear")
					} else if err != nil {
						refused("trust_root_unfinished")
					}
				}
			}
			status.UpdatePolicy = reply.UpdatePolicy
		}
		return linuxWriteJSON(statusPath, status)
	}
	return loop.Run(ctx)
}

// linuxCondition is what an answer other than to a successful poll means.
func linuxCondition(reply Reply) string {
	switch reply.Status {
	case http.StatusUnauthorized, http.StatusForbidden:
		return "authentication_refused"
	case http.StatusAccepted:
		return "pending_enrolment"
	case http.StatusOK:
		return "connecting"
	case http.StatusConflict:
		return "server_hold"
	}
	if reply.Failure == "clock" {
		return "clock_wrong"
	}
	return "disconnected"
}

// linuxPollCondition is the same for a poll, until the loop asks for a new identity.
func linuxPollCondition(reply Reply, expiry, now time.Time) string {
	if unauthorized(reply.Status) {
		return refusal(reply, expiry, now)
	}
	return linuxCondition(reply)
}

// An agent that gets no identity can remain running without ever reaching a poll
// that counts. The status says what it waits for.
func linuxPublishIdentity(path string, status *Status, reply Reply, log func(string)) error {
	condition := linuxCondition(reply)
	if status.Condition == condition && status.ClockOffset == reply.ClockOffset {
		return nil
	}
	same := status.Condition == condition
	status.Condition, status.ClockOffset = condition, reply.ClockOffset
	if unauthorized(reply.Status) && !same {
		log("Enrollment claim refused. Run sudo vernimp-agent enroll to check the saved receipt.")
	}
	return linuxWriteJSON(path, status)
}

var errLinuxUsage = errors.New("usage: vernimp-agent install|uninstall|release|allow|services|enroll|status|diagnostics|request")

// LinuxMain is the root-only entry point used by the Linux command and service.
func LinuxMain(ctx context.Context, c clock.Clock, version string, args []string, input *os.File, out io.Writer) error {
	if os.Geteuid() != 0 {
		return errors.New("vernimp-agent requires root")
	}
	if len(args) > 0 && args[0] == "enrol" {
		args = append([]string{"enroll"}, args[1:]...) // spelling of earlier releases
	}
	if len(args) == 0 {
		return errLinuxUsage
	}
	switch args[0] {
	case "install":
		return linuxInstall(ctx, c, version, args[1:], input, out)
	case "uninstall":
		// Detaching must work even when the configuration no longer loads.
		return linuxSystemHost.uninstall(ctx, c, args[1:], input, out)
	case "release":
		return linuxSystemHost.release(ctx, c, args[1:], input, out)
	}
	config, err := linuxSystemHost.load()
	if err != nil {
		return err
	}
	if len(args) != 1 && args[0] != "allow" && args[0] != "services" && args[0] != "enroll" && args[0] != "request" && !(len(args) == 2 && args[0] == "config-test") {
		return errors.New("unexpected argument")
	}
	if err := linuxVerifyRunningImage(config); err != nil {
		return err
	}
	switch args[0] {
	case "config-test":
		if len(args) != 2 {
			return errLinuxUnit
		}
		if args[1] == linuxTrustInstance() {
			unix.Umask(0022) // what the command writes is for all programs
			return linuxSystemHost.trustStep(ctx, c, out)
		}
		if name, activate := config.containerStep(args[1]); name != "" {
			containers := linuxContainers{clock: c, state: linuxState, show: linuxUnitShow, run: linuxCommand}
			return containers.step(ctx, name, *config.Units[name].Container, activate, out)
		}
		return linuxRunConfigTest(ctx, config, args[1], out)
	case "service":
		return linuxRun(ctx, c, version, config)
	case "watchdog":
		unlock, err := linuxLock("admin.lock")
		if err != nil {
			return err
		}
		defer unlock()
		u := linuxUpdater{ctx: ctx, state: linuxState, clock: c, activePath: linuxServiceImage, run: linuxCommand,
			protected: &linuxInstalledImages{config: linuxConfigPath, cli: linuxAdminImage, watchdog: linuxLauncher}}
		return u.watch()
	case "enroll":
		e := linuxEnrolment{state: linuxState, rootPath: linuxRootPath, manage: linuxSystemd}
		return e.run(ctx, c, config, input, out, args[1:]...)
	case "allow":
		return linuxSystemHost.allow(ctx, c, args[1:], out)
	case "services":
		d := linuxDelivery{clock: c, units: config.Units, left: config.left, files: linuxFiles{scope: config.scope(), state: linuxState, show: linuxUnitShow, units: config.Units}}
		return linuxServicesCommand(ctx, d, args[1:], out)
	case "recover-files":
		return linuxRecoverFiles(ctx, c, out)
	case "diagnostics":
		files := linuxFiles{scope: config.scope(), state: linuxState, units: config.Units}
		return linuxDiagnostics(ctx, c, files, out)
	case "status", "request":
		scope := config.advertise(runtime.GOARCH)
		var status Status
		if err := linuxLoadJSON(filepath.Join(linuxState, "status.json"), &status); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if status.Version == "" {
			status = Status{Hostname: config.Hostname, Server: config.Server, Version: version, Mode: modeInspect, Condition: "not_started"}
		}
		if status.Condition == "connected" && c.Now().Sub(status.LastContact) > 15*time.Minute {
			status.Condition, status.Mode = "disconnected", modeInspect
		}
		if args[0] == "request" {
			return linuxRequest(ctx, c, status, args[1:], out, linuxRequestDeps{
				terminal: linuxTerminal(out),
				code: func(now time.Time) (string, time.Time) {
					return linuxReadRequestCode(linuxRequestCodePath(linuxState), now)
				},
				submit: func(ctx context.Context, destination string) (linuxResponse, error) {
					return linuxSubmitEnrolled(ctx, c, config, linuxState, linuxRootPath, destination)
				},
			})
		}
		return linuxPrintJSON(out, linuxStatus{Status: status, Paths: scope.Paths, Units: scope.Units, PKCS12Units: scope.PKCS12Units, OpenClaw: scope.OpenClawUnits, Unchecked: scope.UncheckedUnits, Accounts: config.databaseAccounts(), AllowAgain: config.allowAgain(), Arch: scope.Arch, PathRules: config.PathRules, TrustRoots: linuxSystemHost.trust(c, config).report()})
	default:
		return errLinuxUsage
	}
}

func linuxReadCode(ctx context.Context, in *os.File, out io.Writer) ([]byte, error) {
	fd := int(in.Fd())
	if tty, err := unix.IoctlGetTermios(fd, unix.TCGETS); err == nil {
		muted := *tty
		muted.Lflag &^= unix.ECHO | unix.ECHONL
		if err := unix.IoctlSetTermios(fd, unix.TCSETS, &muted); err != nil {
			return nil, errors.New("cannot disable enrollment code echo")
		}
		defer unix.IoctlSetTermios(fd, unix.TCSETS, tty)
		_, _ = fmt.Fprint(out, "Enrollment code: ")
		defer fmt.Fprintln(out)
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		for ctx.Err() == nil {
			n, err := unix.Poll(poll, 250)
			if err != nil && !errors.Is(err, unix.EINTR) {
				return nil, errors.New("could not read enrollment code")
			}
			if n > 0 {
				break
			}
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	} else if info, statErr := in.Stat(); statErr != nil || info.Mode()&os.ModeCharDevice != 0 {
		return nil, errors.New("could not establish safe code input")
	}
	line, err := bufio.NewReaderSize(in, 256).ReadSlice('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		clear(line)
		return nil, errors.New("invalid enrollment code input")
	}
	defer clear(line)
	return linuxParseCode(line)
}

// linuxParseCode accepts one code of 32 random bytes in unpadded base64url,
// the format of both single and bulk enrollment codes. Errors never echo input.
func linuxParseCode(line []byte) ([]byte, error) {
	code := bytes.TrimSpace(line)
	var decoded [32]byte
	if len(code) != base64.RawURLEncoding.EncodedLen(len(decoded)) {
		return nil, errors.New("invalid enrollment code")
	}
	n, err := base64.RawURLEncoding.Strict().Decode(decoded[:], code)
	clear(decoded[:])
	if err != nil || n != 32 {
		return nil, errors.New("invalid enrollment code")
	}
	return bytes.Clone(code), nil
}

const linuxCodeFileLimit = 256

var errLinuxCodeFile = errors.New("the enrollment code file must be a regular file owned by root, with no group or other access (mode 0600 or 0400), holding one code")

// linuxReadCodeFile reads a code that unattended deployment placed in a
// protected file. The path, not the code, is the only command-line input.
func linuxReadCodeFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, errors.New("could not read the enrollment code file")
	}
	protected := func(info os.FileInfo) bool {
		return info.Mode().IsRegular() && info.Mode().Perm()&0077 == 0 && info.Mode().Perm()&0400 != 0 && linuxOwned(info) && info.Size() <= linuxCodeFileLimit
	}
	if !protected(info) {
		return nil, errLinuxCodeFile
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.New("could not read the enrollment code file")
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !os.SameFile(info, st) || !protected(st) {
		return nil, errLinuxCodeFile
	}
	raw, err := io.ReadAll(io.LimitReader(f, linuxCodeFileLimit+1))
	defer clear(raw)
	if err != nil || len(raw) > linuxCodeFileLimit {
		return nil, errLinuxCodeFile
	}
	return linuxParseCode(raw)
}

type linuxEnrolment struct {
	state, rootPath string
	manage          func(context.Context, ...string) error
}

var errLinuxEnrolUsage = errors.New("usage: vernimp-agent enroll [--new-code] [--adopt | --code-file FILE]")

type linuxEnrolOptions struct {
	newCode, adopt bool
	codeFile       string
}

func linuxParseEnrol(args []string) (linuxEnrolOptions, error) {
	var o linuxEnrolOptions
	flags := linuxFlags("enroll")
	flags.BoolVar(&o.newCode, "new-code", false, "replace an unknown or expired saved receipt")
	flags.BoolVar(&o.adopt, "adopt", false, "ask to join without a code")
	flags.StringVar(&o.codeFile, "code-file", "", "protected file holding a one-use enrollment code")
	if flags.Parse(args) != nil || flags.NArg() != 0 || o.adopt && o.codeFile != "" {
		return o, errLinuxEnrolUsage
	}
	return o, nil
}

// code returns nil for an adoption request, which carries no code.
func (o linuxEnrolOptions) code(ctx context.Context, input *os.File, out io.Writer) ([]byte, error) {
	switch {
	case o.adopt:
		return nil, nil
	case o.codeFile != "":
		return linuxReadCodeFile(o.codeFile)
	case input == nil:
		return nil, errors.New("no enrollment code input")
	default:
		return linuxReadCode(ctx, input, out)
	}
}

func (e linuxEnrolment) run(ctx context.Context, c clock.Clock, config linuxConfig, input *os.File, out io.Writer, args ...string) error {
	opts, err := linuxParseEnrol(args)
	if err != nil {
		return err
	}
	newCode := opts.newCode
	unlock, err := linuxAdminLock(ctx, c, filepath.Join(filepath.Dir(e.rootPath), "admin.lock"))
	if err != nil {
		return err
	}
	defer unlock()
	var key crypto.Signer
	var id linuxIdentity
	var newKey bool
	if _, statErr := os.Lstat(filepath.Join(e.state, "identity.json")); errors.Is(statErr, os.ErrNotExist) {
		if newCode {
			return errors.New("no saved receipt to replace. Run vernimp-agent enroll")
		}
		// A crash can also leave just the key, before the receipt was saved.
		key, err = linuxLoadIdentityKey(e.state)
		if errors.Is(err, os.ErrNotExist) {
			key, err = pki.GenerateKey(pki.ECDSAP256)
			newKey = true
		}
	} else {
		key, id, err = linuxLoadIdentity(e.state)
		if err == nil && !id.pending() {
			return errors.New("an agent identity is already enrolled")
		}
	}
	if err != nil {
		return err
	}
	root, err := linuxReadPrivate(e.rootPath, 16<<10)
	if err != nil {
		return err
	}
	t, err := openLinuxTransport(ctx, c, config, e.state, root, key, id)
	if err != nil {
		return err
	}
	defer t.client.CloseIdleConnections()
	if id.pending() {
		if err := linuxPrintFingerprint(out, key); err != nil {
			return err
		}
		if err := t.checkReceipt(ctx, newCode); err != nil {
			return err
		}
		if !newCode {
			// A running service stops claiming after three refusals. A plain
			// systemd start would leave that loop parked.
			return e.startClaim(ctx, "restart")
		}
	}
	code, err := opts.code(ctx, input, out)
	if err != nil {
		return err
	}
	defer clear(code)
	if id.pending() {
		if err := e.manage(ctx, "stop", linuxServiceName); err != nil {
			return err
		}
	}
	awaitClaim, err := e.submit(ctx, t, code, opts.adopt, newKey)
	if !id.pending() {
		if !awaitClaim {
			return err
		}
		err = errors.Join(err, linuxPrintFingerprint(out, key))
	}
	return errors.Join(err, e.startClaim(ctx, "start"))
}

// Only the service installs a claimed certificate. Probe the receipt without
// writing identity.json while the service may still be running.
func (t *linuxTransport) checkReceipt(ctx context.Context, newCode bool) error {
	probe, cancel := clock.WithTimeout(ctx, requestBudget)
	defer cancel()
	resp, err := t.request(probe, http.MethodPost, "claim", map[string]string{"receipt": t.identity.Receipt}, nil, 0)
	if err != nil {
		return errors.New("could not check the saved receipt. Check the worker listener and retry vernimp-agent enroll")
	}
	switch resp.status {
	case http.StatusOK, http.StatusAccepted:
		if newCode {
			return errors.New("the saved receipt is still valid. Run vernimp-agent enroll without --new-code to resume")
		}
	case http.StatusUnauthorized:
		if !newCode {
			return errors.New("the saved receipt is unknown or expired. Check this fingerprint under Agents. If no computer there matches, create a fresh code and run sudo vernimp-agent enroll --new-code, or ask without a code with sudo vernimp-agent enroll --adopt --new-code")
		}
	case http.StatusForbidden:
		return errors.New("worker source address refused. Check the direct source IP under Agents and retry vernimp-agent enroll")
	default:
		return errors.New("could not confirm the saved receipt. Wait and retry vernimp-agent enroll")
	}
	return nil
}

// Keep the service excluded from the final identity check until the outcome
// is durable. A claim may have completed while the operator entered a code.
func (e linuxEnrolment) submit(ctx context.Context, t *linuxTransport, code []byte, adopt, newKey bool) (bool, error) {
	if adopt != (len(code) == 0) {
		return false, errors.New("a request to join has either a code or --adopt")
	}
	unlock, err := linuxTryLock(filepath.Join(e.state, "service.lock"))
	if err != nil {
		return false, err
	}
	defer unlock()
	identity := filepath.Join(e.state, "identity.json")
	if t.identity.pending() {
		key, current, err := linuxLoadIdentity(e.state)
		pub, ok := t.key.Public().(interface{ Equal(crypto.PublicKey) bool })
		if err != nil || !current.pending() || current.Receipt != t.identity.Receipt || !ok || !pub.Equal(key.Public()) {
			return false, errors.New("agent identity changed. Check vernimp-agent status before continuing")
		}
	} else if _, err := os.Lstat(identity); !errors.Is(err, os.ErrNotExist) {
		return false, errors.New("agent identity already exists or could not be checked")
	}
	csr, err := pki.NewCSR(t.key, []string{t.config.Hostname})
	if err != nil {
		return false, err
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return false, err
	}
	id := linuxIdentity{Receipt: base64.RawURLEncoding.EncodeToString(raw[:])}
	clear(raw[:])
	keyPath := filepath.Join(e.state, "identity.pem")
	if newKey {
		secret, err := pki.MarshalPKCS8(t.key)
		if err != nil {
			return false, err
		}
		defer secret.Zero()
		if err := linuxAtomic(keyPath, secret.Reveal(), 0600); err != nil {
			return false, err
		}
	}
	if err := linuxWriteJSON(identity, id); err != nil {
		return false, err
	}
	requestCtx, cancel := clock.WithTimeout(ctx, requestBudget)
	defer cancel()
	// Bulk and single codes share one format. Without a code the same request
	// asks for adoption. Either way the host stays pending until an
	// administrator confirms it in the console.
	body := map[string]any{"hostname": t.config.Hostname, "receipt": id.Receipt, "csr": base64.StdEncoding.EncodeToString(csr)}
	refused := errors.New("enrollment was refused. Check the code, source address and any matching computer under Agents")
	if adopt {
		body["adoption"] = true
		refused = errors.New("the request to join was refused. Check that the console accepts requests without a code from this source address and any matching computer under Agents, or enroll with a code")
	} else {
		body["code"] = string(code)
	}
	resp, err := t.request(requestCtx, http.MethodPost, "enrol", body, nil, 0)
	if err == nil && (resp.status == 400 || resp.status == 401 || resp.status == 403 || resp.status == 409 || resp.status == 429) {
		if t.identity.pending() {
			return false, errors.Join(refused, linuxWriteJSON(identity, t.identity))
		}
		if err := linuxRemove(identity); err != nil {
			return false, errors.Join(refused, err)
		}
		if newKey {
			return false, errors.Join(refused, linuxRemove(keyPath))
		}
		return false, refused
	}
	if err != nil || resp.status != http.StatusAccepted {
		return true, errors.New("enrollment outcome unknown. Check Agents in the console and run sudo vernimp-agent enroll to check the saved receipt")
	}
	return true, nil
}

func linuxPrintFingerprint(out io.Writer, key crypto.Signer) error {
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return err
	}
	fp := linuxDigest(der)
	_, err = fmt.Fprintf(out, "Match code: %s\nIn the console under Agents, compare the name, address and match code of this computer before you confirm it.\nFull key fingerprint: %s\n", workerchan.MatchCode(fp), fp)
	return err
}

func (e linuxEnrolment) startClaim(ctx context.Context, action string) error {
	if err := e.manage(ctx, action, linuxServiceName); err != nil {
		return errors.New("could not start the service to claim its pending identity. Run vernimp-agent enroll again to resume")
	}
	return nil
}

func linuxFlags(name string) *flag.FlagSet {
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	return f
}
