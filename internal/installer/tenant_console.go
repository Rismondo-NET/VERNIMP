package installer

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
)

// A console conversion is the one tenant change that starts from the console.
// A local administrator's explicit request reaches the updater, which calls
// StartTenantConversion with the request's identifier. That starts a separate
// root unit, ordered after the updater, which runs `vernimp-installer
// tenant-console ID`:
//
//  1. under the installer lock, check the standard single installation, its
//     running combined service, idle maintenance and the local layout;
//  2. connect to the running server's socket for this identifier and prove
//     the peer is the service account's main process of vernimpd.service;
//  3. receive the sealed, opaque order (4-byte big-endian length, then the
//     bytes), provision the marked local layout, answer 'Y' (or 'N' on any
//     error) and wait for the server's 'G';
//  4. disable and stop the ordinary triggers without interrupting running
//     work, stop the combined service, create the cold-copy directory and run
//     `vernimpd tenant-console ID` as the service account with the order on
//     standard input;
//  5. on "converted" install the drop-in through tenantService's checks and
//     enable and start the supervisor; on "declined" restore the combined
//     service and its triggers as they were; on anything else stay offline.
//
// The order is never logged, written to a file, put into an argument or an
// environment variable. Only the identifier, which is not secret, is.
const (
	tenantConsoleUnit   = "vernimp-tenant-console.service"
	tenantPrepareUnit   = "vernimp-tenant-prepare.service"
	tenantConversionDir = "/var/lib/vernimp-conversion"

	tenantOrderLimit   = 16384
	tenantOrderWait    = 30 * time.Second
	tenantPrepareLimit = 15 * time.Minute

	// tenantWorkWait bounds the wait for maintenance already running when
	// the triggers are stopped. Running work is never interrupted.
	tenantWorkWait = 15 * time.Minute
	tenantLockWait = 2 * time.Minute

	tenantConverted = "converted\n"
	tenantDeclined  = "declined\n"
)

var consoleIDPattern = regexp.MustCompile(`^update_[0-9a-f]{32}$`)

// tenantLocalDirs are the private directories under the local storage root.
func tenantLocalDirs() []string { return []string{"authority", "history", "first", "records", "state"} }

// tenantTriggers are the units whose enablement and activity a console
// conversion changes, and restores when the service declines.
func tenantTriggers() []string {
	return []string{"vernimpd.service", "vernimpd-backup.timer", UpdaterPath, UpdaterService}
}

// tenantWork are the services that do maintenance; they must be idle.
func tenantWork() []string {
	return []string{"vernimpd-backup.service", UpdaterService, UpdateBackup, UpdateRestore}
}

var errTenantUnknown = errors.New("the tenant conversion outcome is unknown; the services stay stopped and disabled. Preserve /srv/vernimp, /srv/vernimp-backup and /var/lib/vernimp-conversion and inspect them offline before taking any action")

func consoleID(id string) bool { return consoleIDPattern.MatchString(id) }

type tenantConsoleHost interface {
	tenantHost
	runningFrom(dir string) error
	// launchTenantConsole starts the root conversion unit without waiting.
	launchTenantConsole(ctx context.Context, id string) error
	// consoleOrder connects to the server's socket for id, proves its peer,
	// receives the order and passes it to ready. On an error from ready it
	// answers 'N'; otherwise 'Y', and succeeds only on the server's 'G'.
	consoleOrder(ctx context.Context, id string, service owner, ready func(order []byte) error) error
	// tenantConvert runs the conversion as the service account with order on
	// standard input and returns its standard output on exit status zero.
	tenantConvert(ctx context.Context, id string, order []byte) (string, error)
	// retainDeclined renames a declined attempt's cold-copy directory to its
	// sibling name without replacing anything already there.
	retainDeclined(from, to string) error
}

// declinedPrefix names the kept cold copy of an attempt vernimpd declined
// before it acted. Only such a name may hold data in tenantBackupRoot ahead
// of a new attempt; a cold copy under the bare identifier is the trace of an
// attempt with an unknown outcome and still blocks every retry.
const declinedPrefix = "declined-"

func declinedCopy(name string) bool {
	id, ok := strings.CutPrefix(name, declinedPrefix)
	return ok && consoleID(id)
}

// retainedServiceDir accepts the kept cold copy of a declined attempt: a
// private directory of the service account, whatever it holds.
func retainedServiceDir(h tenantHost, dir string, service owner) bool {
	st, err := h.inspect(dir)
	return err == nil && st.mode.IsDir() && st.mode&fs.ModeSymlink == 0 && st.owner == service && chmodBits(st.mode) == 0o700
}

// tenantConsoleLaunchArgs is the only command that starts a console conversion.
func tenantConsoleLaunchArgs(id string) []string {
	if !consoleID(id) {
		return nil
	}
	return []string{
		"--no-block", "--quiet", "--collect", "--unit=" + tenantConsoleUnit, "--service-type=exec",
		"--property=After=" + UpdaterService, "--property=UMask=0077",
		"--", current + "/vernimp-installer", "tenant-console", id,
	}
}

// tenantPrepareArgs is the only command that converts the data. vernimpd
// derives every path from the identifier itself.
func tenantPrepareArgs(id string) []string {
	if !consoleID(id) {
		return nil
	}
	writable := []string{defaultData, tenantConversionDir}
	for _, d := range tenantLocalDirs() {
		writable = append(writable, tenantRoot+"/"+d)
	}
	writable = append(writable, tenantBackupRoot+"/"+id)
	return []string{
		"--pipe", "--quiet", "--wait", "--collect", "--unit=" + tenantPrepareUnit, "--service-type=exec",
		"--property=User=vernimp", "--property=Group=vernimp", "--property=UMask=0077",
		"--property=LoadCredential=kek:" + keyPath, "--property=WorkingDirectory=" + defaultData,
		fmt.Sprintf("--property=RuntimeMaxSec=%ds", int(tenantPrepareLimit/time.Second)), "--property=TimeoutStopSec=15s",
		"--property=ProtectSystem=strict", "--property=ProtectHome=yes", "--property=PrivateTmp=yes",
		"--property=NoNewPrivileges=yes", "--property=CapabilityBoundingSet=",
		"--property=RestrictAddressFamilies=AF_UNIX", "--property=ReadWritePaths=" + strings.Join(writable, " "),
		"--", current + "/vernimpd", "tenant-console", id,
	}
}

func approvedTenantConsole(args []string) bool {
	if len(args) == 0 {
		return false
	}
	id := args[len(args)-1]
	return slices.Equal(args, tenantConsoleLaunchArgs(id)) || slices.Equal(args, tenantPrepareArgs(id))
}

// StartTenantConversion starts the console conversion for the request id in a
// unit of its own and returns. The caller holds this host's lock; the unit
// takes the installer lock only after the updater has ended.
func (h *UpdateHost) StartTenantConversion(ctx context.Context, id string) error {
	if !consoleID(id) {
		return errors.New("invalid tenant conversion identifier")
	}
	host, ok := h.cmd.host.(tenantConsoleHost)
	if !ok {
		return errors.New("tenant conversion requires a Linux host")
	}
	s := h.state
	if s == nil || s.Phase != installed || s.Forced || s.AllowDirty || strings.Contains(s.Version, "-") || s.Answers.DataDir != defaultData {
		return errors.New("tenant conversion requires a standard installation of a stable release")
	}
	if err := h.cmd.requireCombinedService(); err != nil {
		return err
	}
	if j, err := h.cmd.readTenantUpgrade(); err != nil || j != nil {
		return errors.New("a tenant upgrade journal exists; inspect the installation")
	}
	if err := host.launchTenantConsole(ctx, id); err != nil {
		return errors.New("the tenant conversion could not be started; the combined service is unchanged")
	}
	return nil
}

// tenantConsoleLock waits a bounded time for the updater to release the lock.
func (c *command) tenantConsoleLock(ctx context.Context, h tenantConsoleHost) (lock interface{ Close() error }, err error) {
	for waited := time.Duration(0); ; waited += 2 * time.Second {
		if lock, err = h.lock(); err == nil {
			return lock, nil
		}
		if waited >= tenantLockWait || c.clk.Sleep(ctx, 2*time.Second) != nil {
			return nil, err
		}
	}
}

// consoleLayout checks, read-only, everything a console conversion needs
// before it acts, and returns the states of the triggers it would change.
func (c *command) consoleLayout(ctx context.Context, h tenantConsoleHost, arch string, service owner) (map[string]unitState, error) {
	if !c.tenantInstallation(ctx, h, arch, false) || !noTenantDrop(h) || !h.tenantManager(ctx, false) {
		return nil, errTenantLayout
	}
	if j, err := c.readTenantUpgrade(); err != nil || j != nil {
		return nil, errTenantLayout
	}
	original := map[string]unitState{}
	for _, name := range units {
		u, err := h.unit(ctx, name)
		if err != nil || u.load != "loaded" || u.fragment != unitDir+name {
			return nil, errTenantLayout
		}
		switch {
		case name == "vernimpd.service":
			if u.active != "active" || (u.enabled != "enabled" && u.enabled != "disabled") {
				return nil, errTenantLayout
			}
		case slices.Contains(tenantWork(), name):
			if u.active != "inactive" {
				return nil, errTenantLayout
			}
		default:
			if u.active != "active" && u.active != "inactive" {
				return nil, errTenantLayout
			}
		}
		if slices.Contains(tenantTriggers(), name) {
			if u.enabled != "enabled" && u.enabled != "disabled" {
				return nil, errTenantLayout
			}
			original[name] = u
		} else if u.enabled != "static" {
			return nil, errTenantLayout
		}
	}
	for _, name := range []string{tenantPrepareUnit, tenantUpgradeUnit, "vernimp-tenant-check.service"} {
		if u, err := h.unit(ctx, name); err != nil || u.active != "inactive" {
			return nil, errTenantLayout
		}
	}
	if err := c.localLayout(h, service, false); err != nil {
		return nil, err
	}
	return original, ctx.Err()
}

// localLayout checks (create false) or provisions (create true) the marked
// local layout. Every path is either absent, or exactly what this function
// creates and still empty. It never takes over, removes or replaces a file it
// did not create. An interrupted run leaves a state it accepts again.
func (c *command) localLayout(h tenantHost, service owner, create bool) error {
	local, err := c.tenantLocal()
	if err != nil {
		return errTenantLayout
	}
	for _, p := range [][2]string{{tenantRoot, path.Dir(tenantRoot)}, {tenantBackupRoot, path.Dir(tenantBackupRoot)}, {tenantConversionDir, defaultData}} {
		if h.trustedParent(p[0]) != nil {
			return errTenantLayout
		}
		ref, err := h.inspect(p[1])
		if err != nil || !ref.mode.IsDir() {
			return errTenantLayout
		}
		st, err := h.inspect(p[0])
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil || !st.mode.IsDir() || st.dev != ref.dev || h.checkMounts(p[0]) != nil {
			return errTenantLayout
		}
	}
	if create && !local {
		if h.write(tenantLocalMarker, []byte(tenantLocalContent), 0o644, rootOwner) != nil {
			return errTenantWrite
		}
		if ok, err := c.tenantLocal(); err != nil || !ok {
			return errTenantWrite
		}
	}
	shared := owner{0, service.gid}
	if err := rootDir(h, tenantRoot, shared, service, create, func(name string) bool { return slices.Contains(tenantLocalDirs(), name) }); err != nil {
		return err
	}
	if err := rootDir(h, tenantBackupRoot, shared, service, create, func(name string) bool {
		// Only the empty cold-copy directory of an earlier, safely ended
		// attempt, or the kept cold copy of a declined one.
		return consoleID(name) && emptyServiceDir(h, tenantBackupRoot+"/"+name, service) ||
			declinedCopy(name) && retainedServiceDir(h, tenantBackupRoot+"/"+name, service)
	}); err != nil {
		return err
	}
	for _, d := range []string{"history", "first", "records"} {
		if err := serviceDir(h, tenantRoot+"/"+d, service, create, nil, ""); err != nil {
			return err
		}
	}
	if err := serviceDir(h, tenantRoot+"/authority", service, create, nil, "supervisor.lock"); err != nil {
		return err
	}
	if err := serviceDir(h, tenantRoot+"/state", service, create, []string{"reserved", "restart"}, ""); err != nil {
		return err
	}
	return serviceDir(h, tenantConversionDir, service, create, []string{"backup"}, "")
}

// rootDir accepts an absent directory, which it creates as shared:0750, or a
// root-controlled one the service account can traverse whose entries are all
// allowed. An existing directory keeps its owner and mode.
func rootDir(h tenantHost, dir string, shared, service owner, create bool, allowed func(string) bool) error {
	st, err := h.inspect(dir)
	if errors.Is(err, fs.ErrNotExist) {
		if !create {
			return nil
		}
		if h.mkdir(dir, 0o750, shared) != nil {
			return errTenantWrite
		}
		if st, err = h.inspect(dir); err != nil || st.owner != shared || chmodBits(st.mode) != 0o750 {
			return errTenantWrite
		}
	} else if err != nil {
		return errTenantLayout
	}
	perm := st.mode.Perm()
	if !st.mode.IsDir() || st.owner.uid != 0 || perm&0o022 != 0 || st.mode&(fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) != 0 ||
		!(perm&0o001 != 0 || st.owner.gid == service.gid && perm&0o010 != 0) {
		return errTenantLayout
	}
	names, err := h.entries(dir)
	if err != nil {
		return errTenantLayout
	}
	for _, n := range names {
		if !allowed(n) {
			return errTenantLayout
		}
	}
	return nil
}

func emptyServiceDir(h tenantHost, dir string, service owner) bool {
	st, err := h.inspect(dir)
	if err != nil || !st.mode.IsDir() || st.owner != service || chmodBits(st.mode) != 0o700 {
		return false
	}
	empty, err := h.empty(dir)
	return err == nil && empty
}

// serviceDir accepts an absent private directory of the service account, or
// one holding exactly the empty subdirectories dirs and the empty file file.
// It is built while root owns it and handed to the service account last, so
// root never writes into a directory the service account controls. A
// directory still owned by root is the trace of an interrupted run.
func serviceDir(h tenantHost, dir string, service owner, create bool, dirs []string, file string) error {
	st, err := h.inspect(dir)
	if errors.Is(err, fs.ErrNotExist) {
		if !create {
			return nil
		}
		if h.mkdir(dir, 0o700, rootOwner) != nil {
			return errTenantWrite
		}
		if st, err = h.inspect(dir); err != nil {
			return errTenantWrite
		}
	} else if err != nil {
		return errTenantLayout
	}
	if !st.mode.IsDir() || chmodBits(st.mode) != 0o700 || (st.owner != service && st.owner != rootOwner) {
		return errTenantLayout
	}
	names, err := h.entries(dir)
	if err != nil {
		return errTenantLayout
	}
	want := slices.Clone(dirs)
	if file != "" {
		want = append(want, file)
	}
	for _, n := range names {
		if !slices.Contains(want, n) {
			return errTenantLayout
		}
	}
	building := st.owner == rootOwner
	if !building && len(names) != len(want) {
		return errTenantLayout
	}
	for _, d := range dirs {
		p := dir + "/" + d
		if _, err := h.inspect(p); errors.Is(err, fs.ErrNotExist) && building {
			if !create {
				continue
			}
			if h.mkdir(p, 0o700, service) != nil {
				return errTenantWrite
			}
		}
		if !emptyServiceDir(h, p, service) {
			return errTenantLayout
		}
	}
	if file != "" {
		p := dir + "/" + file
		_, err := h.inspect(p)
		missing := errors.Is(err, fs.ErrNotExist)
		if missing && building && create {
			if h.write(p, nil, 0o600, service) != nil {
				return errTenantWrite
			}
			missing = false
		}
		if !missing || !building {
			got, err := h.readTrusted(p, 1, func(st fileState) error {
				if !st.mode.IsRegular() || st.links != 1 || st.owner != service || chmodBits(st.mode) != 0o600 {
					return errTenantLayout
				}
				return nil
			})
			if err != nil || len(got) != 0 {
				return errTenantLayout
			}
		}
	}
	if building && create {
		if h.metadata(dir, 0o700, service) != nil {
			return errTenantWrite
		}
		if st, err = h.inspect(dir); err != nil || st.owner != service || chmodBits(st.mode) != 0o700 {
			return errTenantWrite
		}
	}
	return nil
}

func (c *command) tenantConsole(ctx context.Context, i systemInfo, id string) (err error) {
	h, ok := c.host.(tenantConsoleHost)
	if !ok || !consoleID(id) || !supportedArch(i.arch) || i.managerVersion < serviceDirectives["LoadCredential"] {
		return errTenantLayout
	}
	if h.runningFrom(current) != nil {
		return errTenantLayout
	}
	lock, err := c.tenantConsoleLock(ctx, h)
	if err != nil {
		return err
	}
	defer func() {
		if lock.Close() != nil && err == nil {
			err = errTenantWrite
		}
	}()
	service, ok, err := h.account(ctx)
	if err != nil || !ok {
		return errTenantLayout
	}
	original, err := c.consoleLayout(ctx, h, i.arch, service)
	if err != nil {
		return err
	}
	// Nothing has changed yet. The order stays in memory and is cleared.
	var order []byte
	defer func() { clear(order) }()
	err = h.consoleOrder(ctx, id, service, func(o []byte) error {
		order = o
		if len(o) == 0 || len(o) > tenantOrderLimit {
			return errTenantLayout
		}
		if _, err := c.consoleLayout(ctx, h, i.arch, service); err != nil {
			return err
		}
		return c.localLayout(h, service, true)
	})
	if err != nil {
		return fmt.Errorf("the tenant conversion did not start; the combined service is unchanged: %w", err)
	}
	if err = c.stopCombined(ctx, h, original); err != nil {
		if c.restoreCombined(ctx, h, original) != nil {
			return errors.New("the combined service could not be stopped for the tenant conversion, and restoring it failed; inspect the units")
		}
		return errors.New("the combined service could not be stopped for the tenant conversion; it was restored")
	}
	cold := tenantBackupRoot + "/" + id
	if c.prepareConsoleCopy(ctx, h, service, cold) != nil {
		if c.restoreCombined(ctx, h, original) != nil {
			return errors.New("the tenant conversion could not prepare its directories, and restoring the combined service failed; inspect the units")
		}
		return errors.New("the tenant conversion could not prepare its directories; the combined service was restored")
	}
	result, err := h.tenantConvert(ctx, id, order)
	clear(order)
	switch {
	case err == nil && result == tenantConverted:
	case err == nil && result == tenantDeclined:
		// vernimpd refused before it acted. The empty layout stays for the
		// next attempt. An empty cold-copy directory goes; one vernimpd had
		// begun to fill is kept, never removed, under its declined name.
		kept, keepErr := c.keepDeclinedCopy(h, service, cold, id)
		if c.restoreCombined(ctx, h, original) != nil {
			return errors.New("the service declined the tenant conversion, but restoring the combined service failed; inspect the units")
		}
		switch {
		case keepErr != nil:
			return fmt.Errorf("the service declined the tenant conversion; the combined service was restored, but its partial cold copy at %s could not be set aside and blocks the next attempt; inspect it", cold)
		case kept != "":
			return fmt.Errorf("the service declined the tenant conversion; the combined service was restored. Its partial cold copy was kept at %s; remove it once it is no longer needed", kept)
		}
		return errors.New("the service declined the tenant conversion; the combined service was restored")
	default:
		return errTenantUnknown
	}
	if err = c.tenantServiceLocked(ctx, h, i.arch); err != nil {
		return fmt.Errorf("the tenant conversion completed but the supervisor was not installed; the services stay stopped. Inspect the drop-in and run vernimp-installer tenant-service: %w", err)
	}
	if h.control(ctx, "enable", "vernimpd.service") != nil || h.startNoBlock(ctx, "vernimpd.service") != nil {
		return errors.New("the tenant supervisor is installed but could not be enabled or started; inspect vernimpd.service")
	}
	c.say("Tenant conversion complete. The supervisor is enabled and starting.\n")
	return nil
}

// keepDeclinedCopy removes the cold-copy directory of a declined attempt if
// it is empty. Otherwise it renames it, unchanged, to its declined name, so
// the next attempt can tell it from the trace of an unknown outcome. It never
// deletes data and returns the kept path, or "" when nothing was left.
func (c *command) keepDeclinedCopy(h tenantConsoleHost, service owner, cold, id string) (string, error) {
	if h.removeEmptyDir(cold) == nil {
		return "", nil
	}
	if _, err := h.inspect(cold); errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	// The copy must still be the private directory this attempt created.
	if !retainedServiceDir(h, cold, service) {
		return "", errTenantLayout
	}
	kept := tenantBackupRoot + "/" + declinedPrefix + id
	if h.retainDeclined(cold, kept) != nil || !retainedServiceDir(h, kept, service) {
		return "", errTenantWrite
	}
	return kept, nil
}

// prepareConsoleCopy checks the provisioned layout again with the service
// stopped and creates the new, empty cold-copy directory of this attempt.
func (c *command) prepareConsoleCopy(ctx context.Context, h tenantConsoleHost, service owner, cold string) error {
	if ctx.Err() != nil || c.localLayout(h, service, false) != nil {
		return errTenantLayout
	}
	if local, err := c.tenantLocal(); err != nil || !local || !tenantVolume(h, true) {
		return errTenantLayout
	}
	if _, err := h.inspect(cold); !errors.Is(err, fs.ErrNotExist) {
		return errTenantLayout
	}
	if h.mkdir(cold, 0o700, service) != nil || !emptyServiceDir(h, cold, service) {
		return errTenantWrite
	}
	return nil
}

// stopCombined disables and stops the triggers, waits for running work to end
// on its own, then stops and disables the combined service.
func (c *command) stopCombined(ctx context.Context, h tenantConsoleHost, original map[string]unitState) error {
	for _, name := range []string{UpdaterPath, "vernimpd-backup.timer", UpdaterService} {
		if h.control(ctx, "disable", name) != nil {
			return errTenantWrite
		}
	}
	for _, name := range []string{UpdaterPath, "vernimpd-backup.timer"} {
		if original[name].active == "active" && h.control(ctx, "stop", name) != nil {
			return errTenantWrite
		}
	}
	if err := c.awaitUnits(ctx, h, tenantWork(), tenantWorkWait); err != nil {
		return err
	}
	// A stop that outlasts the command limit still continues in systemd.
	_ = h.control(ctx, "stop", "vernimpd.service")
	if err := c.awaitUnits(ctx, h, []string{"vernimpd.service"}, 6*time.Minute); err != nil {
		return err
	}
	if h.control(ctx, "disable", "vernimpd.service") != nil || !tenantStopped(ctx, h, false) {
		return errTenantWrite
	}
	return nil
}

func (c *command) awaitUnits(ctx context.Context, h tenantConsoleHost, names []string, limit time.Duration) error {
	for waited := time.Duration(0); ; waited += 5 * time.Second {
		idle := true
		for _, name := range names {
			u, err := h.unit(ctx, name)
			if err != nil {
				return errTenantWrite
			}
			idle = idle && u.active == "inactive"
		}
		if idle {
			return nil
		}
		if waited >= limit || c.clk.Sleep(ctx, 5*time.Second) != nil {
			return errors.New("maintenance still running; the tenant conversion did not interrupt it")
		}
	}
}

// restoreCombined returns the triggers and the combined service to the
// enablement and activity they had before the conversion began.
func (c *command) restoreCombined(ctx context.Context, h tenantConsoleHost, original map[string]unitState) error {
	var errs []error
	for _, name := range tenantTriggers() {
		if original[name].enabled == "enabled" {
			errs = append(errs, h.control(ctx, "enable", name))
		}
	}
	for _, name := range []string{"vernimpd.service", "vernimpd-backup.timer", UpdaterPath} {
		if original[name].active == "active" {
			errs = append(errs, h.startNoBlock(ctx, name))
		}
	}
	return errors.Join(errs...)
}
