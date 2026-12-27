package agent

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

var errLinuxUninstallUsage = errors.New("usage: vernimp-agent uninstall [--silent]")

// linuxInFlight names state that belongs to unfinished work. A file
// transaction needs the agent to settle or restore it. An update needs the
// watchdog to commit or roll back. Uninstall leaves both to their owners.
var linuxInFlight = []string{"files-pending.json", "update-ready", "update-plan.json", "update-ack"}

const linuxUnfinished = "unfinished agent work (%s). Check sudo vernimp-agent diagnostics and let the agent finish. For interrupted file changes outside MySQL and MariaDB you can use vernimp-agent recover-files. Then run %s again. Nothing was removed"

func (h linuxHost) inFlight() error {
	for _, name := range linuxInFlight {
		if _, err := os.Lstat(filepath.Join(h.paths.state, name)); !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf(linuxUnfinished, name, "uninstall")
		}
	}
	return nil
}

// registered reports units of the agent, which systemd then knows.
func (h linuxHost) registered() bool {
	return slices.ContainsFunc(h.paths.units(), func(unit string) bool { return !linuxMissing(unit) })
}

// control runs systemctl for those of the units that are here. An interruption
// can leave some, and systemctl refuses a name that it does not know.
func (h linuxHost) control(ctx context.Context, verb string, names ...string) error {
	names = slices.DeleteFunc(names, func(name string) bool { return linuxMissing(filepath.Join(h.paths.unitDir, name)) })
	if len(names) == 0 {
		return nil
	}
	return h.manage(ctx, append([]string{verb}, names...)...)
}

// uninstall detaches the agent from systemd and removes the executables
// and units that install created. It keeps the protected identity, the
// configuration with its local grants, the pinned root, delivery journals
// and receipts, and every delivered certificate file.
func (h linuxHost) uninstall(ctx context.Context, c clock.Clock, args []string, input io.Reader, out io.Writer) error {
	flags := linuxFlags("uninstall")
	silent := flags.Bool("silent", false, "uninstall without a confirmation prompt")
	if flags.Parse(args) != nil || flags.NArg() != 0 {
		return errLinuxUninstallUsage
	}
	p := h.paths
	for _, dir := range []string{p.state, p.configDir} {
		if err := h.directory(dir, true, false); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return cmp.Or(h.halfReleased(), errors.New("no agent installation found"))
			}
			return err
		}
	}
	roots := h.trustedRoots()
	kept := ""
	if !linuxMissing(p.roots) {
		kept = ", " + p.roots + " (receipts of trusted roots)"
	}
	if !*silent {
		_, _ = fmt.Fprintf(out, "This stops and disables the agent and removes its units and executables.\nKept: %s (identity, journal, receipts), %s (configuration, local grants, pinned root)%s and all delivered certificate files.\n", p.state, p.configDir, kept)
		_, _ = fmt.Fprint(out, roots)
		if !linuxYes(input, out, "Type yes to uninstall: ") {
			return errors.New("uninstall cancelled. Nothing was changed")
		}
	}
	unlock, err := linuxAdminLock(ctx, c, filepath.Join(p.configDir, "admin.lock"))
	if err != nil {
		return err
	}
	defer unlock()
	check := func() error {
		if err := h.inFlight(); err != nil {
			return err
		}
		// The agent can add a root while the question waits.
		now := h.trustedRoots()
		if !*silent && now != roots {
			return errors.New("the record of trusted roots changed meanwhile. Run uninstall again to see it. Nothing was removed")
		}
		roots = now
		return nil
	}
	err = h.detach(ctx, c, linuxRequestCodePath(p.state), check, func(err error) error {
		return errors.Join(err, appendTaskOutcome(p.state, c.Now(), "uninstall", "detached"))
	})
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "Uninstalled the agent. Kept %s and %s%s, and all delivered certificate files. The console still lists this computer: revoke its identity under Agents unless you reinstall. The setup brings the agent back with the same key and identity.\n", p.state, p.configDir, kept)
	if roots != "" {
		_, err = fmt.Fprint(out, roots+"An agent that the setup brings back can still remove them. Otherwise do it by hand, see the agent guide.\n")
	}
	return err
}

// detach stops the agent and removes its units and programs. check says whether
// that may be, before the stop and again after it. transient is a file to delete
// with the units, "" for none. then ends the work while the
// agent still cannot start, and gets what could not be removed. The caller
// holds the administration lock.
func (h linuxHost) detach(ctx context.Context, c clock.Clock, transient string, check func() error, then func(error) error) error {
	p := h.paths
	if err := check(); err != nil {
		return err
	}
	free := func() {}
	defer func() { free() }()
	restart := func(cause error) error {
		free()
		return errors.Join(cause, h.control(ctx, "start", linuxWatchdogPath, linuxServiceName))
	}
	if err := h.control(ctx, "stop", linuxWatchdogPath, linuxWatchdogName, linuxServiceName); err != nil {
		return errors.New("could not stop the agent. Nothing was removed")
	}
	// The root step can go on without the service.
	unlock, err := h.holdRoots(ctx, c)
	if err != nil {
		return restart(fmt.Errorf("%w. Nothing was removed", err))
	}
	free = unlock
	// The service holds its lock for as long as it runs. Holding it here
	// proves no agent process can start a file change or update meanwhile.
	if !linuxMissing(p.state) {
		serviceUnlock, err := linuxTryLock(filepath.Join(p.state, "service.lock"))
		if err != nil {
			return restart(errors.New("the agent service is still running. Nothing was removed"))
		}
		defer serviceUnlock()
	}
	// Stopping can leave work that the service must settle on its next start.
	if err := check(); err != nil {
		return restart(err)
	}
	if err := h.control(ctx, "disable", linuxServiceName, linuxWatchdogPath); err != nil {
		return restart(errors.New("could not disable the agent. Nothing was removed"))
	}
	var errs []error
	removed := false
	remove := func(path string) {
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			return
		}
		if err != nil || !info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
			errs = append(errs, fmt.Errorf("left %s in place: not a file installed by the agent", path))
			return
		}
		if err := linuxRemove(path); err != nil {
			errs = append(errs, fmt.Errorf("could not remove %s", path))
			return
		}
		removed = true
	}
	for _, unit := range p.units() {
		remove(unit)
	}
	// A service that was killed can leave its transient request code behind.
	if transient != "" && linuxRemove(transient) != nil {
		errs = append(errs, errors.New("could not remove the transient request code"))
	}
	// A root step that waits for the lock finds nothing to do afterwards.
	if !linuxMissing(p.state) && linuxRemove(h.trust(c, linuxConfig{}).request()) != nil {
		errs = append(errs, errors.New("could not remove the open change of a trusted root"))
	}
	remove(p.scopeDropIn)
	_ = os.Remove(filepath.Dir(p.scopeDropIn)) // only when empty
	// Leave a command of the same name that install did not create.
	if target, err := os.Readlink(p.cli); err == nil && target == p.adminImage {
		remove(p.cli)
	} else if _, err := os.Lstat(p.cli); !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, fmt.Errorf("left %s in place: it does not point to the installed agent", p.cli))
	}
	for _, image := range []string{p.launcher, p.serviceImage, p.adminImage} {
		remove(image)
	}
	_ = os.Remove(filepath.Dir(p.launcher)) // only when empty
	if removed {
		if err := h.manage(ctx, "daemon-reload"); err != nil {
			errs = append(errs, errors.New("systemd did not reload. Run systemctl daemon-reload"))
		}
	}
	return then(errors.Join(errs...))
}
