package agent

import (
	"bufio"
	"bytes"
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

func (h linuxHost) inFlight() error {
	for _, name := range linuxInFlight {
		if _, err := os.Lstat(filepath.Join(h.paths.state, name)); !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("unfinished agent work (%s). Let the agent finish, or use vernimp-agent recover-files for an interrupted file change, then run uninstall again. Nothing was removed", name)
		}
	}
	return nil
}

// registered reports units of the agent, which systemd then knows.
func (h linuxHost) registered() bool {
	return slices.ContainsFunc(h.paths.units(), func(unit string) bool { return !linuxMissing(unit) })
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
				return errors.New("no agent installation found")
			}
			return err
		}
	}
	if !*silent {
		_, _ = fmt.Fprintf(out, "This stops and disables the agent and removes its units and executables.\nKept: %s (identity, journal, receipts), %s (configuration, local grants, pinned root) and all delivered certificate files.\n", p.state, p.configDir)
		_, _ = fmt.Fprint(out, "Type yes to uninstall: ")
		line, err := bufio.NewReaderSize(input, 64).ReadSlice('\n')
		_, _ = fmt.Fprintln(out)
		if err != nil && !errors.Is(err, io.EOF) || string(bytes.TrimSpace(line)) != "yes" {
			return errors.New("uninstall cancelled. Nothing was changed")
		}
	}
	unlock, err := linuxAdminLock(ctx, c, filepath.Join(p.configDir, "admin.lock"))
	if err != nil {
		return err
	}
	defer unlock()
	if err := h.inFlight(); err != nil {
		return err
	}
	registered := h.registered()
	restart := func(cause error) error {
		if !registered {
			return cause
		}
		return errors.Join(cause, h.manage(ctx, "start", linuxWatchdogPath, linuxServiceName))
	}
	if registered {
		if err := h.manage(ctx, "stop", linuxWatchdogPath, linuxWatchdogName, linuxServiceName); err != nil {
			return errors.New("could not stop the agent. Nothing was removed")
		}
	}
	// The service holds its lock for as long as it runs. Holding it here
	// proves no agent process can start a file change or update meanwhile.
	serviceUnlock, err := linuxTryLock(filepath.Join(p.state, "service.lock"))
	if err != nil {
		return restart(errors.New("the agent service is still running. Nothing was removed"))
	}
	defer serviceUnlock()
	// Stopping can leave work that the service must settle on its next start.
	if err := h.inFlight(); err != nil {
		return restart(err)
	}
	if registered {
		if err := h.manage(ctx, "disable", linuxServiceName, linuxWatchdogPath); err != nil {
			return restart(errors.New("could not disable the agent. Nothing was removed"))
		}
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
	if err := linuxRemove(linuxRequestCodePath(p.state)); err != nil {
		errs = append(errs, errors.New("could not remove the transient request code"))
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
	errs = append(errs, appendTaskOutcome(p.state, c.Now(), "uninstall", "detached"))
	if err := errors.Join(errs...); err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "Uninstalled the agent. Kept %s and %s, and all delivered certificate files. The console still lists this computer: revoke its identity under Agents unless you reinstall. The setup brings the agent back with the same key and identity.\n", p.state, p.configDir)
	return err
}
