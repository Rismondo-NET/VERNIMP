package installer

import (
	"errors"
	"fmt"
	"io/fs"
	"path"

	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

// The update runtime directory (updates.Runtime) carries the GitHub read token
// to root and the helper's result file; it must be on tmpfs and private to the
// service account (updates.EnsureRuntime checks exactly that, as the service
// account). It lives in /dev/shm, a world-writable sticky directory, so a local
// user who takes the name first would block every prepare and every helper
// result for ever. The installer therefore pre-creates it, and a root-owned
// tmpfiles.d entry recreates it at every boot, before anyone else can.
//
// RuntimeDirectory= was considered and not used: it would make a directory under
// /run for one unit and remove it when that unit stops, while the daemon, both
// helper units and root share this one path.
const tmpfilesPath = "/etc/tmpfiles.d/vernimp-update.conf"

func tmpfilesEntry() []byte {
	return fmt.Appendf(nil, "# Installed by vernimp-installer; do not edit. Creates the update runtime directory\n# at boot, owned by the service account, so that no other user can take its name.\nd %s 0700 %s %s -\n", updates.Runtime, account, account)
}

// memoryBacked reports a filesystem type that lives in memory: tmpfs or ramfs,
// the two that updates.EnsureRuntime accepts.
func memoryBacked(fsType int64) bool {
	const tmpfs, ramfs = 0x01021994, 0x858458f6
	return fsType == tmpfs || fsType == ramfs
}

// runtimeState is what the installer observes about the runtime directory.
type runtimeState struct {
	fileState
	memory bool // on tmpfs or ramfs
}

type runtimeVerdict int

const (
	runtimeIntact  runtimeVerdict = iota // exactly what EnsureRuntime accepts
	runtimeFixable                       // ours or root's, with the wrong owner or mode: repair sets it right
	runtimeForeign                       // anything else: never touched, never deleted
)

// judgeRuntime classifies an existing runtime directory. trusted is the uid the
// installer itself runs as (root); only root and the service account can have
// made a directory that repair may adopt.
func judgeRuntime(rs runtimeState, service owner, trusted int) (runtimeVerdict, string) {
	switch {
	case !rs.mode.IsDir():
		return runtimeForeign, "is not a real directory"
	case !rs.memory:
		return runtimeForeign, "is not on memory-backed storage (tmpfs)"
	case rs.owner == service && chmodBits(rs.mode) == 0o700:
		return runtimeIntact, ""
	case rs.owner.uid == service.uid:
		return runtimeFixable, fmt.Sprintf("has owner %d:%d and mode %#o, expected the service account's %d:%d and mode 0700", rs.owner.uid, rs.owner.gid, chmodBits(rs.mode), service.uid, service.gid)
	case rs.owner.uid == trusted && chmodBits(rs.mode)&0o077 == 0:
		return runtimeFixable, fmt.Sprintf("is owned by root (mode %#o), expected the service account's %d:%d and mode 0700", chmodBits(rs.mode), service.uid, service.gid)
	}
	return runtimeForeign, fmt.Sprintf("is owned by uid %d with mode %#o, not by the service account", rs.owner.uid, chmodBits(rs.mode))
}

// runtimeRefusal is the loud refusal for a directory that is not ours.
func runtimeRefusal(why string) error {
	return fmt.Errorf("%s %s. It may have been created by another user to block updates. The installer will not delete it. Inspect it, and if it is not VERNIMP's, remove it as root (rm -r %s), then run the command again", updates.Runtime, why, updates.Runtime)
}

// installRuntime creates the runtime directory and its tmpfiles.d entry. The
// directory comes first: a squatted one is refused before anything is written.
func (c *command) installRuntime(service owner) error {
	if err := c.host.ensureRuntimeDir(service); err != nil {
		return err
	}
	if _, err := c.host.inspect(path.Dir(tmpfilesPath)); errors.Is(err, fs.ErrNotExist) {
		if err := c.host.mkdir(path.Dir(tmpfilesPath), 0o755, rootOwner); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	return c.ensureFile(tmpfilesPath, tmpfilesEntry(), 0o644, rootOwner, true)
}

// retireRuntime removes the tmpfiles.d entry and what is in the runtime
// directory. The directory is the service account's: root unlinks the names in
// it through a pinned descriptor and never follows anything. A directory that is
// not ours, or holds a subdirectory, is left and reported.
func (c *command) retireRuntime(service owner) error {
	if _, err := c.host.inspect(tmpfilesPath); err == nil {
		if err := c.host.remove(tmpfilesPath, false); err != nil {
			return err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	note, err := c.host.removeRuntimeDir(service)
	if err != nil {
		return err
	}
	if note != "" {
		c.say("Left %q: %s. Inspect it before reinstalling.\n", updates.Runtime, note)
	}
	return nil
}

// statusRuntime reports a missing or wrong tmpfiles.d entry and runtime
// directory as drift.
func (c *command) statusRuntime(service owner, report func(name, what string), checkContent func(string, []byte), check func(string, fs.FileMode, fs.FileMode, owner) bool) {
	if check(tmpfilesPath, 0, 0o644, rootOwner) {
		checkContent(tmpfilesPath, tmpfilesEntry())
	}
	rs, err := c.host.runtimeDirState()
	switch {
	case errors.Is(err, fs.ErrNotExist):
		report(updates.Runtime, "missing; "+tmpfilesPath+" creates it at boot, and repair creates it now")
	case err != nil:
		report(updates.Runtime, "cannot be inspected safely")
	default:
		if verdict, why := judgeRuntime(rs, service, 0); verdict == runtimeFixable {
			report(updates.Runtime, why+"; repair sets it right")
		} else if verdict == runtimeForeign {
			report(updates.Runtime, why+"; inspect it and, if it is not VERNIMP's, remove it as root (rm -r "+updates.Runtime+"), then run repair")
		}
	}
}
