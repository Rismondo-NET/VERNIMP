package installer

import (
	"context"
	"io"
	"io/fs"
	"os"
	"path"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	account     = "vernimp"
	configDir   = "/etc/vernimp"
	configPath  = configDir + "/vernimpd.json"
	keyPath     = configDir + "/kek"
	statePath   = configDir + "/.install-state.json"
	forcedPath  = configDir + "/forced-unsupported"
	caPath      = configDir + "/internal-ca.pem"
	optDir      = "/opt/vernimp"
	releases    = optDir + "/releases"
	current     = optDir + "/current"
	unitDir     = "/etc/systemd/system/"
	defaultData = "/var/lib/vernimp"
	dbName      = "vernimp.db"
)

func writeTemp(name string) string {
	return path.Join(path.Dir(name), ".vernimp-write-"+path.Base(name))
}

type owner struct{ uid, gid int }

var rootOwner = owner{0, 0}

type fileState struct {
	mode     fs.FileMode
	owner    owner
	target   string
	links    uint64
	dev, ino uint64 // device number is used only for legacy records and same-file comparisons
}

type unitState struct {
	load, active, enabled, fragment string
}

func (s unitState) stopped() bool { return s.active == "inactive" || s.active == "failed" }
func (s unitState) live() bool    { return !s.stopped() }
func (s unitState) wanted() bool  { return s.enabled == "enabled" }

type systemInfo struct {
	os, arch                 string
	root                     bool
	distro, distroVersion    string
	managerVersion           int
	systemdPID1, seccomp     bool
	synchronized             string
	security, virtualization string
}

// maxDatabaseCopy bounds what root copies out of the service's directory.
const maxDatabaseCopy = 1 << 30

// databaseScratch is the private directory, a sibling of the data directory
// under its root-controlled parent, that holds the copy while SQLite reads it.
const databaseScratch = ".vernimp-database-copy"

// hostTuning is what only tests change. The runtime directory is where the
// updater's tmpfs directory stands (a temporary directory in tests) and whether
// it must be on memory-backed storage. The two hooks run at the one moment a
// hostile service account could act, so a test can act there deterministically:
// between the unlink and the open of the marker fallback's scratch file, and
// after the database descriptor was checked and before its bytes are read.
type hostTuning struct {
	runtimeDir         string
	memoryOnly         bool
	afterScratchUnlink func(scratch string)
	afterDatabaseOpen  func(dir string)
	// afterFileOpen runs between the open of a file read by readTrusted and
	// the check of what was opened.
	afterFileOpen func(name string)
}

// platformHost enables native contract tests using only temporary paths; the
// production constructor always sets the real policy, never a CLI override.
type platformHost interface {
	Host
	withTrust(string, int) platformHost
	tune(func(*hostTuning)) platformHost
	tuning() hostTuning
	trustPolicy() (string, int)
	prepareInit(app.Config, io.Writer, clock.Clock) error
	writeWithRename(string, []byte, fs.FileMode, owner, func(string, string) error) error
	// writeMarkerViaTemp is the publication path for filesystems without
	// O_TMPFILE; it is part of the interface so that tests can reach it.
	writeMarkerViaTemp(*os.File, string) error
}

// Host is the installer's OS boundary. Only the Linux implementation makes
// host changes; command tests substitute a recorded host without systemd/root.
type Host interface {
	setupHost
	info(context.Context) systemInfo
	// serviceCredential starts a short test service that must read a file the
	// way the server gets its key. errNoCredential is a refusal, any other
	// error means that the test itself failed.
	serviceCredential(context.Context) error
	space(string) (uint64, error)
	port(context.Context, string) error
	inspect(string) (fileState, error)
	read(string, int64) ([]byte, error)
	// readTrusted reads a regular file after accept has judged the state of
	// the opened file itself, not of whatever its path names, so what was
	// checked is what is read. A link is not followed; accept is given its
	// mode. A missing file is fs.ErrNotExist and accept is not asked.
	readTrusted(name string, limit int64, accept func(fileState) error) ([]byte, error)
	empty(string) (bool, error)
	entries(string) ([]string, error)
	removeEmptyDir(string) error
	checkMounts(string) error
	checkEntrypoints(string) error
	mkdir(string, fs.FileMode, owner) error
	metadata(string, fs.FileMode, owner) error
	write(string, []byte, fs.FileMode, owner) error
	link(string, string) error
	remove(string, bool) error
	trustedParent(string) error
	account(context.Context) (owner, bool, error)
	createAccount(context.Context, string) error
	unit(context.Context, string) (unitState, error)
	control(context.Context, string, string) error
	// unitStatus and startNoBlock serve the updater: the status of one managed
	// unit with the properties that prove a run, and a start that returns at once.
	unitStatus(context.Context, string) (UnitStatus, error)
	startNoBlock(context.Context, string) error
	lock() (io.Closer, error)
	// initialize makes the instance and returns the token of the first
	// administrator, empty when none was issued. It never prints the token.
	initialize(context.Context, app.Config, initRun) (app.InitIdentity, vault.Secret, error)
	health(context.Context, clock.Clock, Answers, []byte, string) (bool, error)
	// backupManifest is what an archive says about itself, before any check.
	backupManifest(context.Context, string) (backup.Manifest, error)
	// restoreData checks an archive with its key completely and then unpacks it
	// into a private folder of root.
	restoreData(context.Context, restoreRun) (restoredData, error)
	// uncovered is the server's own list of console names it has no certificate
	// for, read over the same verified connection as health.
	uncovered(context.Context, clock.Clock, Answers, []byte, string) ([]string, error)
	// lockData prevents a separately started server from using a managed DB
	// while it is being removed. A missing directory is safe after a retry.
	lockData(string) (io.Closer, error)
	readDataMarker(string, fileState) (string, error)
	// databaseInstance reads the instance ID stored in the database inside the
	// pinned data directory and counts its accounts (-1: unknown) without
	// writing anything there. The last argument is the folder for its private
	// copy, which it replaces and removes. removeDataMarker unlinks
	// whatever stands at the marker name in that directory (never following it).
	databaseInstance(context.Context, string, fileState, string) (string, int, error)
	removeDataMarker(string, fileState) error
	writeDataMarker(string, fileState, string) error
	moveData(string, string) error
	// The updater's runtime directory stands in /dev/shm, whose parent root
	// cannot trust. ensureRuntimeDir creates it or accepts the service's own (and
	// refuses, untouched, anything else); runtimeDirState describes it for
	// status; removeRuntimeDir removes the service's own and returns a note when
	// it left something.
	ensureRuntimeDir(service owner) error
	runtimeDirState() (runtimeState, error)
	removeRuntimeDir(service owner) (string, error)
	clearQuarantine(string) error
	installedBundle(string, string) (*Bundle, error)
}
