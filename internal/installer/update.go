package installer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path"
	"runtime"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

// UpdateHost exposes just the managed installation to the standalone updater.
// Construction takes the same lock as install, repair and uninstall.
type UpdateHost struct {
	cmd     *command
	state   *installState
	service owner
	lock    io.Closer
	Config  app.Config
}

const UpdaterService = "vernimp-updater.service"
const UpdaterPath = "vernimp-updater.path"
const UpdateBackup = "vernimp-update-backup.service"
const UpdateRestore = "vernimp-update-restore.service"
const UpdaterExecutable = optDir + "/vernimp-updater"
const UpdaterJournal = optDir + "/.update-state.json"
const UpdateStaging = optDir + "/.update-staging"
const ReleaseDirectory = releases

func OpenUpdateHost(ctx context.Context, clk clock.Clock) (*UpdateHost, error) {
	h := newHost()
	if runtime.GOOS != "linux" || !h.info(ctx).root {
		return nil, errors.New("platform updates require root on Linux")
	}
	return openUpdateHost(ctx, clk, h)
}

// ErrNamesUnfinished is why the updater does not start while reconfigure has an
// unfinished change. Its text carries no value of the host.
var ErrNamesUnfinished = errors.New("a change of the console's names is unfinished; finish it with `vernimp-installer reconfigure`, or abandon it with `vernimp-installer reconfigure --adopt`")

func openUpdateHost(ctx context.Context, clk clock.Clock, h Host) (*UpdateHost, error) {
	lock, err := h.lock()
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			_ = lock.Close()
		}
	}()
	c := &command{host: h, clk: clk, out: os.Stderr}
	if err := c.requireCombinedService(); err != nil {
		return nil, err
	}
	s, err := c.state()
	if err != nil || s == nil || s.Phase != installed {
		return nil, errors.New("no completed managed installation")
	}
	own, ok, err := h.account(ctx)
	if err != nil || !ok {
		return nil, errors.New("missing managed service account")
	}
	// A journal that names a phase is an update already begun. reconfigure
	// refuses to run beside one, so refusing here too would leave nothing able
	// to move; the names are then judged at the next start.
	if c.noInterruptedUpdate() == nil {
		rec, err := c.readNames()
		if err != nil {
			return nil, err
		}
		if rec.Pending != nil {
			return nil, ErrNamesUnfinished
		}
	}
	for _, p := range []string{caPath, keyPath} {
		st, e := h.inspect(p)
		if e != nil || st.owner.uid != 0 || !st.mode.IsRegular() || st.mode.Perm()&0o022 != 0 || st.links != 1 {
			return nil, errors.New("unsafe installation configuration file")
		}
	}
	retained, err := c.retainedConfig()
	if err != nil {
		return nil, err
	}
	cfg := retained.Config
	if err := checkIdentity(cfg, s.Answers); err != nil {
		return nil, err
	}
	if !slices.Equal(cfg.AllowedHosts, s.Answers.AllowedHosts) {
		// reconfigure refuses beside an update already begun, so the way that
		// always works comes first.
		want, _ := json.Marshal(s.Answers.AllowedHosts)
		return nil, fmt.Errorf("%s has other allowed_hosts than recorded. Put back \"allowed_hosts\": %s and run the command again. If no update is unfinished, `vernimp-installer reconfigure --adopt` records what is in the file instead", configPath, want)
	}
	if addr, err := netip.ParseAddrPort(cfg.Listen); err != nil || addr.Port() < 1024 {
		return nil, errors.New("invalid installer-recorded readiness listener")
	}
	if cfg.UpdateRepository != "" && !updates.ValidRepository(cfg.UpdateRepository) {
		return nil, errors.New("invalid root-configured update repository")
	}
	for _, p := range []string{path.Join(updates.Directory, updates.Inbox), UpdaterJournal, ReleaseDirectory + "/placeholder"} {
		if err := h.trustedParent(p); err != nil {
			return nil, err
		}
	}
	if err = h.mkdir(UpdateStaging, 0700, rootOwner); err != nil {
		return nil, err
	}
	u := &UpdateHost{cmd: c, state: s, service: own, lock: lock, Config: cfg}
	keep = true
	return u, nil
}

// CheckUpdateLayout gates new work on the data identity and migrates a
// dev:ino record left by a previous updater when it still matches.
//
// The one bypass: when the identity check fails but the root-owned journal
// names an in-flight phase, the error is not returned. The service owns the
// data directory and can unlink the marker, so a lost marker (or a changed
// inode) must not stop the updater from resuming or rolling back an update that
// has already started; stopping there would leave the host between two
// releases. The bypass opens no new work: an idle or unreadable journal (no
// phase) still returns the identity error, so a new update request is refused
// until `vernimp-installer repair --rebind-data` has re-established the
// identity. The updater validates that journal on its own before it acts on any
// phase.
func (h *UpdateHost) CheckUpdateLayout() error {
	next := *h.state
	err := h.cmd.upgradeDataIdentity(&next)
	if err == nil && next.DataIdentity != h.state.DataIdentity {
		err = h.cmd.save(&next)
		if err == nil {
			h.state = &next
		}
	}
	if err == nil {
		return nil
	}
	raw, journalErr := h.ReadJournal()
	var j struct {
		Phase string `json:"phase"`
	}
	if journalErr == nil && json.Unmarshal(raw, &j) == nil && j.Phase != "" {
		return nil
	}
	return err
}

func (c *command) noInterruptedUpdate() error {
	if err := c.requireCombinedService(); err != nil {
		return err
	}
	return c.noUpdatePhase()
}

// noUpdatePhase reads only the root update journal. A tenant installation
// uses it directly: requireCombinedService refuses there by design.
func (c *command) noUpdatePhase() error {
	if _, err := c.host.inspect(UpdaterJournal); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	raw, err := (&UpdateHost{cmd: c}).ReadJournal()
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var j struct {
		Phase string `json:"phase"`
	}
	if json.Unmarshal(raw, &j) != nil || j.Phase != "" {
		return errors.New("an update is unfinished; inspect the root update journal before using the installer")
	}
	return nil
}

func (h *UpdateHost) Close() error     { return h.lock.Close() }
func (h *UpdateHost) Version() string  { return h.state.Version }
func (h *UpdateHost) Instance() string { return h.state.Instance }
func (h *UpdateHost) UID() int         { return h.service.uid }
func (h *UpdateHost) Lab() bool        { return h.state.AllowDirty }
func (h *UpdateHost) GID() int         { return h.service.gid }
func (h *UpdateHost) WriteJournal(b []byte) error {
	return h.cmd.host.write(UpdaterJournal, b, 0600, rootOwner)
}
func (h *UpdateHost) ReadJournal() ([]byte, error) {
	if err := h.cmd.host.trustedParent(UpdaterJournal); err != nil {
		return nil, err
	}
	return h.cmd.host.readTrusted(UpdaterJournal, 32<<10, rootPrivate("unsafe root update journal"))
}
func (h *UpdateHost) WriteTransaction(b []byte) error {
	return h.cmd.host.write(path.Join(updates.Directory, "transaction.json"), b, 0640, owner{0, h.service.gid})
}
func (h *UpdateHost) WriteStatus(b []byte) error {
	return h.cmd.host.write(path.Join(updates.Directory, updates.StatusFile), b, 0640, owner{0, h.service.gid})
}
func (h *UpdateHost) WriteReleaseRotation(rotation *updates.Rotation) error {
	return h.cmd.host.write(updates.RotationPath, jsonFile(rotation), 0o644, rootOwner)
}

// WriteReleaseSignature records the detached signature the updater verified
// for a staged release, for the server to relay to agents.
func (h *UpdateHost) WriteReleaseSignature(version string, proof *updates.Signature) error {
	return h.cmd.recordReleaseSignature(version, proof)
}
func (c *command) installUpdater(b *Bundle, own owner) error {
	if b.Files["vernimp-updater"] == "" {
		return nil
	}
	if err := c.host.mkdir(optDir, 0755, rootOwner); err != nil {
		return err
	}
	if err := c.host.mkdir(updates.Directory, 0750, owner{0, own.gid}); err != nil {
		return err
	}
	if err := c.host.mkdir(path.Join(updates.Directory, updates.Inbox), 0700, own); err != nil {
		return err
	}
	if err := c.installRuntime(own); err != nil {
		return err
	}
	data, err := b.read("vernimp-updater")
	if err != nil {
		return err
	}
	return c.ensureFile(UpdaterExecutable, data, 0755, rootOwner, true)
}

func (h *UpdateHost) AllowBoot(allow bool) error {
	name := path.Join(updates.Directory, "stopped")
	if allow {
		return h.cmd.host.remove(name, false)
	}
	return h.cmd.ensureFile(name, nil, 0640, owner{0, h.service.gid}, false)
}

func (h *UpdateHost) Hold(on bool) error {
	p := path.Join(updates.Directory, updates.HoldFile)
	if !on {
		return h.cmd.host.remove(p, false)
	}
	return h.cmd.ensureFile(p, nil, 0640, owner{0, h.service.gid}, false)
}

func (h *UpdateHost) Control(ctx context.Context, action, unit string) error {
	if !(unit == units[0] || unit == units[1] || unit == units[2] || unit == UpdateBackup || unit == UpdateRestore) || !(action == "start" || action == "stop") {
		return errors.New("invalid update service control")
	}
	if action == "start" && (unit == UpdateBackup || unit == UpdateRestore) {
		// A blocking start is bounded by the host command limit, which a backup
		// or restore may exceed. The helpers go through StartUnit and are
		// followed with UnitStatus under the updater's own limits.
		return errors.New("update helpers are started with StartUnit")
	}
	before, err := h.cmd.host.unit(ctx, unit)
	if err != nil || before.fragment != unitDir+unit {
		return errors.New("could not confirm the managed systemd unit")
	}
	if action == "stop" && before.stopped() || action == "start" && before.active == "active" {
		return nil
	}
	err = h.cmd.host.control(ctx, action, unit)
	after, observe := h.cmd.host.unit(ctx, unit)
	if observe == nil && (action == "stop" && after.stopped() || action == "start" && after.active == "active") {
		return nil
	}
	return errors.New("systemd did not confirm the requested update service state")
}

// UnitStatus reports one of the installer's managed units.
func (h *UpdateHost) UnitStatus(ctx context.Context, unit string) (UnitStatus, error) {
	if !slices.Contains(units, unit) {
		return UnitStatus{}, errors.New("not a managed unit")
	}
	return h.cmd.host.unitStatus(ctx, unit)
}

// StartUnit starts one update helper and returns at once (systemctl start
// --no-block). Nothing else may be started this way.
func (h *UpdateHost) StartUnit(ctx context.Context, unit string) error {
	if unit != UpdateBackup && unit != UpdateRestore {
		return errors.New("only the update helpers are started without waiting")
	}
	return h.cmd.host.startNoBlock(ctx, unit)
}

// ReloadUnits makes systemd read the unit files again (systemctl daemon-reload).
func (h *UpdateHost) ReloadUnits(ctx context.Context) error {
	return h.cmd.host.control(ctx, "daemon-reload", "")
}

func (h *UpdateHost) CheckReady(ctx context.Context, version string, pending bool) (bool, error) {
	ca, err := h.cmd.caCertificate()
	if err != nil {
		return false, err
	}
	return askConsole(h.cmd.host, h.state.Answers, func(a Answers) (bool, error) {
		return checkUpdateHealth(ctx, h.cmd.clk, a, ca, version, h.state.Instance, pending)
	})
}

func (h *UpdateHost) Switch(version, manifest string) error {
	dir := path.Join(releases, version)
	if !versionPattern.MatchString(version) || h.cmd.host.trustedParent(dir+"/"+manifestName) != nil {
		return errors.New("invalid managed release path")
	}
	b, err := h.cmd.host.installedBundle(dir, runtime.GOARCH)
	if err != nil {
		return err
	}
	defer b.Close()
	if b.Version != version || b.Digest() != manifest {
		return errors.New("installed bundle does not match its recorded manifest")
	}
	if err := h.cmd.host.link(current, path.Join("releases", version)); err != nil {
		return err
	}
	// A failed candidate can still have run. Record it before starting
	// it. Switching back must never depend on writing the extra record.
	if version == h.state.Version && manifest == h.state.Manifest {
		return nil
	}
	h.cmd.rememberSwitch(h.state.Version, h.state.Manifest, version, manifest)
	return nil
}

func (h *UpdateHost) CurrentManifest() string { return h.state.Manifest }

// CommitVersion changes only the installer inventory. Stable host units are
// not replaced during a transaction; repair can install newer unit assets.
func (h *UpdateHost) CommitVersion(version, manifest string) error {
	if h.state.Version == version && h.state.Manifest == manifest {
		return nil
	}
	b, err := h.cmd.host.installedBundle(path.Join(releases, version), runtime.GOARCH)
	if err != nil {
		return err
	}
	defer b.Close()
	if b.Version != version || b.Digest() != manifest {
		return errors.New("release metadata changed before commit")
	}
	files := make([]string, 0, len(b.Files))
	for p := range b.Files {
		files = append(files, p)
	}
	slices.Sort(files)
	next := *h.state
	next.Version, next.Manifest, next.Files = version, manifest, files
	if err = h.cmd.save(&next); err != nil {
		return err
	}
	// A resumed transaction may have switched under an earlier updater.
	h.cmd.rememberSwitch(h.state.Version, h.state.Manifest, version, manifest)
	h.state = &next
	return nil
}

// RefreshUpdater publishes the executable for the next root invocation. The
// running process remains the same until this transaction is journalled done.
func (h *UpdateHost) RefreshUpdater() error {
	b, err := h.cmd.host.installedBundle(path.Join(releases, h.state.Version), runtime.GOARCH)
	if err != nil {
		return err
	}
	defer b.Close()
	if b.Version != h.state.Version || b.Digest() != h.state.Manifest {
		return errors.New("installed release does not match updater inventory")
	}
	data, err := b.read("vernimp-updater")
	if err != nil {
		return err
	}
	return h.cmd.ensureFile(UpdaterExecutable, data, 0755, rootOwner, true)
}

func (h *UpdateHost) Prune(version string) error {
	if !versionPattern.MatchString(version) || version == h.state.Version {
		return errors.New("invalid retained release")
	}
	pins, err := h.cmd.releaseHistory()
	if err != nil {
		h.cmd.warnHistory()
		return err
	}
	return h.cmd.retireRelease(version, pins[version])
}
