package updater

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/installer"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

// installerAPI is the part of the host that the installer owns. The installer
// package satisfies it with *installer.UpdateHost; tests use a recording fake.
type installerAPI interface {
	Version() string
	Instance() string
	UID() int
	Lab() bool
	CurrentManifest() string
	CheckUpdateLayout() error
	ReadJournal() ([]byte, error)
	WriteJournal([]byte) error
	WriteTransaction([]byte) error
	WriteStatus([]byte) error
	AllowBoot(bool) error
	Hold(bool) error
	Control(ctx context.Context, action, unit string) error
	CheckReady(ctx context.Context, version string, pending bool) (bool, error)
	Switch(version, manifest string) error
	CommitVersion(version, manifest string) error
	RefreshUpdater() error
	Prune(version string) error
}

// UnitStatus is what the updater needs to know about one systemd unit to tell
// "the helper is still running" from "the helper failed" from "systemd did not
// run it at all" (a condition that does not hold starts nothing and exits 0).
type UnitStatus = installer.UnitStatus

// unitSystem is the systemd access that the installer's host adapter has to
// provide. The updater starts no process itself (internal/archtest allows
// os/exec in one installer file only), so these are installer methods:
//
//	UnitStatus   systemctl show --property=LoadState,ActiveState,Result,FragmentPath,ConditionResult,InvocationID,ExecMainStatus -- unit
//	StartUnit    systemctl start --no-block -- unit   (the unit must be one of the managed ones)
//	ReloadUnits  systemctl daemon-reload
//
// All three are non-blocking, so the installer's 60 s limit on a systemctl call
// no longer decides how long a backup or restore may take.
type unitSystem interface {
	UnitStatus(ctx context.Context, unit string) (UnitStatus, error)
	StartUnit(ctx context.Context, unit string) error
	ReloadUnits(ctx context.Context) error
}

// ErrNoUnitControl is returned when the installer in this build does not offer
// the unit status, non-blocking start and reload that the updater needs. The
// updater then refuses to run rather than fall back to waiting on the exit of
// a blocking `systemctl start`.
var ErrNoUnitControl = errors.New("the installer host adapter lacks unit status, non-blocking start and reload; the updater cannot prove helper results without them")

// paths are the fixed locations of one installation. Tests substitute a
// temporary tree; the production values are constants of the installer and of
// the updates package.
type paths struct {
	runtime  string // tmpfs directory of the service account: token in, helper result out
	units    string // /etc/systemd/system
	releases string // /opt/vernimp/releases
	current  string // /opt/vernimp/current
	staging  string // /opt/vernimp/.update-staging
	update   string // /etc/vernimp/update
}

func defaultPaths() paths {
	return paths{
		runtime:  updates.Runtime,
		units:    "/etc/systemd/system",
		releases: installer.ReleaseDirectory,
		current:  filepath.Dir(installer.ReleaseDirectory) + "/current",
		staging:  installer.UpdateStaging,
		update:   updates.Directory,
	}
}

// Timing is how long each step may take before the update fails (or, in the
// undo and abort chains, before Recovery required). The defaults are sized for
// an unprivileged LXC container on slow storage and a database of production
// size; the lab run measures the real durations (docs/RUNBOOK.md). A slow but
// healthy step must not turn into an outage that needs an operator.
type Timing struct {
	// Drain: from the hold to "no admission, no lease, no pass" (a running job
	// reaches a step boundary and a notification send finishes).
	Drain time.Duration
	// Backup: the offline helper that stops at nothing short of a verified,
	// authenticated archive (VACUUM INTO, encrypt, verify).
	Backup time.Duration
	// Restore: the offline helper that authenticates the archive, restores it
	// beside the live files and publishes it.
	Restore time.Duration
	// Ready: the candidate's start, migrations and TLS readiness.
	Ready time.Duration
	// RollbackReady: the previous release's cold start after a rollback or an
	// abort. Longer than Ready: nothing may be given up there.
	RollbackReady time.Duration
	// Grace: how long a started helper unit may take to begin before it counts as
	// "systemd did not run it".
	Grace time.Duration
	// Poll: the interval of unit status and readiness polls.
	Poll time.Duration
}

// DefaultTiming holds the defaults. Each is a bound for a step that normally
// takes seconds, on a host where one step may take minutes.
func DefaultTiming() Timing {
	return Timing{
		Drain:         10 * time.Minute,
		Backup:        30 * time.Minute,
		Restore:       30 * time.Minute,
		Ready:         5 * time.Minute,
		RollbackReady: 10 * time.Minute,
		Grace:         30 * time.Second,
		Poll:          time.Second,
	}
}

// timingFile is /etc/vernimp/update/timing.json: root-owned, optional, strict.
// Only the five waits an operator may need to change are there.
type timingFile struct {
	DrainSeconds         *int `json:"drainSeconds"`
	BackupSeconds        *int `json:"backupSeconds"`
	RestoreSeconds       *int `json:"restoreSeconds"`
	ReadySeconds         *int `json:"readySeconds"`
	RollbackReadySeconds *int `json:"rollbackReadySeconds"`
}

const timingName = "timing.json"

// timingOpened runs between the open of the timing file and its check. Only a
// test assigns it.
var timingOpened = func(string) {}

// loadTiming reads the optional timing file. A missing file means the defaults;
// a file that is not root-owned, is writable by others, has an unknown field or
// is out of range is an error, not a silent default.
func loadTiming(dir string) (Timing, error) {
	t := DefaultTiming()
	name := filepath.Join(dir, timingName)
	file, err := os.OpenFile(name, os.O_RDONLY|openNoFollow, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return t, nil
	}
	if err != nil {
		return t, errors.New("unsafe update timing file")
	}
	defer file.Close()
	timingOpened(name)
	// What is checked is the opened file, so what is checked is what is read.
	st, err := file.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o022 != 0 || st.Size() > 4096 || !ownedByRoot(st) {
		return t, errors.New("unsafe update timing file")
	}
	raw, err := io.ReadAll(io.LimitReader(file, 4096))
	if err != nil {
		return t, err
	}
	var f timingFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return t, errors.New("invalid update timing file")
	}
	for _, v := range []struct {
		name     string
		value    *int
		into     *time.Duration
		min, max time.Duration
	}{
		{"drainSeconds", f.DrainSeconds, &t.Drain, 30 * time.Second, 2 * time.Hour},
		{"backupSeconds", f.BackupSeconds, &t.Backup, time.Minute, 6 * time.Hour},
		{"restoreSeconds", f.RestoreSeconds, &t.Restore, time.Minute, 6 * time.Hour},
		{"readySeconds", f.ReadySeconds, &t.Ready, 30 * time.Second, 2 * time.Hour},
		{"rollbackReadySeconds", f.RollbackReadySeconds, &t.RollbackReady, 30 * time.Second, 2 * time.Hour},
	} {
		if v.value == nil {
			continue
		}
		d := time.Duration(*v.value) * time.Second
		if d < v.min || d > v.max {
			return t, fmt.Errorf("update timing %s is outside %d to %d seconds", v.name, int(v.min.Seconds()), int(v.max.Seconds()))
		}
		*v.into = d
	}
	if t.RollbackReady < t.Ready {
		return t, errors.New("rollbackReadySeconds must not be shorter than readySeconds")
	}
	return t, nil
}
