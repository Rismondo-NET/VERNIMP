package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
)

type tenantProcess func(context.Context, string, []byte, io.Writer) error

const (
	supervisorReady = "ready.json"
	supervisorBusy  = "in-use.json"
	supervisorNext  = "next.json"
	supervisorLock  = "supervisor.lock"
)

type serviceReply struct {
	buf     bytes.Buffer
	invalid bool
}

func (r *serviceReply) Write(p []byte) (int, error) {
	if r.invalid || len(p) > 1024-r.buf.Len() {
		r.invalid = true
		return 0, errTenantChild
	}
	return r.buf.Write(p)
}

func (r *serviceReply) read(previous [32]byte) (tenantExit, error) {
	var v tenantExit
	if r.invalid || json.Unmarshal(r.buf.Bytes(), &v) != nil || v.Confirmed == [32]byte{} || v.Confirmed == previous {
		return tenantExit{}, errTenantChild
	}
	body, err := json.Marshal(v)
	if err != nil || !bytes.Equal(append(body, '\n'), r.buf.Bytes()) {
		return tenantExit{}, errTenantChild
	}
	return v, nil
}

// The state directory is provisioned independently, outside the VM and its
// restore set. It is never created here. Its parent and mount must be protected
// against replacement. A pending stop in the application's slot cannot
// substitute for a clean exit observed by this supervisor.
type serviceAuthority struct {
	path string
	root *os.Root
	lock *instancelock.Lock
	info os.FileInfo
}

func (a serviceAuthority) current(names ...string) bool {
	st, err := os.Lstat(a.path)
	if err != nil || !st.IsDir() || !os.SameFile(st, a.info) || !a.lock.MatchesOffline(filepath.Join(a.path, supervisorLock)) ||
		runtime.GOOS != "windows" && st.Mode().Perm() != 0700 {
		return false
	}
	dir, err := a.root.Open(".")
	if err != nil {
		return false
	}
	files, e := dir.Readdirnames(-1)
	opened, statErr := dir.Stat()
	if errors.Join(e, statErr, dir.Close()) != nil || !os.SameFile(opened, st) {
		return false
	}
	names = append(names, supervisorLock)
	slices.Sort(names)
	slices.Sort(files)
	return slices.Equal(names, files)
}

func (a serviceAuthority) sync() bool {
	// Linux is the only supported host. On Windows only the file protocol
	// is exercised, as Windows cannot sync a directory with File.Sync.
	if runtime.GOOS == "windows" {
		return true
	}
	dir, err := a.root.Open(".")
	if err != nil {
		return false
	}
	return errors.Join(dir.Sync(), dir.Close()) == nil
}

func (a serviceAuthority) read(name string) (app.TenantLaunch, error) {
	var zero app.TenantLaunch
	info, err := a.root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxTenantLaunch ||
		runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		return zero, errTenantChild
	}
	f, err := a.root.Open(name)
	if err != nil {
		return zero, errTenantChild
	}
	st, e := f.Stat()
	l, readErr := readTenantLaunch(f)
	ok := instancelock.OfflineFileMatches(filepath.Join(a.path, name), f)
	if errors.Join(e, readErr, f.Close()) != nil || !ok || !os.SameFile(info, st) {
		return zero, errTenantChild
	}
	return l, nil
}

func (a serviceAuthority) matches(name string, want app.TenantLaunch) bool {
	got, err := a.read(name)
	return err == nil && got == want
}

// No child starts until the claim is durable. A failed operation leaves the
// installation stopped, even if a partially published replacement exists.
func (a serviceAuthority) claim(want app.TenantLaunch) bool {
	return a.current(supervisorReady) && a.matches(supervisorReady, want) &&
		a.root.Rename(supervisorReady, supervisorBusy) == nil && a.sync() &&
		a.current(supervisorBusy) && a.matches(supervisorBusy, want)
}

func (a serviceAuthority) advance(old app.TenantLaunch, digest [32]byte) bool {
	if digest == [32]byte{} || digest == old.Previous || !a.current(supervisorBusy) || !a.matches(supervisorBusy, old) {
		return false
	}
	next := old
	next.First = ""
	next.Previous = digest
	if !a.stage(next) ||
		!a.current(supervisorBusy, supervisorNext) || !a.matches(supervisorNext, next) || !a.matches(supervisorBusy, old) {
		return false
	}
	return a.root.Rename(supervisorNext, supervisorReady) == nil && a.sync() &&
		a.retireClaim(old, next)
}

func (a serviceAuthority) retireClaim(old, next app.TenantLaunch) bool {
	want := old
	want.First, want.Previous = "", next.Previous
	return want == next && next.Previous != [32]byte{} && next.Previous != old.Previous &&
		a.current(supervisorBusy, supervisorReady) && a.matches(supervisorReady, next) && a.matches(supervisorBusy, old) &&
		a.root.Remove(supervisorBusy) == nil && a.sync() && a.current(supervisorReady) && a.matches(supervisorReady, next)
}

// Finalization only retires a claim after the successor was published.
// Never infer that exit from next, the runtime journal or a local database.
// This offline operation cannot publish a launch or run a child.
func finalizeTenantStop(ctx context.Context, config, dir string) error {
	if runtime.GOOS != "linux" || ctx == nil {
		return errTenantChild
	}
	scope, cancel := clock.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	return withAuthority(scope, config, dir, func(a serviceAuthority) error {
		if !a.current(supervisorBusy, supervisorReady) {
			return errTenantChild
		}
		old, err := a.read(supervisorBusy)
		if err != nil || old.Version != version {
			return errTenantChild
		}
		next, err := a.read(supervisorReady)
		if err != nil {
			return errTenantChild
		}
		cfg, err := loadTenantConfig(config, app.TenantFinalizeKey)
		if err != nil || !a.validStorage(config, cfg, old) || old.CheckPublishedStop(scope, cfg, clock.Real(), next) != nil ||
			!a.sync() || scope.Err() != nil || !a.retireClaim(old, next) {
			return errTenantChild
		}
		return nil
	})
}

func (a serviceAuthority) stage(next app.TenantLaunch) bool {
	f, err := a.root.OpenFile(supervisorNext, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return false
	}
	return errors.Join(json.NewEncoder(f).Encode(next), f.Sync(), f.Close()) == nil && a.sync() && a.matches(supervisorNext, next)
}

func withAuthority(ctx context.Context, config, dir string, visit func(serviceAuthority) error) (err error) {
	if ctx == nil || ctx.Err() != nil || visit == nil || !filepath.IsAbs(config) || filepath.Clean(config) != config ||
		!filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return errTenantChild
	}
	info, e := os.Lstat(dir)
	if e != nil || !info.IsDir() || runtime.GOOS != "windows" && info.Mode().Perm() != 0700 {
		return errTenantChild
	}
	root, e := os.OpenRoot(dir)
	if e != nil {
		return errTenantChild
	}
	defer func() {
		if root.Close() != nil {
			err = errTenantChild
		}
	}()
	// Only use a pre-provisioned directory. Validate the existing lock file
	// before acquiring it, including hard links and parent components.
	lockPath := filepath.Join(dir, supervisorLock)
	st, e := root.Lstat(supervisorLock)
	if e != nil || !st.Mode().IsRegular() || st.Size() != 0 || runtime.GOOS != "windows" && st.Mode().Perm() != 0600 {
		return errTenantChild
	}
	f, e := root.Open(supervisorLock)
	if e != nil {
		return errTenantChild
	}
	valid := instancelock.OfflineFileMatches(lockPath, f)
	if f.Close() != nil || !valid {
		return errTenantChild
	}
	lock, e := instancelock.AcquireOffline(lockPath, nil)
	if e != nil {
		return errTenantChild
	}
	defer func() {
		if lock.Release() != nil {
			err = errTenantChild
		}
	}()
	now, e := root.Lstat(supervisorLock)
	if e != nil || !os.SameFile(st, now) || ctx.Err() != nil {
		return errTenantChild
	}
	return visit(serviceAuthority{dir, root, lock, info})
}

func superviseTenants(ctx context.Context, config, dir string, run tenantProcess) error {
	if run == nil {
		return errTenantChild
	}
	return withAuthority(ctx, config, dir, func(a serviceAuthority) error {
		return a.serve(ctx, config, run)
	})
}

// Hold the same lock as serve for the full check. Return no token or
// reusable grant. A subsequent start must repeat the check under its lock.
func checkTenantStart(ctx context.Context, config, dir string) error {
	if runtime.GOOS != "linux" || ctx == nil {
		return errTenantChild
	}
	scope, cancel := clock.WithTimeout(ctx, tenantVerifyLimit)
	defer cancel()
	return withAuthority(scope, config, dir, func(a serviceAuthority) error {
		if a.interrupted() {
			return a.checkInterrupted(scope, config, app.TenantCheckKey)
		}
		_, _, err := a.preflight(scope, config, app.TenantCheckKey)
		return err
	})
}

func (a serviceAuthority) preflight(ctx context.Context, config, key string) (app.TenantLaunch, app.Config, error) {
	if ctx.Err() != nil || !a.current(supervisorReady) {
		return app.TenantLaunch{}, app.Config{}, errTenantChild
	}
	l, err := a.read(supervisorReady)
	if err != nil {
		return app.TenantLaunch{}, app.Config{}, errTenantChild
	}
	cfg, err := loadTenantConfig(config, key)
	if err != nil || !a.validStorage(config, cfg, l) {
		return app.TenantLaunch{}, app.Config{}, errTenantChild
	}
	if err := l.CheckLaunch(ctx, cfg, clock.Real(), version); err != nil {
		return app.TenantLaunch{}, app.Config{}, childFault(err)
	}
	if !a.current(supervisorReady) || !a.matches(supervisorReady, l) || !a.validStorage(config, cfg, l) || ctx.Err() != nil {
		return app.TenantLaunch{}, app.Config{}, errTenantChild
	}
	return l, cfg, nil
}

func (a serviceAuthority) serve(ctx context.Context, config string, run tenantProcess) error {
	for {
		if a.interrupted() {
			if err := a.recoverRun(ctx, config, app.TenantServiceKey, supervisorLog()); err != nil {
				return err
			}
		}
		l, cfg, err := a.preflight(ctx, config, app.TenantServiceKey)
		if err != nil {
			return err
		}
		reload, err := a.generation(ctx, config, cfg, l, run)
		if err != nil || !reload || ctx.Err() != nil {
			return err
		}
	}
}

func (a serviceAuthority) generation(ctx context.Context, config string, cfg app.Config, l app.TenantLaunch, run tenantProcess) (bool, error) {
	body, e := json.Marshal(l)
	if e != nil || ctx.Err() != nil || !a.claim(l) {
		return false, errTenantChild
	}
	var response serviceReply
	if run(ctx, config, append(body, '\n'), &response) != nil {
		return false, errTenantChild
	}
	exit, e := response.read(l.Previous)
	if e != nil || !exit.Reload && ctx.Err() == nil {
		return false, errTenantChild
	}
	verify, cancel := clock.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	e = l.CheckStop(verify, cfg, clock.Real(), exit.Confirmed)
	cancel()
	if e != nil || !a.validStorage(config, cfg, l) || !a.advance(l, exit.Confirmed) {
		return false, errTenantChild
	}
	return exit.Reload, nil
}
