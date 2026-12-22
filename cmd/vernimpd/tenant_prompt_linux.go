package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"golang.org/x/sys/unix"
)

func runTenantSetup(ctx context.Context, args []string) error {
	s, err := parseTenantSetup(args)
	if err != nil || !operatorStorage(s.root) {
		return errSetupPreflight
	}
	scope, cancel := clock.WithTimeout(ctx, 12*time.Minute)
	defer cancel()
	phase := errSetupPreflight
	err = withAuthority(scope, s.config, filepath.Join(s.root, "authority"), func(a serviceAuthority) error {
		return s.prepare(scope, a, promptTenantTTY, &phase)
	})
	if err != nil {
		return phase
	}
	return nil
}

func (s tenantSetup) prepare(ctx context.Context, a serviceAuthority, ask tenantPrompt, phase *error) error {
	cfg, err := loadTenantConfig(s.config, app.TenantPrepareKey)
	if err != nil || s.config == tenantConfigPath && s.root != tenantMount ||
		!a.current() || !s.vacant() || !operatorStorage(s.root) || !checkTenantScratch() {
		return errTenantChild
	}
	installed := func() bool {
		if !s.installed {
			return true
		}
		var child, root unix.Stat_t
		return cfg.KEKFile == app.TenantPrepareKey && installedRelease(version) &&
			operatorStorage(tenantCopyMount) && separateTenantVolume(tenantCopyMount, cfg.Database) &&
			separateTenantVolume(tenantCopyMount, tenantMount) && unix.Lstat(s.cold, &child) == nil &&
			unix.Stat(tenantCopyMount, &root) == nil && child.Dev == root.Dev && child.Mode&unix.S_IFMT == unix.S_IFDIR &&
			child.Mode&07777 == 0700 && child.Uid == uint32(os.Geteuid())
	}
	unchanged := func() bool {
		now, e := loadTenantConfig(s.config, app.TenantPrepareKey)
		return e == nil && reflect.DeepEqual(now, cfg) && a.current() && operatorStorage(s.root) && installed() &&
			separateTenantVolume(s.root, cfg.Database) && separateTenantVolume(s.root, s.cold) && a.validStorage(s.config, cfg, s.launch(""))
	}
	if !unchanged() {
		return errTenantChild
	}
	message, choice := "Isolated rehearsal only.\nType REHEARSE to use this test installation: ", "REHEARSE"
	if s.installed {
		message, choice = "Converting the installed service.\nType OPERATE to confirm exclusive access, independent start records and a verified pre-conversion backup: ", "OPERATE"
	}
	ready, err := ask(ctx, message, false)
	if err != nil || !bytes.Equal(ready, []byte(choice)) {
		return errTenantChild
	}
	username, err := ask(ctx, "Local administrator username: ", false)
	if err != nil || !utf8.Valid(username) || bytes.IndexFunc(username, unicode.IsControl) >= 0 {
		return errTenantChild
	}
	name, err := ask(ctx, "First tenant name: ", false)
	if err != nil || !utf8.Valid(name) || !splitrecovery.ValidPlanTarget(string(name), version) {
		return errTenantChild
	}
	pw, err := ask.checkedPassword(ctx, "Signing in records an audit event and saves a cold copy before conversion.\nAdministrator password: ")
	defer pw.Zero()
	if err != nil || !unchanged() || !s.vacant() || !checkTenantScratch() {
		return errTenantChild
	}
	*phase = errSetupLogin
	id, admin, token, err := app.PrepareTenantSource(ctx, cfg, clock.Real(), s.cold, string(username), pw)
	defer token.Zero()
	if err != nil {
		return errTenantChild
	}
	*phase = errSetupReview
	ack, err := ask(ctx, "Sign-in and cold copy complete. Verify both files independently. Type CHECKED to request a two-minute conversion plan: ", false)
	if err != nil || !bytes.Equal(ack, []byte("CHECKED")) || !unchanged() {
		return errTenantChild
	}
	launch := s.launch(id)
	scope, cancel := clock.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	deadline, ok := scope.Deadline()
	if !ok {
		return errTenantChild
	}
	c := app.LocalConversion{Admin: admin, Name: string(name), Source: "127.0.0.1", Cold: s.cold, Deadline: deadline}
	return a.convertTenantLocal(scope, s.config, launch, c, string(token.Reveal()), func(p splitrecovery.Plan) (vault.Secret, error) {
		password, e := ask.confirm(scope, launch, c, p)
		if e != nil || !unchanged() {
			password.Zero()
			return vault.Secret{}, errTenantChild
		}
		*phase = errSetupUnknown
		return password, nil
	})
}

// Open the controlling terminal independently of the service's stdin and
// logs. Flush pasted input before each prompt, never echo a password and
// restore the original settings on every ordinary exit, including SIGINT.
func promptTenantTTY(ctx context.Context, message string, hidden bool) (reply []byte, err error) {
	ctx, stop := signal.NotifyContext(ctx, unix.SIGQUIT, unix.SIGTSTP)
	defer stop()
	if ctx.Err() != nil {
		return nil, errTenantChild
	}
	fd, e := unix.Open("/dev/tty", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOCTTY|unix.O_NONBLOCK, 0)
	if e != nil {
		return nil, errTenantChild
	}
	defer unix.Close(fd)
	group, e := unix.IoctlGetInt(fd, unix.TIOCGPGRP)
	if e != nil || group != unix.Getpgrp() {
		return nil, errTenantChild
	}
	saved, e := unix.IoctlGetTermios(fd, unix.TCGETS)
	if e != nil || saved.Lflag&unix.ICANON == 0 {
		return nil, errTenantChild
	}
	mode := *saved
	if hidden {
		mode.Lflag &^= unix.ECHO | unix.ECHONL
	}
	if unix.IoctlSetTermios(fd, unix.TCSETSF, &mode) != nil {
		return nil, errTenantChild
	}
	defer func() {
		if unix.IoctlSetTermios(fd, unix.TCSETSF, saved) != nil {
			clear(reply)
			reply, err = nil, errTenantChild
		}
		if hidden {
			_, _ = unix.Write(fd, []byte("\n"))
		}
	}()
	if n, e := unix.Write(fd, []byte(message)); e != nil || n != len(message) {
		return nil, errTenantChild
	}
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	var buf [1026]byte
	defer clear(buf[:])
	for ctx.Err() == nil {
		n, e := unix.Poll(poll, 100)
		if e == unix.EINTR || e == nil && n == 0 {
			continue
		}
		if e != nil || n != 1 || poll[0].Revents != unix.POLLIN {
			return nil, errTenantChild
		}
		n, e = unix.Read(fd, buf[:])
		if e != nil || n <= 1 || n > 1025 || buf[n-1] != '\n' || ctx.Err() != nil {
			return nil, errTenantChild
		}
		return append([]byte(nil), buf[:n-1]...), nil
	}
	return nil, errTenantChild
}

// External history requires a different filesystem. For an explicitly
// marked local install the ordinary directory separation checks still apply.
func separateTenantVolume(root, database string) bool {
	var data, volume unix.Stat_t
	if unix.Stat(database, &data) != nil || unix.Stat(root, &volume) != nil || data.Dev == volume.Dev && data.Ino == volume.Ino {
		return false
	}
	if root == tenantMount || root == tenantCopyMount {
		local, ok := tenantLocalStorage()
		return ok && (local || data.Dev != volume.Dev)
	}
	return data.Dev != volume.Dev
}

func (a serviceAuthority) validStorage(config string, cfg app.Config, l app.TenantLaunch) bool {
	if config != tenantConfigPath {
		return true
	}
	// A missing database closes only its tenant. Its directory still names the volume.
	database := cfg.Database
	if _, err := os.Lstat(database); errors.Is(err, os.ErrNotExist) {
		database = filepath.Dir(database)
	}
	if !installedTenantLayout(l, a.path) || !operatorStorage(tenantMount) || !separateTenantVolume(tenantMount, database) {
		return false
	}
	var volume unix.Stat_t
	if unix.Stat(tenantMount, &volume) != nil {
		return false
	}
	var data unix.Stat_t
	if unix.Stat(database, &data) != nil {
		return false
	}
	for _, path := range []string{l.Attempt, filepath.Join(l.Attempt, "backup")} {
		var child unix.Stat_t
		if unix.Lstat(path, &child) != nil || child.Mode&unix.S_IFMT != unix.S_IFDIR || child.Mode&07777 != 0700 ||
			child.Dev != data.Dev || child.Uid != uint32(os.Geteuid()) {
			return false
		}
	}
	for _, path := range []string{a.path, l.State, l.Records, l.External, filepath.Join(tenantMount, "first")} {
		var child unix.Stat_t
		if unix.Lstat(path, &child) != nil || child.Mode&unix.S_IFMT != unix.S_IFDIR || child.Mode&0777 != 0700 ||
			child.Dev != volume.Dev || child.Uid != uint32(os.Geteuid()) {
			return false
		}
	}
	return true
}

// Mount provenance and rollback protection are operator responsibilities.
func operatorStorage(root string) bool {
	real, err := filepath.EvalSymlinks(root)
	if err != nil || real != root || !filepath.IsAbs(root) || strings.ContainsRune(root, 0) || os.Geteuid() == 0 {
		return false
	}
	local := false
	if root == tenantMount || root == tenantCopyMount {
		var ok bool
		local, ok = tenantLocalStorage()
		if !ok {
			return false
		}
	}
	var parent, volume unix.Stat_t
	return unix.Stat(filepath.Dir(root), &parent) == nil && unix.Stat(root, &volume) == nil &&
		volume.Mode&unix.S_IFMT == unix.S_IFDIR && (local && parent.Dev == volume.Dev && parent.Uid == 0 && parent.Mode&0022 == 0 || !local && parent.Dev != volume.Dev) && volume.Uid == 0 && volume.Mode&0022 == 0
}
