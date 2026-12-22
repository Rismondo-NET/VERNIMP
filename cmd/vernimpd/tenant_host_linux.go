package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Start only this running executable. No PATH lookup, loader overrides,
// inherited credentials, terminal or command supplied by the caller.
func startTenantWriter(ctx context.Context, config string, header writerHeader) (io.WriteCloser, io.ReadCloser, func() error, error) {
	frame, err := header.frame()
	if err != nil || ctx == nil || ctx.Err() != nil || !filepath.IsAbs(config) || filepath.Clean(config) != config {
		return nil, nil, nil, errTenantChild
	}
	if _, ok := ctx.Deadline(); !ok {
		return nil, nil, nil, errTenantChild
	}
	cmd := exec.CommandContext(ctx, "/proc/self/exe", "tenant-writer", "-config", config)
	cmd.Env = []string{}
	cmd.Dir = "/"
	input, err := cmd.StdinPipe()
	if err != nil {
		return nil, nil, nil, errTenantChild
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		_ = input.Close()
		return nil, nil, nil, errTenantChild
	}
	if cmd.Start() != nil {
		_ = input.Close()
		_ = output.Close()
		return nil, nil, nil, errTenantChild
	}
	if n, e := input.Write(frame); e != nil || n != len(frame) || ctx.Err() != nil {
		_ = input.Close()
		_ = output.Close()
		_ = cmd.Wait()
		return nil, nil, nil, errTenantChild
	}
	return input, output, cmd.Wait, nil
}

// The writer runs with an empty environment. Its temporary directory on
// Linux is /tmp even when the controller has a custom TMPDIR.
func checkTenantScratch() bool {
	parent := os.TempDir()
	return tenantScratchReady(parent) && (parent == "/tmp" || tenantScratchReady("/tmp"))
}

// The offline caller owns the trusted launch data and the interactive
// confirmation. Keep the deadline in force through writer exit.
func (a serviceAuthority) convertTenantLocal(ctx context.Context, config string, launch app.TenantLaunch, conversion app.LocalConversion, token string,
	confirm func(splitrecovery.Plan) (vault.Secret, error)) error {
	if ctx == nil || ctx.Err() != nil || !filepath.IsAbs(config) || filepath.Clean(config) != config || launch.Version != version || confirm == nil || !a.current() {
		return errTenantChild
	}
	cfg, err := loadTenantConfig(config, app.TenantPrepareKey)
	if err != nil || !a.validStorage(config, cfg, launch) {
		return errTenantChild
	}
	opt := options(nil)
	remaining := conversion.Deadline.Sub(opt.Clock.Now())
	if remaining <= 0 {
		return fmt.Errorf("%w: %w", errTenantChild, app.ErrNotAdmitted)
	}
	scope, cancel := clock.WithTimeout(ctx, remaining)
	defer cancel()
	staged := func() bool {
		return launch.Enrollment != [32]byte{} && a.current(supervisorNext) && a.matches(supervisorNext, launch) &&
			a.validStorage(config, cfg, launch)
	}
	retain := func(bound app.TenantLaunch) error {
		want := launch
		want.Enrollment = bound.Enrollment
		if bound != want || bound.Enrollment == [32]byte{} || launch.Enrollment != [32]byte{} ||
			scope.Err() != nil || !a.current() || !a.stage(bound) {
			return errTenantChild
		}
		launch = bound
		if !staged() {
			return errTenantChild
		}
		return nil
	}
	start := func(run context.Context, attempt string) (io.WriteCloser, io.ReadCloser, func() error, error) {
		if !staged() {
			return nil, nil, nil, errTenantChild
		}
		return startTenantWriter(run, config, writerHeader{Launch: launch, Database: cfg.Database, KeyFile: cfg.KEKFile, AttemptID: attempt})
	}
	checkedConfirm := func(plan splitrecovery.Plan) (vault.Secret, error) {
		password, e := confirm(plan)
		if e != nil || scope.Err() != nil || !checkTenantScratch() {
			password.Zero()
			return vault.Secret{}, errTenantChild
		}
		return password, nil
	}
	if err := launch.ProvisionAndConvert(scope, cfg, opt, conversion, token, checkedConfirm, start, retain); err != nil {
		// Only a proven pre-admission refusal may leave the
		// combined installation to be restored. Everything else is unknown.
		if errors.Is(err, app.ErrNotAdmitted) {
			return fmt.Errorf("%w: %w", errTenantChild, app.ErrNotAdmitted)
		}
		return errTenantChild
	}
	if !staged() || launch.CheckFirst(scope, cfg, opt.Clock) != nil || scope.Err() != nil || !staged() ||
		a.root.Rename(supervisorNext, supervisorReady) != nil || !a.sync() || !a.current(supervisorReady) || !a.matches(supervisorReady, launch) {
		return errTenantChild
	}
	return nil
}
