package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/logging"
)

// Verification reads every database completely, so its bound follows from the
// largest installation, not from the usual one.
const tenantVerifyLimit = 30 * time.Minute

// childFault keeps the reason of a refusal for the journal, on one line.
func childFault(reason any) error { return fmt.Errorf("%w: %v", errTenantChild, reason) }

// interrupted reports whether a run ended without its confirmed stop. The
// claim is durable before a child starts and retired only after a clean exit.
func (a serviceAuthority) interrupted() bool {
	return a.current(supervisorBusy) || a.current(supervisorBusy, supervisorNext) || a.current(supervisorBusy, supervisorReady)
}

// recoverRun turns the claim of an interrupted run into the next launch. It
// decides nothing from the claim alone: the application verifies the start
// history, every database and its audit head first. Every step can be
// repeated after another interruption, and an error leaves the claim in place.
func (a serviceAuthority) recoverRun(ctx context.Context, config, key string, log *slog.Logger) error {
	scope, cancel := clock.WithTimeout(ctx, tenantVerifyLimit)
	defer cancel()
	old, err := a.read(supervisorBusy)
	if err != nil || old.Version != version {
		return childFault("the claim of the interrupted run is not valid for this version")
	}
	cfg, err := loadTenantConfig(config, key)
	if err != nil || !a.validStorage(config, cfg, old) {
		return errTenantChild
	}
	if a.current(supervisorBusy, supervisorReady) {
		// The stop was published. Only the old claim is left.
		next, err := a.read(supervisorReady)
		if err != nil {
			return errTenantChild
		}
		if err := old.CheckSuccessor(scope, cfg, clock.Real(), next); err != nil {
			return childFault(err)
		}
		if !a.sync() || scope.Err() != nil || !a.retireClaim(old, next) {
			return errTenantChild
		}
		return nil
	}
	if a.current(supervisorBusy, supervisorNext) {
		// Never published, and possibly incomplete. It is written again.
		if a.root.Remove(supervisorNext) != nil || !a.sync() {
			return errTenantChild
		}
	}
	guard := func() bool {
		return scope.Err() == nil && a.current(supervisorBusy) && a.matches(supervisorBusy, old) && a.validStorage(config, cfg, old)
	}
	if !guard() {
		return errTenantChild
	}
	log.Warn("the last run did not stop cleanly; verifying every database before the start")
	result, err := old.RecoverCrash(scope, cfg, clock.Real(), guard)
	if err != nil {
		return childFault(err)
	}
	if !guard() {
		return errTenantChild
	}
	for id, reason := range result.Closed {
		log.Error("a tenant stays closed", "tenant", id, "reason", reason)
	}
	if result.Unspent {
		if a.root.Rename(supervisorBusy, supervisorReady) != nil || !a.sync() || !a.current(supervisorReady) || !a.matches(supervisorReady, old) {
			return errTenantChild
		}
		return nil
	}
	if !a.advance(old, result.Stop) {
		return errTenantChild
	}
	log.Info("the databases of the interrupted run are verified")
	return nil
}

// checkInterrupted is the part of recoverRun that reads only the authority.
// The start repeats it and verifies the databases under the same lock.
func (a serviceAuthority) checkInterrupted(ctx context.Context, config, key string) error {
	old, err := a.read(supervisorBusy)
	if err != nil || old.Version != version || ctx.Err() != nil {
		return errTenantChild
	}
	cfg, err := loadTenantConfig(config, key)
	if err != nil || !a.validStorage(config, cfg, old) || !old.ValidFor(cfg, version) || !a.interrupted() {
		return errTenantChild
	}
	return nil
}

func supervisorLog() *slog.Logger { return logging.New(os.Stderr, slog.LevelInfo) }
