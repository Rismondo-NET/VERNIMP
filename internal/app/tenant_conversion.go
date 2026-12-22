package app

import (
	"context"
	"io"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// TenantWriter starts one isolated process using trusted local paths. On
// success the supervisor owns both pipes and the wait function. On failure
// the launcher must have already reaped any process it started.
type TenantWriter func(ctx context.Context, attemptID string) (io.WriteCloser, io.ReadCloser, func() error, error)

type LocalConversion struct {
	directory                 bool
	Admin, Name, Source, Cold string
	UsedLocal                 bool
	Deadline                  time.Time
}

// Convert requires an offline administrator confirmation. The caller transfers
// ownership of the confirmation secret. Success leaves the service stopped.
// Any uncertain result needs inspection with the installation still offline.
func (l TenantLaunch) Convert(ctx context.Context, cfg Config, opt Options, c LocalConversion, token string,
	confirm func(splitrecovery.Plan) (vault.Secret, error), start TenantWriter) error {
	return l.convert(ctx, cfg, opt, c, token, confirm, start, nil)
}

// ProvisionAndConvert pins a fresh enrollment before admission commits.
// Retain must durably stage the launch without enabling startup. An error
// may leave the enrollment and staged record on disk. Never reuse either.
func (l TenantLaunch) ProvisionAndConvert(ctx context.Context, cfg Config, opt Options, c LocalConversion, token string,
	confirm func(splitrecovery.Plan) (vault.Secret, error), start TenantWriter, retain func(TenantLaunch) error) error {
	if retain == nil || l.Enrollment != [32]byte{} {
		return notAdmitted()
	}
	return l.convert(ctx, cfg, opt, c, token, confirm, start, retain)
}

func (l TenantLaunch) convert(ctx context.Context, cfg Config, opt Options, c LocalConversion, token string,
	confirm func(splitrecovery.Plan) (vault.Secret, error), start TenantWriter, retain func(TenantLaunch) error) error {
	if ctx == nil || ctx.Err() != nil || start == nil || confirm == nil || token == "" || opt.Clock == nil || opt.Split || opt.initial != nil || opt.ManagedUpdates ||
		cfg.KEKVersion > 1 || l.Version == "" || l.Version != opt.Version || l.First == "" || l.Previous != [32]byte{} {
		if retain != nil {
			return notAdmitted()
		}
		return tenancy.ErrUnavailable
	}
	r := splitLocalReview{database: cfg.Database, keyFile: cfg.KEKFile, installation: l.Installation, version: l.Version,
		admin: c.Admin, name: c.Name, directory: c.directory, usedLocal: c.UsedLocal, anchors: cfg.IssuingCAAnchors, clock: opt.Clock}
	s := l.storage(cfg)
	var first splitFlipPath
	var records, external splitFlipPath
	var provision func() error
	if retain != nil {
		if !records.pinDir(l.Records) || !external.pinDir(l.External) || !s.Origin.separateSlot(l.Records) ||
			!s.Origin.separateSlot(l.External) || !separateSplitDirectory(l.Records, l.External) ||
			!separateSplitDirectory(l.First, l.Records, l.External) {
			return notAdmitted()
		}
	}
	ready := func() bool {
		if !first.empty() || !s.Origin.separateSlot(l.First) || !separateSplitDirectory(c.Cold, l.External, l.First, l.Records) {
			return false
		}
		if retain != nil && l.Enrollment == [32]byte{} {
			return records.empty() && external.empty()
		}
		return s.readyForFirst(ctx, l.First)
	}
	if !first.pinDir(l.First) || !ready() || !separateSplitDirectory(c.Cold, l.Attempt, l.State) {
		if retain != nil {
			return notAdmitted()
		}
		return tenancy.ErrUnavailable
	}
	paths := splitPreparationPaths{cold: c.Cold, attempt: l.Attempt, state: l.State}
	if retain != nil {
		provision = func() error {
			if l.Enrollment != [32]byte{} || !ready() {
				return tenancy.ErrUnavailable
			}
			slot, dir, err := s.locations(ctx)
			if err != nil {
				return tenancy.ErrUnavailable
			}
			defer slot.Key.Zero()
			if dir.Close() != nil || !ready() || slot.Enroll(ctx) != nil {
				return tenancy.ErrUnavailable
			}
			l.Enrollment, err = slot.Enrollment(ctx)
			s = l.storage(cfg)
			if err != nil || l.Enrollment == [32]byte{} || !ready() || !s.writableFirst(ctx, l.First) ||
				retain(l) != nil || !ready() {
				return tenancy.ErrUnavailable
			}
			return nil
		}
	}
	return r.prepareLocal(ctx, token, c.Source, c.Deadline, paths, func(plan splitrecovery.Plan) (vault.Secret, error) {
		password, err := confirm(plan)
		if err != nil || !ready() || retain == nil && !s.writableFirst(ctx, l.First) {
			password.Zero()
			return vault.Secret{}, tenancy.ErrUnavailable
		}
		return password, nil
	}, provision, func(o splitPreparedObservation, anchor *splitAnchorPin) error {
		if !ready() || !o.guard.current() || anchor.seq != o.prepared.CombinedHead.Seq || anchor.hash != o.prepared.CombinedHead.Hash {
			return errFlipUnknown
		}
		run := func(scope context.Context, work splitFlipWork, propose splitProposal) (*splitReceipt, error) {
			input, output, wait, err := start(scope, work.Prepared.Intent.AttemptID)
			if err != nil {
				return nil, errFlipUnknown
			}
			if input == nil || output == nil || wait == nil {
				if input != nil {
					_ = input.Close()
				}
				if output != nil {
					_ = output.Close()
				}
				if wait != nil {
					_ = wait()
				}
				return nil, errFlipUnknown
			}
			return exchangeFlip(scope, work, propose, input, output, wait)
		}
		return o.superviseMigration(ctx, anchor, run, func(expectation splitStartExpectation) error {
			if !ready() {
				return errFlipUnknown
			}
			return s.retainFirstStart(ctx, l.First, expectation)
		})
	})
}

// WriteConversion runs in the isolated writer. The supervisor provides the
// local installation and attempt binding separately from the work proposal.
func (l TenantLaunch) WriteConversion(ctx context.Context, cfg Config, clk clock.Clock, version, attemptID string, input io.Reader, output io.Writer) error {
	if ctx == nil || ctx.Err() != nil || clk == nil || version == "" || l.Version != version || l.First == "" || l.Previous != [32]byte{} ||
		cfg.KEKVersion > 1 || input == nil || output == nil || attemptID == "" || !l.storage(cfg).readyForFirst(ctx, l.First) {
		return errFlipUnknown
	}
	ring, err := vault.Load(cfg.KEKFile, 1)
	if err != nil {
		return errFlipUnknown
	}
	defer ring.Zero()
	ref, err := approval.ReadSplitHandoff(ctx, ring, l.Installation, attemptID, l.Attempt)
	if err != nil {
		return errFlipUnknown
	}
	a := splitBackupAttempt{path: cfg.Database, dir: l.Attempt, ref: ref.IntentRef, keys: &keystore.Keystore{Vault: ring, Clock: clk}}
	return a.serveFlip(ctx, ref, input, output)
}
