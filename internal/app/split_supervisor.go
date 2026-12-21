package app

import (
	"context"
	"path/filepath"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// The supervisor supplies trusted paths and excludes replacement and restore.
// Reject nested directories here. A path comparison cannot prove that the
// supervisor's storage is outside the installation's rollback domain.
func (cfg splitRestartPaths) separateSlot(slot string) bool {
	return separateSplitDirectory(slot, cfg.Attempt, cfg.State, filepath.Dir(cfg.Original), filepath.Dir(cfg.KeyFile))
}

func separateSplitDirectory(slot string, roots ...string) bool {
	if !filepath.IsAbs(slot) || filepath.Clean(slot) != slot {
		return false
	}
	dir, err := filepath.EvalSymlinks(slot)
	if err != nil {
		return false
	}
	for _, path := range roots {
		root, err := filepath.EvalSymlinks(path)
		if err != nil || !filepath.IsAbs(root) {
			return false
		}
		if !strings.EqualFold(filepath.VolumeName(root), filepath.VolumeName(dir)) {
			continue
		}
		down, err := filepath.Rel(root, dir)
		up, backErr := filepath.Rel(dir, root)
		if err != nil || backErr != nil || filepath.IsLocal(down) || filepath.IsLocal(up) {
			return false
		}
	}
	return true
}

func (cfg splitRestartPaths) firstWitness(ctx context.Context, slot string, key *vault.Vault) (splitrecovery.FlipWitness, error) {
	if ctx == nil || ctx.Err() != nil || !cfg.separateSlot(slot) {
		return splitrecovery.FlipWitness{}, tenancy.ErrUnavailable
	}
	ref, err := splitrecovery.ReadRestartRef(ctx, filepath.Join(cfg.State, "restart"), key, cfg.Installation)
	if err != nil {
		return splitrecovery.FlipWitness{}, tenancy.ErrUnavailable
	}
	return splitrecovery.ReadFlipWitness(ctx, cfg.Attempt, key, ref)
}

// Only the supervisor waiting on the original writer may acknowledge the
// proposal. Any error leaves the evidence in place for offline inspection.
func (s splitRuntimeStore) retainFirstStart(ctx context.Context, slot string, first splitStartExpectation) error {
	cfg := s.Origin
	if cfg.checkProposal(ctx, first) != nil || !s.writableFirst(ctx, slot) {
		return tenancy.ErrUnavailable
	}
	key, err := vault.Load(cfg.KeyFile, 1)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	defer key.Zero()
	w, err := cfg.firstWitness(ctx, slot, key)
	if err != nil || splitrecovery.WriteFirstStart(ctx, slot, key, w, first, s.binding()) != nil {
		return tenancy.ErrUnavailable
	}
	request, err := s.readFirstStart(ctx, slot)
	if err != nil || request.expected != first || cfg.checkProposal(ctx, first) != nil {
		return tenancy.ErrUnavailable
	}
	return ctx.Err()
}

// Reconstruct from the supervisor's independent slot without accepting
// expected heads from either database. This is not permission to serve.
func (s splitRuntimeStore) readFirstStart(ctx context.Context, slot string) (*splitStartRequest, error) {
	cfg := s.Origin
	if ctx == nil || ctx.Err() != nil || !filepath.IsAbs(cfg.KeyFile) || filepath.Clean(cfg.KeyFile) != cfg.KeyFile || !s.readyForFirst(ctx, slot) {
		return nil, tenancy.ErrUnavailable
	}
	key, err := vault.Load(cfg.KeyFile, 1)
	if err != nil {
		return nil, tenancy.ErrUnavailable
	}
	defer key.Zero()
	w, err := cfg.firstWitness(ctx, slot, key)
	if err != nil {
		return nil, tenancy.ErrUnavailable
	}
	first, err := splitrecovery.ReadFirstStart(ctx, slot, key, w, s.binding())
	if err != nil || ctx.Err() != nil {
		return nil, tenancy.ErrUnavailable
	}
	return &splitStartRequest{paths: cfg, storage: s, slot: slot, expected: first}, nil
}
