package splitrecovery

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

var errFirstStart = errors.New("offline first start unconfirmed; inspect the original slot without retrying or starting")

func firstStartEntry() exclusiveEvidence {
	return exclusiveEvidence{"migration.first-start", ".migration.first-start.pending", "offline combined to split first start expectation v2"}
}

func firstStartSpent() exclusiveEvidence {
	return exclusiveEvidence{"migration.first-start.spent", ".migration.first-start.spent.pending", "offline combined to split first start consumption v2"}
}

// FirstStart binds plan digest D and the proposed A and C, not proof of commit.
type FirstStart struct {
	Plan           string
	Platform, Cell audit.Head
}

type firstStartEnvelope struct {
	Format, WitnessFormat          string
	KeyVersion                     uint32
	DirectorySHA256, WitnessSHA256 [sha256.Size]byte
	Binding                        [32]byte
	First                          FirstStart
}

func firstStartBody(dir string, version uint32, w FlipWitness, first FirstStart, binding [32]byte) ([]byte, error) {
	p, c := w.Ref.Prepared, first.Cell
	if binding == [32]byte{} || !w.valid() || first.Plan != w.Ref.Digest || !validActivationHead(w, first.Platform) ||
		!validHead(c) || c.Seq-1 != w.FlipHead.Seq || c.Hash == first.Platform.Hash || c.Hash == w.FlipHead.Hash ||
		c.Hash == p.PlatformHead.Hash || c.Hash == p.CombinedHead.Hash || c.Hash == p.Intent.ChainHead.Hash || c.Hash == w.Ref.Plan.H0.Hash {
		return nil, errFirstStart
	}
	// Reject direct aliases with paths committed by the witness.
	e, spent := firstStartEntry(), firstStartSpent()
	pathHash := func(name string) [32]byte { return sha256.Sum256([]byte(filepath.Join(dir, name))) }
	digest := sha256.Sum256([]byte(dir))
	if !w.Ref.validWith(digest, pathHash(e.name), pathHash(e.pending), pathHash(spent.name), pathHash(spent.pending)) {
		return nil, errFirstStart
	}
	canonical, err := json.Marshal(w)
	if err != nil || len(canonical) > maxEvidenceSize {
		return nil, errFirstStart
	}
	return json.Marshal(firstStartEnvelope{
		Format: "offline-split-first-start-v2", WitnessFormat: flipFormat, KeyVersion: version,
		DirectorySHA256: digest, WitnessSHA256: sha256.Sum256(canonical), Binding: binding, First: first,
	})
}

func firstStartFailure(ctx context.Context) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	return errFirstStart
}

// WriteFirstStart records the supervisor's expectation before commit, after
// checking the writer predecessor and CheckProposedHeads. Hold offline locks,
// authenticate w independently and pin a private empty rollback-protected dir
// separate from restart, attempt and coordinator. Supply a nonzero binding
// over the selected runtime paths and enrollment. Even on error publication
// may have occurred: keep locked for inspection, never retry or replace.
func WriteFirstStart(ctx context.Context, dir string, installation *vault.Vault, w FlipWitness, first FirstStart, binding [32]byte) error {
	if ctx == nil || ctx.Err() != nil {
		return firstStartFailure(ctx)
	}
	root, err := openEvidenceRoot(dir, installation)
	if err != nil {
		return firstStartFailure(ctx)
	}
	defer root.Close()
	e := firstStartEntry()
	body, err := firstStartBody(dir, installation.CurrentVersion(), w, first, binding)
	beforeLink := func() bool { return restartSlot(root, dir, e.pending) }
	if err != nil || !restartSlot(root, dir, "") || e.publishGuarded(ctx, root, installation, body, beforeLink) != nil ||
		!matchesFirstStart(root, installation, e, body) || !restartSlot(root, dir, e.name) {
		return firstStartFailure(ctx)
	}
	return ctx.Err()
}

// ReadFirstStart returns only an unspent expectation matching the independently
// supplied runtime binding. It does not reserve the slot or establish
// freshness, commit or permission to start.
func ReadFirstStart(ctx context.Context, dir string, installation *vault.Vault, w FlipWitness, binding [32]byte) (FirstStart, error) {
	if ctx == nil || ctx.Err() != nil {
		return FirstStart{}, firstStartFailure(ctx)
	}
	root, err := openEvidenceRoot(dir, installation)
	if err != nil {
		return FirstStart{}, firstStartFailure(ctx)
	}
	defer root.Close()
	e := firstStartEntry()
	if !restartSlot(root, dir, e.name) {
		return FirstStart{}, firstStartFailure(ctx)
	}
	body, _, err := e.read(root, e.name, installation)
	var env firstStartEnvelope
	if err != nil || json.Unmarshal(body, &env) != nil {
		return FirstStart{}, firstStartFailure(ctx)
	}
	want, err := firstStartBody(dir, installation.CurrentVersion(), w, env.First, binding)
	if err != nil || !hmac.Equal(body, want) || !restartSlot(root, dir, e.name) || ctx.Err() != nil {
		return FirstStart{}, firstStartFailure(ctx)
	}
	return env.First, nil
}

func matchesFirstStart(root *os.Root, v *vault.Vault, e exclusiveEvidence, want []byte) bool {
	body, _, err := e.read(root, e.name, v)
	return err == nil && hmac.Equal(body, want)
}

// During and after consumption only the expectation and one marker may exist.
func firstStartPair(root *os.Root, dir, marker string) bool {
	d, err := root.Open(".")
	if err != nil {
		return false
	}
	pinned, statErr := d.Stat()
	names, readErr := d.Readdirnames(3)
	if d.Close() != nil || statErr != nil || readErr != nil && readErr != io.EOF || len(names) != 2 {
		return false
	}
	if names[0] == marker {
		names[0], names[1] = names[1], names[0]
	}
	current, err := os.Lstat(dir)
	return names[0] == firstStartEntry().name && names[1] == marker && err == nil &&
		current.IsDir() && privateEvidenceEntry(current) && os.SameFile(pinned, current)
}

// ConsumeFirstStart reopens and spends the exact expectation before one start
// attempt. Independently verify current paths, rollback protection and both
// databases under continuous locks first. Any error blocks start; inspect the
// original slot. Never retry, including after an unsuccessful service start.
func ConsumeFirstStart(ctx context.Context, dir string, installation *vault.Vault, w FlipWitness, first FirstStart, binding [32]byte) error {
	if ctx == nil || ctx.Err() != nil {
		return firstStartFailure(ctx)
	}
	root, err := openEvidenceRoot(dir, installation)
	if err != nil {
		return firstStartFailure(ctx)
	}
	defer root.Close()
	e, spent := firstStartEntry(), firstStartSpent()
	body, err := firstStartBody(dir, installation.CurrentVersion(), w, first, binding)
	if err != nil || !restartSlot(root, dir, e.name) || !matchesFirstStart(root, installation, e, body) {
		return firstStartFailure(ctx)
	}
	// Same canonical body, distinct Vault purpose. Never accept a pending or
	// malformed marker as success, and never treat it as an unused slot.
	pair := func(marker string) bool {
		return matchesFirstStart(root, installation, e, body) && firstStartPair(root, dir, marker)
	}
	if spent.publishGuarded(ctx, root, installation, body, func() bool { return pair(spent.pending) }) != nil ||
		!matchesFirstStart(root, installation, spent, body) || !pair(spent.name) {
		return firstStartFailure(ctx)
	}
	return ctx.Err()
}
