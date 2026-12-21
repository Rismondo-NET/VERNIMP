package splitrecovery

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

var errRuntimeSlot = errors.New("runtime stop unconfirmed; keep stopped and inspect the original slot without retrying")

// RuntimeSlot holds an enrollment ID and stop digests. The supervisor must pin
// a private installation-specific directory outside all rollback domains, protect it
// against replacement and truncation, and hold the lifecycle locks. A valid
// prefix by itself cannot reveal that someone rolled back the entire store.
// Any error can follow publication. Never retry, remove or replace evidence.
type RuntimeSlot struct {
	Dir, Installation string
	Key               *vault.Vault
	enrollment        [32]byte
}

// Sequence zero enrolls. Odd sequences publish a fresh digest. Each positive
// even sequence consumes the preceding digest. Previous covers the entire
// predecessor including its raw MAC, even when the stop digest is repeated.
type runtimeRecord struct {
	Sequence                            int
	KeyVersion                          uint32
	DirectorySHA256, InstallationSHA256 [32]byte
	Enrollment                          [32]byte
	Previous, Stop                      [32]byte
}

func runtimeEntry(seq int) exclusiveEvidence {
	return exclusiveEvidence{
		name:    fmt.Sprintf("runtime.%020d", seq),
		pending: ".runtime.pending",
		purpose: "runtime stop history v2",
	}
}

type runtimeHistory struct {
	enrollment [32]byte
	count      int
	last       runtimeRecord
	priorStop  [32]byte
	sum        [32]byte
	seen       map[[32]byte]bool
}

func (h runtimeHistory) pending() bool { return h.count > 0 && h.count%2 == 0 }

func (s RuntimeSlot) record(h runtimeHistory, stop [32]byte) runtimeRecord {
	return runtimeRecord{
		Sequence: h.count, KeyVersion: s.Key.CurrentVersion(),
		DirectorySHA256:    sha256.Sum256([]byte(s.Dir)),
		InstallationSHA256: sha256.Sum256([]byte(s.Installation)),
		Enrollment:         h.enrollment,
		Previous:           h.sum, Stop: stop,
	}
}

// Check exact names, including case, and the identity of the pinned root.
// Only a writer may count its own claim and its freshly authenticated stage.
func (s RuntimeSlot) prefix(root *os.Root, owner os.FileInfo, staged bool) int {
	d, err := root.Open(".")
	if err != nil {
		return -1
	}
	pinned, statErr := d.Stat()
	names, readErr := d.Readdirnames(-1)
	if d.Close() != nil || statErr != nil || readErr != nil || !decisionClaim(root, owner) {
		return -1
	}
	current, err := os.Lstat(s.Dir)
	if err != nil || !current.IsDir() || !privateEvidenceEntry(current) || !os.SameFile(pinned, current) {
		return -1
	}
	slices.Sort(names)
	if owner != nil {
		if len(names) == 0 || names[0] != decisionPending {
			return -1
		}
		names = names[1:]
	}
	if staged {
		if len(names) == 0 || names[0] != runtimeEntry(0).pending {
			return -1
		}
		names = names[1:]
	}
	for i, name := range names {
		if name != runtimeEntry(i).name {
			return -1
		}
	}
	return len(names)
}

func (s RuntimeSlot) history(ctx context.Context, root *os.Root, owner os.FileInfo, staged bool) (runtimeHistory, error) {
	n := s.prefix(root, owner, staged)
	if n < 0 || n == 0 && s.enrollment != [32]byte{} || ctx.Err() != nil {
		return runtimeHistory{}, errRuntimeSlot
	}
	h := runtimeHistory{enrollment: s.enrollment, seen: make(map[[32]byte]bool)}
	for i := range n {
		e := runtimeEntry(i)
		body, sum, err := e.read(root, e.name, s.Key)
		var r runtimeRecord
		if err != nil || json.Unmarshal(body, &r) != nil || ctx.Err() != nil {
			return runtimeHistory{}, errRuntimeSlot
		}
		// Only an unbound reader may learn the ID from the authenticated
		// origin. The canonical comparison enforces it on every record.
		if i == 0 && h.enrollment == [32]byte{} {
			if r.Enrollment == [32]byte{} {
				return runtimeHistory{}, errRuntimeSlot
			}
			h.enrollment = r.Enrollment
		}
		want, err := json.Marshal(s.record(h, r.Stop))
		if err != nil || !bytes.Equal(body, want) {
			return runtimeHistory{}, errRuntimeSlot
		}
		if i%2 == 0 {
			if r.Stop != h.last.Stop {
				return runtimeHistory{}, errRuntimeSlot
			}
		} else {
			if r.Stop == [32]byte{} || h.seen[r.Stop] {
				return runtimeHistory{}, errRuntimeSlot
			}
			h.seen[r.Stop] = true
		}
		h.priorStop = h.last.Stop
		h.count, h.last, h.sum = i+1, r, sum
	}
	if s.prefix(root, owner, staged) != n || ctx.Err() != nil {
		return runtimeHistory{}, errRuntimeSlot
	}
	return h, nil
}

func (s RuntimeSlot) open(ctx context.Context) (*os.Root, error) {
	if ctx == nil || !instanceID.MatchString(s.Installation) {
		return nil, errRuntimeSlot
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	root, err := openEvidenceRoot(s.Dir, s.Key)
	if err != nil {
		return nil, errRuntimeSlot
	}
	return root, nil
}

// Enroll is explicit one-time provisioning in an existing empty directory.
// Never invoke it automatically on a missing mount or a failed read.
func (s RuntimeSlot) Enroll(ctx context.Context) error {
	return s.appendRecord(ctx, [32]byte{}, func(h runtimeHistory) bool { return h.count == 0 })
}

func (s RuntimeSlot) readHistory(ctx context.Context) (runtimeHistory, error) {
	root, err := s.open(ctx)
	if err != nil {
		return runtimeHistory{}, err
	}
	h, err := s.history(ctx, root, nil, false)
	if root.Close() != nil || err != nil || h.count == 0 || ctx.Err() != nil {
		return runtimeHistory{}, errRuntimeSlot
	}
	return h, nil
}

// Enrollment returns the authenticated origin after checking the entire
// history, including any pending or consumed stop. It grants no start.
func (s RuntimeSlot) Enrollment(ctx context.Context) ([32]byte, error) {
	h, err := s.readHistory(ctx)
	return h.enrollment, err
}

// Bind pins the authenticated enrollment in a copy. Every subsequent
// operation on that copy rechecks the ID, including Bind itself.
func (s RuntimeSlot) Bind(ctx context.Context) (RuntimeSlot, error) {
	id, err := s.Enrollment(ctx)
	if err != nil {
		return RuntimeSlot{}, err
	}
	s.enrollment = id
	return s, nil
}

// Publish requires the independently pinned last consumed stop, zero only
// immediately after enrollment.
func (s RuntimeSlot) Publish(ctx context.Context, previous, next [32]byte) error {
	return s.appendRecord(ctx, next, func(h runtimeHistory) bool {
		return h.ready(previous) && next != [32]byte{} && !h.seen[next]
	})
}

func (h runtimeHistory) ready(previous [32]byte) bool {
	return h.count > 0 && !h.pending() && h.last.Stop == previous
}

// CheckPrevious detects a missing mount or a stale runtime before drain.
// It reserves nothing. Publish checks the predecessor again under its claim.
func (s RuntimeSlot) CheckPrevious(ctx context.Context, previous [32]byte) error {
	h, err := s.readHistory(ctx)
	if err != nil {
		return err
	}
	if !h.ready(previous) {
		return errRuntimeSlot
	}
	return nil
}

// CheckWritable tests a bound slot before first start or drain. Acquiring
// and releasing the normal exclusive claim exercises the same syncs as
// publication without adding a record. It cannot reserve future writes.
func (s RuntimeSlot) CheckWritable(ctx context.Context, previous [32]byte) (result error) {
	if s.enrollment == [32]byte{} {
		return errRuntimeSlot
	}
	root, err := s.open(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if root.Close() != nil {
			result = errRuntimeSlot
		}
	}()
	before, err := s.history(ctx, root, nil, false)
	if err != nil || !before.ready(previous) {
		return errRuntimeSlot
	}
	owner, err := claimDecision(root)
	if err != nil {
		return errRuntimeSlot
	}
	held, err := s.history(ctx, root, owner, false)
	// No record was staged. Release only our claim, even on cancellation.
	if !releaseDecision(root, owner) || err != nil || held.count != before.count || held.sum != before.sum {
		return errRuntimeSlot
	}
	after, err := s.history(ctx, root, nil, false)
	if err != nil || after.count != before.count || after.sum != before.sum {
		return errRuntimeSlot
	}
	return ctx.Err()
}

// Pending reads the sole unspent digest. This observation grants no start.
func (s RuntimeSlot) Pending(ctx context.Context) ([32]byte, error) {
	h, err := s.readHistory(ctx)
	if err != nil {
		return [32]byte{}, err
	}
	if !h.pending() {
		return [32]byte{}, errRuntimeSlot
	}
	return h.last.Stop, nil
}

// CheckPendingAfter binds an independently confirmed stop to the immediately
// preceding consumption (or enrollment for the first stop). It never spends it.
func (s RuntimeSlot) CheckPendingAfter(ctx context.Context, previous, stop [32]byte) error {
	if s.enrollment == [32]byte{} || stop == [32]byte{} || stop == previous {
		return errRuntimeSlot
	}
	h, err := s.readHistory(ctx)
	if err != nil || !h.pending() || h.priorStop != previous || h.last.Stop != stop {
		return errRuntimeSlot
	}
	return nil
}

// Consume must succeed once before starting the runtime with the matching
// independently verified local stop object.
func (s RuntimeSlot) Consume(ctx context.Context, expected [32]byte) error {
	return s.appendRecord(ctx, expected, func(h runtimeHistory) bool {
		return h.pending() && h.last.Stop == expected
	})
}

func (s RuntimeSlot) appendRecord(ctx context.Context, stop [32]byte, allowed func(runtimeHistory) bool) (result error) {
	root, err := s.open(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if root.Close() != nil {
			result = errRuntimeSlot
		}
	}()
	h, err := s.history(ctx, root, nil, false)
	if err != nil || !allowed(h) {
		return errRuntimeSlot
	}
	// Only explicit enrollment permits an empty history.
	if h.count == 0 {
		if _, err := rand.Read(h.enrollment[:]); err != nil || h.enrollment == [32]byte{} {
			return errRuntimeSlot
		}
	}
	want := s.record(h, stop)
	body, err := json.Marshal(want)
	if err != nil || ctx.Err() != nil {
		return errRuntimeSlot
	}
	owner, err := claimDecision(root)
	if err != nil {
		return errRuntimeSlot
	}
	// A delayed contender can acquire the claim after a winner released it.
	// Recheck under the claim and again immediately before the exclusive link.
	unchanged := func(staged bool) bool {
		current, err := s.history(ctx, root, owner, staged)
		return err == nil && current.count == h.count && current.sum == h.sum
	}
	if !unchanged(false) {
		releaseDecision(root, owner)
		return errRuntimeSlot
	}
	e := runtimeEntry(h.count)
	beforeLink := func() bool {
		if !unchanged(true) {
			return false
		}
		got, _, err := e.read(root, e.pending, s.Key)
		return err == nil && bytes.Equal(got, body) && ctx.Err() == nil
	}
	if e.publishGuarded(ctx, root, s.Key, body, beforeLink) != nil {
		return errRuntimeSlot
	}
	// Keep the claim on ambiguous publication or failed fresh readback.
	after, err := s.history(ctx, root, owner, false)
	if err != nil || after.count != h.count+1 || after.last != want || !releaseDecision(root, owner) {
		return errRuntimeSlot
	}
	return ctx.Err()
}
