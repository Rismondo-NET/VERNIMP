package app

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

func TestSplitReloadClosedSize(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "synthetic.db")
	splitCheck(t, os.WriteFile(path, []byte{1}, 0600))
	splitCheck(t, os.WriteFile(path+".audit-anchor", []byte{2}, 0600))
	for _, size := range []int64{64 << 20, 64<<20 + 1} {
		splitCheck(t, os.Truncate(path, size))
		var pin reloadCell
		splitCheck(t, pin.capture(path))
		if !pin.matches(path) {
			t.Fatal("closed cell refused at size boundary")
		}
		// Only free space bounds a copy; a hash streams any size.
		if _, err := splitClosedHash(path, pin.file); err != nil {
			t.Fatal("closed database above 64 MiB refused")
		}
	}
}

// Use a deliberately invalid handoff with an independent, mismatched cell
// head. It must not reach a new runtime or publish a newer external anchor.
func TestSplitReloadAnchorRefusal(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, opt := splitSite(t, 1)
	root, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	cell := root.splitCells[0]
	event := audit.Event{Actor: "test", Action: "test.reload", ObjectType: "tenant", ObjectID: string(cell.ID)}
	splitCheck(t, cell.Audit.Append(ctx, event))
	splitCheck(t, cell.writeAnchor(ctx))
	before, err := os.ReadFile(cell.anchorPath())
	splitCheck(t, err)
	head, err := cell.Audit.Head(ctx)
	splitCheck(t, err)
	splitCheck(t, cell.Audit.Append(ctx, event))
	platform, err := root.Audit.Head(ctx)
	splitCheck(t, err)
	head.Hash = platform.Hash
	root.initialPair = &splitStartPair{expected: splitStartExpectation{Cell: head, Platform: platform},
		tenant: string(cell.ID), version: opt.Version, activationHash: platform.Hash}
	if next, err := root.reloadMigrated(ctx, opt); next != nil || !errors.Is(err, tenancy.ErrUnavailable) || root.initialPair != nil {
		t.Fatal("wrong refusal boundary")
	}
	after, err := os.ReadFile(cell.anchorPath())
	splitCheck(t, err)
	if !bytes.Equal(before, after) {
		t.Fatal("failed handoff promoted an unverified cell head")
	}
}
