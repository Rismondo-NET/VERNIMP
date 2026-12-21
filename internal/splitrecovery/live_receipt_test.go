package splitrecovery

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func liveFixture(t *testing.T, dir string, key *vault.Vault, binding, previous [32]byte) *LiveReceipt {
	t.Helper()
	r, err := NewLiveReceipt(dir, key, binding, previous)
	if err != nil {
		t.Fatal("failed to open private receipt slot")
	}
	return r
}

func checkLiveFailed(t *testing.T, r *LiveReceipt) {
	t.Helper()
	ctx := t.Context()
	if data, err := r.Read(ctx); data != nil || err == nil || r.Invalidate() || r.Publish(ctx, []byte(`{"n":1}`)) == nil {
		t.Fatal("failed receipt handle was reusable")
	}
}

func TestLiveReceiptCycles(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dir, key := intentDir(t), intentVault(t, 3)
	binding := [32]byte{1}
	other := filepath.Join(dir, "stop-unrelated.json")
	if os.WriteFile(other, []byte("preserve"), 0600) != nil {
		t.Fatal("fixture")
	}
	for _, previous := range [][32]byte{{}, {2}} {
		r := liveFixture(t, dir, key, binding, previous)
		for i := range 2 {
			payload := []byte(`{"n":1}`)
			if err := r.Publish(ctx, payload); err != nil {
				t.Fatalf("publish %d: %v", i, err)
			}
			read, err := r.Read(ctx)
			if err != nil || !bytes.Equal(read, payload) {
				t.Fatal("own read failed")
			}
			clear(read)
			if i == 1 {
				r = liveFixture(t, dir, key, binding, previous)
				read, err = r.Read(ctx)
				if err != nil || !bytes.Equal(read, payload) {
					t.Fatal("cold read failed")
				}
			}
			if !r.Invalidate() {
				t.Fatal("receipt did not invalidate")
			}
			if _, err := os.Lstat(filepath.Join(dir, r.state.name)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("receipt not removed")
			}
		}
		if r.Invalidate() {
			t.Fatal("spent twice")
		}
		checkLiveFailed(t, r)
	}
	if b, err := os.ReadFile(other); err != nil || string(b) != "preserve" {
		t.Fatal("unrelated file modified")
	}
}

func TestLiveReceiptBinding(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dir, key := intentDir(t), intentVault(t, 3)
	b, p := [32]byte{1}, [32]byte{2}
	r := liveFixture(t, dir, key, b, p)
	if err := r.Publish(ctx, []byte(`{"n":1}`)); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, r.state.name)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("record missing")
	}
	checkLiveFailed(t, liveFixture(t, dir, key, p, p))
	checkLiveFailed(t, liveFixture(t, dir, intentVault(t, 3), b, p))
	for _, other := range []*LiveReceipt{liveFixture(t, intentDir(t), key, b, p), liveFixture(t, dir, key, b, b)} {
		if os.WriteFile(filepath.Join(other.state.dir, other.state.name), raw, 0600) != nil {
			t.Fatal("fixture")
		}
		checkLiveFailed(t, other)
	}
	contender := liveFixture(t, dir, key, b, p)
	if contender.Publish(ctx, []byte(`{"n":2}`)) == nil {
		t.Fatal("overwritten")
	}
	checkLiveFailed(t, contender)
	if !r.Invalidate() {
		t.Fatal("competing operation changed original")
	}
}

func TestLiveReceiptRefusals(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	for _, mode := range []string{"bytes", "replacement", "missing", "directory", "pending", "link", "key", "cancel", "valid replacement"} {
		t.Run(mode, func(t *testing.T) {
			dir, key := intentDir(t), intentVault(t, 3)
			b, p := [32]byte{1}, [32]byte{2}
			r := liveFixture(t, dir, key, b, p)
			clone := *r
			data := []byte(`{"n":1}`)
			if r.Publish(ctx, data) != nil {
				t.Fatal("publish")
			}
			path := filepath.Join(dir, r.state.name)
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal("fixture")
			}
			altered := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal("fixture mutation")
				}
			}
			switch mode {
			case "bytes":
				raw[len(raw)-1] ^= 1
				altered(os.WriteFile(path, raw, 0600))
				checkLiveFailed(t, liveFixture(t, dir, key, b, p))
			case "replacement":
				altered(os.Rename(path, path+".old"))
				altered(os.WriteFile(path, raw, 0600))
			case "missing":
				altered(os.Remove(path))
			case "directory":
				altered(os.Rename(dir, dir+".old"))
				altered(os.Mkdir(dir, 0700))
				altered(os.WriteFile(path, raw, 0600))
			case "pending":
				altered(os.WriteFile(filepath.Join(dir, r.state.pending), raw, 0600))
				if next, err := NewLiveReceipt(dir, key, b, p); err == nil || next != nil {
					t.Fatal("pending accepted")
				}
			case "link":
				altered(os.Link(path, path+".link"))
				checkLiveFailed(t, liveFixture(t, dir, key, b, p))
			case "key":
				key.Zero()
			case "cancel":
				scope, cancel := context.WithCancel(ctx)
				cancel()
				if got, err := r.Read(scope); err == nil || got != nil {
					t.Fatal("cancelled read")
				}
			case "valid replacement":
				next := liveFixture(t, dir, key, b, p)
				if _, err := next.Read(ctx); err != nil || !next.Invalidate() || next.Publish(ctx, data) != nil {
					t.Fatal("second publication")
				}
				raw, err = os.ReadFile(path)
				altered(err)
			}
			if r.Invalidate() {
				t.Fatal("unowned removal")
			}
			if mode == "pending" {
				altered(os.Remove(filepath.Join(dir, r.state.pending)))
			}
			checkLiveFailed(t, &clone)
			if mode != "missing" {
				got, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(got, raw) {
					t.Fatal("untrusted data changed")
				}
			}
		})
	}
}

func TestLiveReceiptInput(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dir, key := intentDir(t), intentVault(t, 1)
	b, p := [32]byte{1}, [32]byte{}
	if r, err := NewLiveReceipt(dir, key, p, p); err == nil || r != nil {
		t.Fatal("empty binding")
	}
	if r, err := NewLiveReceipt(dir, nil, b, p); err == nil || r != nil {
		t.Fatal("nil key")
	}
	checkLiveFailed(t, nil)
	checkLiveFailed(t, &LiveReceipt{})
	max := append([]byte(`{"a":"`), bytes.Repeat([]byte("x"), livePayloadLimit-8)...)
	max = append(max, '"', '}')
	for _, data := range [][]byte{nil, []byte("null"), []byte("{}{}"), []byte("[]"), []byte(`{"n":}`), []byte(`{"n": 2}`), append(bytes.Clone(max), ' ')} {
		r := liveFixture(t, dir, key, b, p)
		if r.Publish(ctx, data) == nil {
			t.Fatal("invalid input")
		}
		checkLiveFailed(t, r)
	}
	scope, cancel := context.WithCancel(ctx)
	cancel()
	r := liveFixture(t, dir, key, b, p)
	if r.Publish(scope, []byte("{}")) == nil {
		t.Fatal("cancelled publication")
	}
	checkLiveFailed(t, r)
	r = liveFixture(t, dir, key, b, p)
	if len(max) != livePayloadLimit || r.Publish(ctx, max) != nil || !r.Invalidate() {
		t.Fatal("maximum payload rejected")
	}
}

func TestLiveReceiptInterrupted(t *testing.T) {
	t.Parallel()
	for _, boundary := range []string{"staged", "linked"} {
		t.Run(boundary, func(t *testing.T) {
			dir, key := intentDir(t), intentVault(t, 3)
			b, p := [32]byte{1}, [32]byte{}
			r := liveFixture(t, dir, key, b, p)
			name := r.state.pending
			if boundary == "linked" {
				name = r.state.name
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			at := reservationCancel{ctx, cancel, filepath.Join(dir, name)}
			if r.Publish(at, []byte(`{"n":1}`)) == nil || ctx.Err() != context.Canceled {
				t.Fatal("missed cancellation")
			}
			checkLiveFailed(t, r)
			if _, err := os.Lstat(filepath.Join(dir, r.state.pending)); err != nil {
				t.Fatal("pending evidence removed")
			}
			_, err := os.Lstat(filepath.Join(dir, r.state.name))
			if boundary == "linked" && err != nil || boundary == "staged" && !errors.Is(err, os.ErrNotExist) {
				t.Fatal("unexpected publication")
			}
			if fresh, e := NewLiveReceipt(dir, key, b, p); e == nil || fresh != nil {
				t.Fatal("interrupted publication accepted")
			}
		})
	}
}

func TestLiveReceiptPins(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dir, key := intentDir(t), intentVault(t, 1)
	b, p := [32]byte{1}, [32]byte{}
	r := liveFixture(t, dir, key, b, p)
	if os.Rename(dir, dir+".old") != nil || os.Mkdir(dir, 0700) != nil {
		t.Fatal("directory fixture")
	}
	if r.Publish(ctx, []byte("{}")) == nil {
		t.Fatal("published into replacement directory")
	}
	checkLiveFailed(t, r)
	checkIntentFiles(t, dir)
	r = liveFixture(t, dir, key, b, p)
	if r.CheckEmpty(ctx) != nil || r.Publish(ctx, []byte("{}")) != nil {
		t.Fatal("publish")
	}
	blocked := liveFixture(t, dir, key, b, p)
	if blocked.CheckEmpty(ctx) == nil {
		t.Fatal("writer accepted occupied slot")
	}
	cold := liveFixture(t, dir, key, b, p)
	if cold.Invalidate() {
		t.Fatal("fresh handle removed evidence before read")
	}
	checkLiveFailed(t, cold)
	if !r.Invalidate() {
		t.Fatal("original evidence lost")
	}
	if r.CheckEmpty(ctx) != nil || blocked.CheckEmpty(ctx) == nil {
		t.Fatal("initial fence did not stick")
	}
	checkLiveFailed(t, blocked)
	empty := liveFixture(t, dir, key, b, p)
	if os.WriteFile(filepath.Join(dir, empty.state.pending), nil, 0600) != nil {
		t.Fatal("pending fixture")
	}
	if empty.CheckEmpty(ctx) == nil {
		t.Fatal("writer accepted pending slot")
	}
	if os.Remove(filepath.Join(dir, empty.state.pending)) != nil {
		t.Fatal("pending fixture")
	}
	if empty.CheckEmpty(ctx) == nil {
		t.Fatal("pending drift forgotten")
	}
}
