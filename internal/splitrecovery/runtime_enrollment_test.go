package splitrecovery

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestRuntimeSlotEnrollment(t *testing.T) {
	ctx, s := t.Context(), runtimeTestSlot(t)
	zero, stop := [32]byte{}, [32]byte{1}
	if id, err := s.Enrollment(ctx); err == nil || id != zero {
		t.Fatal("empty slot returned an enrollment")
	}
	if _, err := s.Bind(ctx); err == nil || s.Enroll(ctx) != nil {
		t.Fatal("invalid provisioning boundary")
	}
	id, err := s.Enrollment(ctx)
	if err != nil || id == zero {
		t.Fatal("missing enrollment")
	}
	bound, err := s.Bind(ctx)
	if err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		for _, reader := range []RuntimeSlot{s, bound} {
			got, err := reader.Enrollment(ctx)
			if err != nil || got != id {
				t.Fatal("enrollment changed during normal use")
			}
			if again, err := reader.Bind(ctx); err != nil || again != bound {
				t.Fatal("failed to bind the same enrollment")
			}
		}
	}
	check()
	if bound.Publish(ctx, zero, stop) != nil {
		t.Fatal("publish failed")
	}
	check()
	if bound.Consume(ctx, stop) != nil {
		t.Fatal("consume failed")
	}
	check()
	if os.WriteFile(filepath.Join(s.Dir, runtimeEntry(2).name), nil, 0600) != nil {
		t.Fatal("fixture mutation failed")
	}
	rejectRuntimeSlot(t, bound)
	rejectRuntimeSlot(t, s)
}

func TestRuntimeSlotReplacedAtSamePath(t *testing.T) {
	ctx, s := t.Context(), runtimeTestSlot(t)
	zero, stop := [32]byte{}, [32]byte{1}
	if s.Enroll(ctx) != nil {
		t.Fatal("initial enrollment failed")
	}
	bound, err := s.Bind(ctx)
	if err != nil {
		t.Fatal(err)
	}
	id, err := bound.Enrollment(ctx)
	if err != nil || id == zero {
		t.Fatal("missing original enrollment")
	}
	dir, v, w, first := firstStartFixture(t)
	if WriteFirstStart(ctx, dir, v, w, first, id) != nil {
		t.Fatal("initial expectation failed")
	}
	if os.Rename(s.Dir, s.Dir+"-original") != nil || os.Mkdir(s.Dir, 0700) != nil {
		t.Fatal("fixture replacement failed")
	}
	rejectRuntimeSlot(t, bound)
	checkIntentFiles(t, s.Dir)
	if s.Enroll(ctx) != nil {
		t.Fatal("replacement enrollment failed")
	}
	other, err := s.Enrollment(ctx)
	if err != nil || other == zero || other == id {
		t.Fatal("expected a fresh distinct enrollment")
	}
	rejectRuntimeSlot(t, bound)
	if got, err := ReadFirstStart(ctx, dir, v, w, other); err == nil || got != (FirstStart{}) ||
		ConsumeFirstStart(ctx, dir, v, w, first, other) == nil {
		t.Fatal("replacement accepted before first start")
	}
	checkIntentFiles(t, dir, firstStartEntry().name)
	if s.Publish(ctx, zero, stop) != nil {
		t.Fatal("replacement publication failed")
	}
	rejectRuntimeSlot(t, bound)
	if s.Consume(ctx, stop) != nil {
		t.Fatal("replacement consumption failed")
	}
	rejectRuntimeSlot(t, bound)
	if os.Rename(s.Dir, s.Dir+"-other") != nil || os.Rename(s.Dir+"-original", s.Dir) != nil {
		t.Fatal("fixture restore failed")
	}
	if bound.CheckWritable(ctx, zero) != nil || ConsumeFirstStart(ctx, dir, v, w, first, id) != nil {
		t.Fatal("original slot or expectation was disturbed")
	}
}

func TestRuntimeSlotRejectsMissingEnrollment(t *testing.T) {
	for _, mode := range []string{"v1", "zero"} {
		t.Run(mode, func(t *testing.T) {
			s := runtimeTestSlot(t)
			e := runtimeEntry(0)
			r := s.record(runtimeHistory{}, [32]byte{})
			body, err := json.Marshal(r)
			if mode == "v1" {
				e.purpose = "runtime stop history v1"
				body, err = json.Marshal(struct {
					Sequence                            int
					KeyVersion                          uint32
					DirectorySHA256, InstallationSHA256 [sha256.Size]byte
					Previous, Stop                      [32]byte
				}{KeyVersion: r.KeyVersion, DirectorySHA256: r.DirectorySHA256, InstallationSHA256: r.InstallationSHA256})
			}
			if err != nil || os.WriteFile(filepath.Join(s.Dir, e.name), signedIntent(t, s.Key, e.purpose, body), 0600) != nil {
				t.Fatal("fixture failed")
			}
			rejectRuntimeSlot(t, s)
			checkIntentFiles(t, s.Dir, e.name)
		})
	}
}

func TestRuntimeSlotCheckWritable(t *testing.T) {
	ctx, s := t.Context(), runtimeTestSlot(t)
	zero, stop := [32]byte{}, [32]byte{1}
	if s.Enroll(ctx) != nil || s.CheckWritable(ctx, zero) == nil {
		t.Fatal("expected unbound slot rejection")
	}
	bound, err := s.Bind(ctx)
	if err != nil || bound.CheckWritable(ctx, stop) == nil || bound.CheckWritable(ctx, zero) != nil {
		t.Fatal("incorrect initial predecessor check")
	}
	checkIntentFiles(t, s.Dir, runtimeEntry(0).name)
	if bound.Publish(ctx, zero, stop) != nil || bound.CheckWritable(ctx, stop) == nil ||
		bound.CheckWritable(ctx, zero) == nil || bound.Consume(ctx, stop) != nil ||
		bound.CheckWritable(ctx, zero) == nil || bound.CheckWritable(ctx, stop) != nil {
		t.Fatal("incorrect pending or consumed predecessor check")
	}
	checkIntentFiles(t, s.Dir, runtimeEntry(0).name, runtimeEntry(1).name, runtimeEntry(2).name)
}

func TestRuntimeSlotCheckWritableClaim(t *testing.T) {
	ctx, s := t.Context(), runtimeTestSlot(t)
	if s.Enroll(ctx) != nil {
		t.Fatal("setup failed")
	}
	bound, err := s.Bind(ctx)
	if err != nil {
		t.Fatal(err)
	}
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	at := &decisionPause{Context: child, path: filepath.Join(s.Dir, decisionPending), reached: make(chan struct{}), proceed: make(chan struct{})}
	done := make(chan error, 1)
	go func() { done <- bound.CheckWritable(at, [32]byte{}) }()
	select {
	case <-done:
		t.Fatal("missed exclusive claim")
	case <-at.reached:
	}
	competing := bound.CheckWritable(ctx, [32]byte{})
	cancel()
	close(at.proceed)
	if err := <-done; err == nil || competing == nil {
		t.Fatal("canceled or competing claim accepted")
	}
	checkIntentFiles(t, s.Dir, runtimeEntry(0).name)
}
