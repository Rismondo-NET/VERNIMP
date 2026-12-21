package splitrecovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestRestartRefInputs(t *testing.T) {
	ctx, dir, ref, v := t.Context(), restartDir(t), testFlip(t).Ref, intentVault(t, 3)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	zeroed := intentVault(t, 3)
	zeroed.Zero()
	badVaults := []*vault.Vault{nil, zeroed, intentVault(t, 0)}
	for _, bad := range badVaults {
		if WriteRestartRef(ctx, dir, bad, ref) != errRestartRef {
			t.Fatal("invalid vault accepted")
		}
	}
	var absent context.Context
	if WriteRestartRef(absent, dir, v, ref) != errRestartRef || WriteRestartRef(cancelled, dir, v, ref) != context.Canceled {
		t.Fatal("invalid context accepted")
	}
	sep := string(filepath.Separator)
	badPaths := []string{"", ".", "restart", dir + sep, dir + sep + ".", dir + sep + ".." + sep + "restart",
		dir + "\x00", filepath.Join(dir, "missing"), filepath.VolumeName(dir) + sep}
	for _, path := range badPaths {
		if WriteRestartRef(ctx, path, v, ref) != errRestartRef {
			t.Fatal("invalid directory accepted")
		}
	}
	checkIntentFiles(t, dir)
	if err := WriteRestartRef(ctx, dir, v, ref); err != nil {
		t.Fatal(err)
	}
	refuseRestart(t, absent, dir, v, installation)
	refuseRestart(t, cancelled, dir, v, installation)
	for _, id := range []string{"", cell, installation + " "} {
		refuseRestart(t, ctx, dir, v, id)
	}
	for _, bad := range append(badVaults, intentVault(t, 3), intentVault(t, 4)) {
		refuseRestart(t, ctx, dir, bad, installation)
	}
	for _, path := range badPaths {
		refuseRestart(t, ctx, path, v, installation)
	}
	path, other := filepath.Join(dir, restartRefFile), restartDir(t)
	if err := os.Link(path, filepath.Join(other, restartRefFile)); err != nil {
		t.Fatal(err)
	}
	refuseRestart(t, ctx, other, v, installation)
	if runtime.GOOS != "windows" {
		for _, entry := range []string{path, dir} {
			st, err := os.Stat(entry)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(entry, st.Mode().Perm()|0044); err != nil {
				t.Fatal(err)
			}
			refuseRestart(t, ctx, dir, v, installation)
			if err := os.Chmod(entry, st.Mode().Perm()); err != nil {
				t.Fatal(err)
			}
		}
	}
	if got, err := ReadRestartRef(ctx, dir, v, installation); err != nil || got != ref {
		t.Fatal("original location no longer verifiable")
	}
}

func TestRestartRefDisputedFile(t *testing.T) {
	v, ref := intentVault(t, 1), testFlip(t).Ref
	for _, mode := range []string{"short", "oversize", "tag", "body", "trailing", "duplicate", "unknown", "malformed", "format", "version", "domain", "directory"} {
		t.Run(mode, func(t *testing.T) {
			dir := restartDir(t)
			path := filepath.Join(dir, restartRefFile)
			raw := restartBytes(t, dir, v, ref)
			body := bytes.Clone(raw[:len(raw)-sha256.Size])
			sign := func(b []byte) []byte { return signedIntent(t, v, restartRefPurpose, b) }
			switch mode {
			case "short":
				raw = raw[:sha256.Size]
			case "oversize":
				raw = sign(append(body, bytes.Repeat([]byte(" "), maxEvidenceSize+1-len(raw))...))
			case "tag":
				raw[len(raw)-1] ^= 1
			case "body":
				other := ref
				other.OrderSHA256[0] ^= 1
				changed := restartBytes(t, dir, v, other)
				raw = append(changed[:len(changed)-sha256.Size], raw[len(body):]...)
			case "trailing":
				raw = sign(append(body, ' '))
			case "duplicate":
				raw = sign(append([]byte(`{"KeyVersion":1,`), body[1:]...))
			case "unknown":
				raw = sign(append([]byte(`{"extra":false,`), body[1:]...))
			case "malformed":
				raw = sign(body[:len(body)-1])
			case "format":
				raw = sign(bytes.ReplaceAll(body, []byte("offline-split-restart-ref-v1"), []byte(flipFormat)))
			case "version":
				raw = sign(bytes.ReplaceAll(body, []byte(`"KeyVersion":1`), []byte(`"KeyVersion":2`)))
			case "domain":
				raw = signedIntent(t, v, flipPurpose, body)
			case "directory":
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			}
			if mode != "directory" {
				if err := os.WriteFile(path, raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			refuseRestart(t, t.Context(), dir, v, installation)
			if WriteRestartRef(t.Context(), dir, v, ref) != errRestartRef {
				t.Fatal("disputed file replaced")
			}
			checkIntentFiles(t, dir, restartRefFile)
			if mode == "directory" {
				checkIntentFiles(t, path)
			} else if !bytes.Equal(raw, preparedBytes(t, dir, restartRefFile)) {
				t.Fatal("disputed file changed")
			}
		})
	}
}

func TestRestartRefOccupied(t *testing.T) {
	v, w := intentVault(t, 1), testFlip(t)
	for _, name := range []string{restartRefPending, flipReservationPending, decisionPending, compactReservationFile, intentFile, "unrelated"} {
		t.Run(name, func(t *testing.T) {
			dir := restartDir(t)
			if err := os.WriteFile(filepath.Join(dir, name), nil, 0600); err != nil {
				t.Fatal(err)
			}
			if WriteRestartRef(t.Context(), dir, v, w.Ref) != errRestartRef {
				t.Fatal("occupied directory accepted")
			}
			checkIntentFiles(t, dir, name)
			if err := os.WriteFile(filepath.Join(dir, restartRefFile), restartBytes(t, dir, v, w.Ref), 0600); err != nil {
				t.Fatal(err)
			}
			refuseRestart(t, t.Context(), dir, v, installation)
		})
	}
}

func TestRestartRefInterrupted(t *testing.T) {
	v, w := intentVault(t, 1), testFlip(t)
	for _, name := range []string{restartRefPending, restartRefFile} {
		t.Run(name, func(t *testing.T) {
			dir := restartDir(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			at := reservationCancel{ctx, cancel, filepath.Join(dir, name)}
			if WriteRestartRef(at, dir, v, w.Ref) != context.Canceled || WriteRestartRef(t.Context(), dir, v, w.Ref) != errRestartRef {
				t.Fatal("lost reply allowed another publication")
			}
			rejectReservation(t, t.Context(), dir, v, w)
			checkIntentFiles(t, dir, name)
			if !bytes.Equal(restartBytes(t, dir, v, w.Ref), preparedBytes(t, dir, name)) {
				t.Fatal("interrupted record changed")
			}
			if name == restartRefFile {
				if got, err := ReadRestartRef(t.Context(), dir, v, installation); err != nil || got != w.Ref {
					t.Fatal("lost reply prevented inspection")
				}
				return
			}
			refuseRestart(t, t.Context(), dir, v, installation)
			if err := os.Link(at.path, filepath.Join(dir, restartRefFile)); err != nil {
				t.Fatal(err)
			}
			refuseRestart(t, t.Context(), dir, v, installation)
			checkIntentFiles(t, dir, restartRefPending, restartRefFile)
		})
	}
}

func TestRestartRefBeforeLink(t *testing.T) {
	ctx, dir, v, ref := t.Context(), restartDir(t), intentVault(t, 1), testFlip(t).Ref
	at := &decisionPause{Context: ctx, path: filepath.Join(dir, restartRefPending), reached: make(chan struct{}), proceed: make(chan struct{})}
	done := make(chan error, 1)
	go func() { done <- WriteRestartRef(at, dir, v, ref) }()
	select {
	case <-done:
		t.Fatal("missed stage")
	case <-at.reached:
	}
	err := os.WriteFile(filepath.Join(dir, decisionPending), nil, 0600)
	close(at.proceed)
	if result := <-done; err != nil || result != errRestartRef {
		t.Fatal("unexpected publication with competing entry")
	}
	checkIntentFiles(t, dir, decisionPending, restartRefPending)
}

func TestRestartRefConcurrent(t *testing.T) {
	ctx, dir, v, ref := t.Context(), restartDir(t), intentVault(t, 1), testFlip(t).Ref
	type result struct {
		ref FlipRef
		err error
	}
	start, done := make(chan struct{}), make(chan result, 8)
	for i := range cap(done) {
		candidate := ref
		candidate.OrderSHA256[0] ^= byte(i)
		go func() {
			<-start
			done <- result{candidate, WriteRestartRef(ctx, dir, v, candidate)}
		}()
	}
	close(start)
	var winner FlipRef
	for range cap(done) {
		r := <-done
		if r.err == nil && winner == (FlipRef{}) {
			winner = r.ref
		} else if r.err != errRestartRef {
			t.Fatal("unexpected second success or failure")
		}
	}
	if got, err := ReadRestartRef(ctx, dir, v, installation); err != nil || got != winner {
		t.Fatal("winner not preserved")
	}
	checkIntentFiles(t, dir, restartRefFile)
}
