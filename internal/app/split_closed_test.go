package app

import (
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSplitCopyStopsBeforeDatabase(t *testing.T) {
	src := filepath.Join(t.TempDir(), "platform.db")
	splitCheck(t, os.WriteFile(src, []byte("synthetic staged platform"), 0600))
	raw := []byte("synthetic staged anchor")
	splitCheck(t, os.WriteFile(src+".audit-anchor", raw, 0600))
	main, err := os.Lstat(src)
	splitCheck(t, err)
	info, err := os.Lstat(src + ".audit-anchor")
	splitCheck(t, err)
	pin := &splitAnchorPin{file: info, digest: sha256.Sum256(raw)}
	pair, err := splitClosedPair(src, main, pin)
	splitCheck(t, err)
	stage := splitClosedSource{main, pin, pair}
	for _, point := range []string{"-wal", "-shm", "-journal", ".erasures", "interrupted", "changedAnchor", "lateWAL"} {
		t.Run(point, func(t *testing.T) {
			dst := filepath.Join(t.TempDir(), "platform.db")
			switch point {
			case "-wal", "-shm", "-journal", ".erasures":
				splitCheck(t, os.WriteFile(dst+point, nil, 0600))
			}
			checks := 0
			stop := errors.New("stop after anchor")
			err := stage.copyTo(src, dst, func() error {
				checks++
				if checks == 2 {
					switch point {
					case "interrupted":
						return stop
					case "changedAnchor":
						splitCheck(t, os.WriteFile(dst+".audit-anchor", []byte("changed"), 0600))
					case "lateWAL":
						splitCheck(t, os.WriteFile(dst+"-wal", nil, 0600))
					}
				}
				return nil
			})
			if err == nil || !stage.matches(src) || splitCanonicalVacant(filepath.Dir(dst)) {
				t.Fatal("uncertain publication accepted or evidence lost")
			}
			if _, err := os.Lstat(dst); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("database published after an interruption")
			}
			switch point {
			case "interrupted", "changedAnchor", "lateWAL":
				if checks != 2 || point == "interrupted" && !errors.Is(err, stop) {
					t.Fatal("did not stop between the two files")
				}
				before, err := os.Lstat(dst + ".audit-anchor")
				splitCheck(t, err)
				if err := stage.copyTo(src, dst, func() error { return nil }); err == nil {
					t.Fatal("partial publication resumed")
				}
				after, err := os.Lstat(dst + ".audit-anchor")
				splitCheck(t, err)
				if !os.SameFile(before, after) {
					t.Fatal("original evidence replaced")
				}
			default:
				if _, err := os.Lstat(dst + ".audit-anchor"); checks != 0 || !errors.Is(err, os.ErrNotExist) {
					t.Fatal("copy started with an existing sidecar")
				}
			}
		})
	}
}

func TestSplitClosedEvidence(t *testing.T) {
	for _, suffix := range []string{"-wal", "-journal", ".erasures", "-shm", ".audit-anchor", ".other"} {
		t.Run(suffix, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "fixture.db")
			raw := []byte("synthetic")
			splitCheck(t, os.WriteFile(path, raw, 0600))
			splitCheck(t, os.WriteFile(path+".audit-anchor", raw, 0600))
			original, err := os.Lstat(path)
			splitCheck(t, err)
			info, err := os.Lstat(path + ".audit-anchor")
			splitCheck(t, err)
			anchor := splitAnchorPin{file: info, digest: sha256.Sum256(raw)}
			_, err = splitClosedPair(path, original, &anchor)
			splitCheck(t, err)
			switch suffix {
			case "-shm":
				splitCheck(t, os.Mkdir(path+suffix, 0700))
			case ".audit-anchor":
				anchor.digest[0] ^= 1
			case ".other":
				original = info
			case ".erasures":
				// A ledger file is normal here; anything else under its name is not.
				splitCheck(t, os.WriteFile(path+suffix, raw, 0600))
				_, err = splitClosedPair(path, original, &anchor)
				splitCheck(t, err)
				splitCheck(t, os.Remove(path+suffix))
				splitCheck(t, os.Mkdir(path+suffix, 0700))
			default:
				splitCheck(t, os.WriteFile(path+suffix, raw, 0600))
			}
			if got, err := splitClosedPair(path, original, &anchor); err != errSplitClosed || got != ([2][32]byte{}) {
				t.Fatal("unconfirmed file set accepted")
			}
		})
	}
}
