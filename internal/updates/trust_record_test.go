package updates

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestTrustRecordRejectsShortRead(t *testing.T) {
	t.Parallel()
	name := filepath.Join(t.TempDir(), "pins")
	if err := os.WriteFile(name, []byte("pins"), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := readTrustRecord(f, 5); !errors.Is(err, ErrTrust) {
		t.Fatalf("short read accepted: %v", err)
	}
}

func TestTrustRecordMetadata(t *testing.T) {
	t.Parallel()
	if !validTrustRecord(0, 0644, 1, SignatureLimit, true) {
		t.Fatal("refused bounded single-link root-owned regular file")
	}
	for _, tt := range []struct {
		name      string
		uid, mode uint32
		links     uint64
		size      int64
		regular   bool
	}{
		{"owner", 1001, 0644, 1, 1, true},
		{"group write", 0, 0664, 1, 1, true},
		{"world write", 0, 0646, 1, 1, true},
		{"non-regular", 0, 0644, 1, 1, false},
		{"hard links", 0, 0644, 2, 1, true},
		{"empty", 0, 0644, 1, 0, true},
		{"oversize", 0, 0644, 1, SignatureLimit + 1, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if validTrustRecord(tt.uid, tt.mode, tt.links, tt.size, tt.regular) {
				t.Fatal("accepted unsafe trust record metadata")
			}
		})
	}
}
