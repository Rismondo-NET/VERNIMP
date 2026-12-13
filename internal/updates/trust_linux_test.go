package updates

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func trustProbeTree(t *testing.T) (string, string, string) {
	t.Helper()
	owner := trustedOwner
	t.Cleanup(func() { trustedOwner = owner })
	etc := t.TempDir()
	var st unix.Stat_t
	if err := unix.Stat(etc, &st); err != nil {
		t.Fatal(err)
	}
	trustedOwner = st.Uid
	dir := filepath.Join(etc, "vernimp")
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	recovery, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(Pins{Schema: 1, Publisher: hex.EncodeToString(pub), Recovery: hex.EncodeToString(recovery)})
	if err != nil {
		t.Fatal(err)
	}
	pins := filepath.Join(dir, filepath.Base(TrustPath))
	if err := os.WriteFile(pins, data, 0644); err != nil {
		t.Fatal(err)
	}
	trust, err := loadTrustAt(etc)
	if err != nil || !trust.Available() {
		t.Fatalf("trusted fixture did not load: %v", err)
	}
	return etc, dir, pins
}

func TestTrustRejectsDirectoryOwnedByService(t *testing.T) {
	_, dir, _ := trustProbeTree(t)
	trustedOwner ^= 1 // The directory still belongs to the test account.
	fd, err := trustDirectory(unix.AT_FDCWD, dir)
	if fd >= 0 {
		unix.Close(fd)
	}
	if !errors.Is(err, ErrTrust) {
		t.Fatalf("accepted a trust directory with an unexpected owner: %v", err)
	}
}

func TestTrustRejectsSymlinkToAnOtherwiseValidRecord(t *testing.T) {
	etc, dir, pins := trustProbeTree(t)
	target := filepath.Join(dir, "genuine.json")
	if err := os.Rename(pins, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, pins); err != nil {
		t.Fatal(err)
	}
	if _, err := loadTrustAt(etc); !errors.Is(err, ErrTrust) {
		t.Fatalf("followed a link to a valid trust file: %v", err)
	}
}

func TestTrustRejectsSymlinkedConfigurationDirectory(t *testing.T) {
	etc, dir, pins := trustProbeTree(t)
	want, err := os.ReadFile(pins)
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "target")
	if err := os.Rename(dir, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, dir); err != nil {
		t.Fatal(err)
	}

	if trust, err := loadTrustAt(etc); !errors.Is(err, ErrTrust) || trust.Available() {
		t.Errorf("configuration directory symlink was followed: available=%t, err=%v", trust.Available(), err)
	}
	entries, err := os.ReadDir(target)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != filepath.Base(pins) {
		t.Fatalf("trust lookup changed the symlink target's files: %v", entries)
	}
	if got, err := os.ReadFile(filepath.Join(target, filepath.Base(pins))); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("trust lookup changed the pin record behind the symlink: %v", err)
	}
}

func TestTrustRejectsWritableEtcDirectory(t *testing.T) {
	etc, _, _ := trustProbeTree(t)
	if err := os.Chmod(etc, 0777); err != nil {
		t.Fatal(err)
	}
	if _, err := loadTrustAt(etc); !errors.Is(err, ErrTrust) {
		t.Fatalf("accepted trust below a writable etc directory: %v", err)
	}
}
