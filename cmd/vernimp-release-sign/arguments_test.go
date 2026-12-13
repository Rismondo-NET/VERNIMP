package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

func TestSignRequiresIndependentRebuild(t *testing.T) {
	args := []string{"sign", "--key", "unused", "--pins", "unused", "--archive", "unused", "--github-sha256", strings.Repeat("a", 64),
		"--tag", "v2.0.0", "--commit", strings.Repeat("b", 40)}
	if err := run(args, io.Discard); err == nil || !strings.Contains(err.Error(), "missing required arguments") {
		t.Fatalf("missing rebuild digest: %v", err)
	}
	if err := run(append(args, "--rebuild-sha256", strings.Repeat("c", 64)), io.Discard); err == nil || !strings.Contains(err.Error(), "rebuild SHA-256 does not match") {
		t.Fatalf("different rebuild digest: %v", err)
	}
}

func TestSignRejectsMismatchedPinsBeforeReadingArchiveOrPrompting(t *testing.T) {
	publisher, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	recovery, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	commit, digest := strings.Repeat("a", 40), strings.Repeat("b", 64)
	for _, tc := range []struct {
		tag, diagnostic string
		developmentPins bool
	}{
		{"v2.0.0-dev." + commit, "development releases require pins", false},
		{"v2.0.0", "stable releases require production publisher pins", true},
	} {
		t.Run(tc.tag, func(t *testing.T) {
			data, err := json.Marshal(updates.Pins{
				Schema: 1, Publisher: hex.EncodeToString(publisher), Recovery: hex.EncodeToString(recovery), Development: tc.developmentPins,
			})
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			pins := filepath.Join(dir, "pins.json")
			if err := os.WriteFile(pins, data, 0o600); err != nil {
				t.Fatal(err)
			}
			args := []string{"sign", "--key", filepath.Join(dir, "unused-key"), "--pins", pins,
				"--archive", filepath.Join(dir, "unused-archive"), "--github-sha256", digest, "--tag", tc.tag,
				"--commit", commit, "--rebuild-sha256", digest}
			if err := run(args, io.Discard); err == nil || !strings.Contains(err.Error(), tc.diagnostic) {
				t.Fatalf("signer did not refuse mismatched pins before reading media or prompting: %v", err)
			}
		})
	}
}
