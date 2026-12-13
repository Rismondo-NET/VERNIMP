package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

func hexSum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// agentRelease writes ephemeral pins, a manifest, its signature and the
// Linux amd64 agent executable the manifest names, and returns their paths.
func agentRelease(t *testing.T) (dir string, files map[string]string) {
	t.Helper()
	dir = t.TempDir()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	recovery, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pins, err := json.Marshal(updates.Pins{Schema: 1, Publisher: hex.EncodeToString(public), Recovery: hex.EncodeToString(recovery)})
	if err != nil {
		t.Fatal(err)
	}
	agent := []byte("linux amd64 agent")
	const commit = "0123456789abcdef0123456789abcdef01234567"
	manifest := fmt.Appendf(nil, `{"schema":1,"version":"1.2.4","agent_version":"1.2.4","commit":%q,"files":{%q:%q,%q:%q}}`,
		commit, agentrelease.Binary, hexSum([]byte("windows agent")), agentrelease.LinuxAMD64, hexSum(agent))
	sig, err := updates.SignRelease(updates.ReleaseIdentity{Version: "1.2.4", Commit: commit, Archive: hexSum([]byte("archive")), Size: 4096}, hexSum(manifest), private, nil)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := json.Marshal(sig)
	if err != nil {
		t.Fatal(err)
	}
	files = map[string]string{"pins": "release-keys.json", "manifest": "release-manifest.json", "signature": "vernimp-1.2.4.sig.json", "agent": "vernimp-agent-linux-amd64", "other": "other-agent"}
	for name, data := range map[string][]byte{"pins": append(pins, '\n'), "manifest": manifest, "signature": append(signature, '\n'), "agent": agent, "other": []byte("substituted")} {
		files[name] = filepath.Join(dir, files[name])
		if err := os.WriteFile(files[name], data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir, files
}

func TestVerifyAgentListsAndChecksSignedAgents(t *testing.T) {
	_, f := agentRelease(t)
	var out bytes.Buffer
	args := []string{"verify-agent", "--pins", f["pins"], "--signature", f["signature"], "--manifest", f["manifest"]}
	if err := run(append(args, "--agent", f["agent"], "--platform", "linux/amd64"), &out); err != nil {
		t.Fatal(err)
	}
	want := "windows/amd64 1.2.4 sha256:" + hexSum([]byte("windows agent")) + "\n" +
		"linux/amd64 1.2.4 sha256:" + hexSum([]byte("linux amd64 agent")) + "\n" +
		"vernimp-agent-linux-amd64 matches the signed linux/amd64 agent.\n"
	if out.String() != want {
		t.Fatalf("output %q, want %q", out.String(), want)
	}
	for name, extra := range map[string][]string{
		"substituted executable":  {"--agent", f["other"], "--platform", "linux/amd64"},
		"platform not in release": {"--agent", f["agent"], "--platform", "linux/arm64"},
		"unknown platform":        {"--agent", f["agent"], "--platform", "darwin/arm64"},
		"agent without platform":  {"--agent", f["agent"]},
	} {
		out.Reset()
		if err := run(append(append([]string{}, args...), extra...), &out); err == nil || strings.Contains(out.String(), "matches") {
			t.Fatalf("%s accepted: %q", name, out.String())
		}
	}
}

func TestVerifyAgentRefusesOtherPinsAndBadArguments(t *testing.T) {
	_, f := agentRelease(t)
	_, other := agentRelease(t)
	var out bytes.Buffer
	if err := run([]string{"verify-agent", "--pins", other["pins"], "--signature", f["signature"], "--manifest", f["manifest"]}, &out); err == nil || out.Len() != 0 {
		t.Fatalf("another publisher's pins accepted the signature: %q, %v", out.String(), err)
	}
	manifest, err := os.ReadFile(f["manifest"])
	if err != nil {
		t.Fatal(err)
	}
	tampered := filepath.Join(t.TempDir(), "release-manifest.json")
	if err := os.WriteFile(tampered, bytes.Replace(manifest, []byte(hexSum([]byte("linux amd64 agent"))), []byte(hexSum([]byte("substituted"))), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"verify-agent", "--pins", f["pins"], "--signature", f["signature"], "--manifest", tampered}, &out); err == nil || out.Len() != 0 {
		t.Fatalf("a substituted manifest was accepted: %q, %v", out.String(), err)
	}
	for name, args := range map[string][]string{
		"no manifest source":        {"--pins", f["pins"], "--signature", f["signature"]},
		"both manifest sources":     {"--pins", f["pins"], "--signature", f["signature"], "--manifest", f["manifest"], "--archive", f["manifest"], "--archive-sha256", hexSum(nil)},
		"archive without its hash":  {"--pins", f["pins"], "--signature", f["signature"], "--archive", f["manifest"]},
		"no pins":                   {"--signature", f["signature"], "--manifest", f["manifest"]},
		"archive with a wrong hash": {"--pins", f["pins"], "--signature", f["signature"], "--archive", f["manifest"], "--archive-sha256", hexSum(nil)},
	} {
		if err := run(append([]string{"verify-agent"}, args...), &out); err == nil || out.Len() != 0 {
			t.Fatalf("%s accepted: %q", name, out.String())
		}
	}
}
