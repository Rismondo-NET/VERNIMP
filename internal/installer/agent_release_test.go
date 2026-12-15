package installer

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
)

func TestAgentReleaseIdentityAndExactBytes(t *testing.T) {
	t.Parallel()
	dir, m := testRelease(t, "amd64")
	pe := make([]byte, 128)
	copy(pe, "MZ")
	binary.LittleEndian.PutUint32(pe[60:], 64)
	copy(pe[64:], "PE\x00\x00")
	binary.LittleEndian.PutUint16(pe[68:], 0x8664)
	// Supplementary bytes are part of the digest, including a signature.
	pe = append(pe, []byte("certificate table stand-in")...)
	writeTestFile(t, dir, AgentBinary, pe)
	m.AgentVersion = testVersion
	m.Files[AgentBinary] = digest(pe)
	writeTestFile(t, dir, manifestName, jsonFile(m))
	b, err := VerifyRelease(dir, "amd64")
	require(t, err)
	require(t, b.Close())

	base := t.TempDir()
	require(t, os.Rename(dir, filepath.Join(base, testVersion)))
	catalog := agentrelease.Catalog{Directory: base, Current: testVersion}
	rel, err := catalog.Latest()
	require(t, err)
	data, err := catalog.Read(rel)
	require(t, err)
	if rel.Version != testVersion || rel.SHA256 != digest(pe) || digest(data) != rel.SHA256 {
		t.Fatal(rel)
	}
	writeTestFile(t, filepath.Join(base, testVersion), AgentBinary, pe[:128])
	if _, err := catalog.Read(rel); err == nil {
		t.Fatal("modified executable accepted")
	}
	catalog.Current = "../" + testVersion
	if _, err := catalog.Latest(); err == nil {
		t.Fatal("unsafe version accepted")
	}
}
