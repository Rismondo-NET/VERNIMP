package httpapi

import (
	"strings"
	"testing"
	"testing/fstest"

	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
)

func TestWindowsKitBindsExactAgent(t *testing.T) {
	t.Parallel()
	hash := strings.Repeat("a", 64)
	name := "installers/" + hash + ".exe"
	files := fstest.MapFS{name: &fstest.MapFile{Data: []byte("MZ synthetic test")}}
	a := agentrelease.Artifact{SHA256: hash}
	kit := readWindowsKit(files)
	if !agentrelease.ValidSHA256(kit.digest(a)) || string(kit.program) != "MZ synthetic test" {
		t.Fatal("matching installer unavailable")
	}
	if kit.digest(agentrelease.Artifact{SHA256: hash, Platform: "linux-amd64"}) != "" ||
		kit.digest(agentrelease.Artifact{SHA256: strings.Repeat("b", 64)}) != "" {
		t.Fatal("installer advertised for the wrong platform or release")
	}
	files["installers/other.exe"] = files[name]
	if readWindowsKit(files).digest(a) != "" {
		t.Fatal("ambiguous installers")
	}
	delete(files, "installers/other.exe")
	files[name].Data = []byte("invalid")
	if readWindowsKit(files).digest(a) != "" {
		t.Fatal("invalid installer")
	}
}
