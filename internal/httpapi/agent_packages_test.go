package httpapi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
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

// Read-SetupName in Steps.ps1 reads these names, and its test has the same ones.
func TestSetupNamesItsServer(t *testing.T) {
	t.Parallel()
	root := "0123456789abcdef" + strings.Repeat("0", 48)
	fits := strings.Repeat(strings.Repeat("a", 50)+".", 3) + "tst.lab" // 160 characters
	for name, want := range map[string]string{
		"Agents.Example.test": "VERNIMP-Setup_agents.example.test_9443_0123456789abcdef.exe",
		"192.0.2.10":          "VERNIMP-Setup_192.0.2.10_9443_0123456789abcdef.exe",
		"fd00::1":             "VERNIMP-Setup_fd00--1.ipv6-literal.net_9443_0123456789abcdef.exe",
		// Setup asks for the address when the name of the file would be too long.
		fits:                      "VERNIMP-Setup_" + fits + "_9443_0123456789abcdef.exe",
		"a" + fits:                "VERNIMP-Setup-Manual.exe",
		strings.Repeat("b.", 126): "VERNIMP-Setup-Manual.exe",
	} {
		if got := setupName(name, "9443", root); got != want {
			t.Errorf("%s: %s", name, got)
		}
	}
}

type testRoot struct{ *x509.Certificate }

func (r testRoot) CertificatePEM() []byte { return pki.EncodeCertificatesPEM(r.Certificate) }
func (r testRoot) Fingerprint() string    { return pki.Fingerprint(r.Certificate) }

// The program is the file of the release on every server, so that one SHA-256
// can be compared and allowed. Only its name differs. Not parallel: it replaces
// the setup program of this build.
func TestSetupDownloadIsTheReleasedProgram(t *testing.T) {
	agent := []byte("agent test artifact")
	hash := fmt.Sprintf("%x", sha256.Sum256(agent))
	release := t.TempDir()
	if err := os.Mkdir(filepath.Join(release, "1.2.3"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{agentrelease.Binary: string(agent), "release-manifest.json": fmt.Sprintf(`{"version":"1.2.3","agent_version":"1.2.3","files":{"vernimp-agent.exe":%q}}`, hash)} {
		if err := os.WriteFile(filepath.Join(release, "1.2.3", name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	built := setupKit
	t.Cleanup(func() { setupKit = built })
	const program = "MZ the setup program of the release"
	setupKit = readWindowsKit(fstest.MapFS{"installers/" + hash + ".exe": &fstest.MapFile{Data: []byte(program)}})

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat(strings.Repeat("a", 60)+".", 4) + "test"
	for i, name := range []string{"agents.example.test", "192.0.2.10", long} {
		cert := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 1)), Subject: pkix.Name{CommonName: "root"}, IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1<<32, 0)}
		der, err := x509.CreateCertificate(rand.Reader, cert, cert, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		if cert, err = x509.ParseCertificate(der); err != nil {
			t.Fatal(err)
		}
		root := testRoot{cert}
		s := &Server{InternalCA: root, WorkerPort: "9443", WorkerNames: func() []string { return []string{name} },
			Service: &lifecycle.Service{Workers: &workerchan.Channel{AgentReleases: agentrelease.Catalog{Directory: release, Current: "1.2.3"}}}}
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/api/v1/agent-packages/windows-amd64?format=setup&workerName="+name, nil)
		r.SetPathValue("platform", "windows-amd64")
		status, body, err := s.agentPackage(&call{w: w, r: r, user: store.User{Role: string(authz.Admin)}})
		if raw, ok := body.(rawBody); err != nil || status != 200 || !ok || string(raw.data) != program {
			t.Fatalf("%s: %d %v %v", name, status, body, err)
		}
		file := "VERNIMP-Setup_" + name + "_9443_" + root.Fingerprint()[:16] + ".exe"
		if name == long {
			file = "VERNIMP-Setup-Manual.exe"
		}
		if got, want := w.Header().Get("Content-Disposition"), `attachment; filename="`+file+`"`; got != want {
			t.Errorf("%s, want %s", got, want)
		}
		if shown := s.setupNames([]string{name}, root)[name]; shown != file {
			t.Errorf("the console shows %s for %s", shown, file)
		}
	}
}
