package e2e_test

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
)

func TestAgentPackages(t *testing.T) {
	w := newWorldWith(t, worldOptions{workers: true, noCA: true, noDev: true})
	admin := w.admin()
	const path = "/api/v1/agent-packages/windows-amd64"
	admin.must(404, "GET", path, nil)
	binary, digest := installAgentReleaseFixture(t, w)
	w.user("operator").must(403, "GET", path, nil)
	w.user("operator").must(403, "GET", path+"?format=exe", nil)
	admin.must(404, "GET", path+"?format=exe", nil)
	admin.must(400, "GET", path+"?format=unknown", nil)
	admin.must(404, "GET", "/api/v1/agent-packages/linux-amd64", nil)
	w.app.API.WorkerNames = func() []string { return []string{"worker.example.test"} }
	w.app.API.WorkerPort = "9443"
	admin.must(404, "GET", path+"?format=configured&workerName=worker.example.test", nil)
	hosts := admin.must(200, "GET", "/api/v1/hosts", nil)
	if fmt.Sprint(hosts["worker_names"]) != "[worker.example.test]" {
		t.Fatal("missing worker certificate names")
	}
	if _, ok := w.user("operator").must(200, "GET", "/api/v1/hosts", nil)["worker_names"]; ok {
		t.Fatal("installer hints exposed to operator")
	}
	list := objects(hosts["agent_packages"])
	if len(list) != 1 || list[0]["binary_sha256"] != digest {
		t.Fatal("unexpected package list")
	}
	admin.must(200, "GET", path, nil)
	resp, err := admin.http.Get(w.srv.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(resp.Header.Get("Content-Disposition"), "vernimp-agent-1.2.3-windows-amd64.zip") {
		t.Fatal("missing installer filename")
	}
	var sums bytes.Buffer
	for _, entry := range z.File {
		file, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(file)
		file.Close()
		if err != nil {
			t.Fatal(err)
		}
		if entry.Name == "SHA256SUMS" {
			if !bytes.Equal(body, sums.Bytes()) {
				t.Fatal("incorrect file digest list")
			}
			continue
		}
		fmt.Fprintf(&sums, "%x  %s\n", sha256.Sum256(body), entry.Name)
	}
	for _, name := range []string{"SHA256SUMS", "Setup-Agent.ps1", "Install-Worker.ps1", "Start-Worker.ps1", "Wire.ps1", "TlsValidation.cs", "Export-RoleInventory.ps1", "SOURCE-AND-LICENSES.txt", agentrelease.Binary} {
		file, err := z.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(file)
		file.Close()
		if err != nil || len(body) == 0 || name == agentrelease.Binary && !bytes.Equal(body, binary) ||
			name == "SOURCE-AND-LICENSES.txt" && (!bytes.Contains(body, []byte("/tree/v")) || !bytes.Contains(body, []byte("GNU AFFERO GENERAL PUBLIC LICENSE"))) {
			t.Fatalf("invalid %s", name)
		}
	}
	catalog := w.app.API.Service.Workers.AgentReleases
	backupOK(t, os.WriteFile(filepath.Join(catalog.Directory, catalog.Current, agentrelease.Binary), []byte("altered"), 0644))
	admin.must(409, "GET", path, nil)
	for _, arch := range []string{"amd64", "arm64"} {
		name := "vernimp-agent-linux-" + arch
		root := filepath.Join(catalog.Directory, catalog.Current)
		manifest := fmt.Sprintf(`{"version":"1.2.3","agent_version":"1.2.3","files":{%q:%q}}`, name, digest)
		backupOK(t, os.WriteFile(filepath.Join(root, "release-manifest.json"), []byte(manifest), 0644))
		backupOK(t, os.WriteFile(filepath.Join(root, name), binary, 0644))
		resp, err := admin.http.Get(w.srv.URL + "/api/v1/agent-packages/linux-" + arch)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil || len(z.File) != 3 || z.File[0].Name != name || z.File[1].Name != "SOURCE-AND-LICENSES.txt" || z.File[2].Name != "SHA256SUMS" {
			t.Fatalf("invalid Linux kit for %s", arch)
		}
		file, err := z.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(file)
		file.Close()
		if err != nil || !bytes.Equal(body, binary) {
			t.Fatalf("wrong Linux binary for %s", arch)
		}
		url := "/api/v1/agent-packages/linux-" + arch + "?format=configured"
		w.user("operator").must(403, "GET", url+"&workerName=worker.example.test", nil)
		admin.must(400, "GET", url, nil)
		admin.must(400, "GET", url+"&workerName=other.example.test", nil)
		admin.must(400, "GET", url+"&workerName=127.0.0.1", nil)
		admin.must(400, "GET", url+"&workerName=worker.example.test&workerName=other.example.test", nil)
		w.app.API.WorkerNames = func() []string { return []string{"192.0.2.10", "2001:db8::10"} }
		for name, origin := range map[string]string{"192.0.2.10": "https://192.0.2.10:9443", "2001:db8::10": "https://[2001:db8::10]:9443"} {
			byAddress, err := admin.http.Get(w.srv.URL + url + "&workerName=" + name)
			if err != nil {
				t.Fatal(err)
			}
			kit, err := io.ReadAll(byAddress.Body)
			byAddress.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			if z, err = zip.NewReader(bytes.NewReader(kit), int64(len(kit))); err != nil {
				t.Fatal(err)
			}
			setup, err := z.Open("vernimp-setup.json")
			if err != nil {
				t.Fatal(err)
			}
			text, err := io.ReadAll(setup)
			setup.Close()
			if err != nil || !bytes.Contains(text, []byte(`"serverUrl":"`+origin+`"`)) {
				t.Errorf("%s: %s, %v", name, text, err)
			}
		}
		w.app.API.WorkerNames = func() []string { return []string{"worker.example.test"} }
		resp, err = admin.http.Get(w.srv.URL + url + "&workerName=worker.example.test")
		if err != nil {
			t.Fatal(err)
		}
		data, err = io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != 200 || resp.Header.Get("Cache-Control") != "private, no-store" {
			t.Fatalf("configured kit: %d %v", resp.StatusCode, err)
		}
		z, err = zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil || len(z.File) != 4 || z.File[0].Name != "vernimp-setup.json" || z.File[1].Name != name || z.File[2].Name != "SOURCE-AND-LICENSES.txt" || z.File[3].Name != "SHA256SUMS" {
			t.Fatalf("invalid configured kit for %s", arch)
		}
		file, err = z.Open("vernimp-setup.json")
		if err != nil {
			t.Fatal(err)
		}
		var config map[string]any
		err = json.NewDecoder(file).Decode(&config)
		file.Close()
		if err != nil || len(config) != 4 || config["version"] != float64(1) ||
			config["serverUrl"] != "https://worker.example.test:9443" ||
			config["rootSha256"] != w.app.API.InternalCA.Fingerprint() ||
			config["rootPem"] != string(w.app.API.InternalCA.CertificatePEM()) {
			t.Fatalf("wrong public setup data for %s", arch)
		}
	}
}
