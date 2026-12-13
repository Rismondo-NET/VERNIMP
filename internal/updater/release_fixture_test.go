package updater

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// minimalELF is the smallest file that the installer takes for a static
// linux/amd64 executable: ET_EXEC, one PT_LOAD, no interpreter, entry set.
func minimalELF() []byte {
	var b bytes.Buffer
	ident := [16]byte{0x7f, 'E', 'L', 'F', 2, 1, 1}
	b.Write(ident[:])
	w := func(v any) { _ = binary.Write(&b, binary.LittleEndian, v) }
	w(uint16(2))  // ET_EXEC
	w(uint16(62)) // EM_X86_64
	w(uint32(1))  // version
	w(uint64(0x400078))
	w(uint64(64)) // phoff
	w(uint64(0))  // shoff
	w(uint32(0))  // flags
	w(uint16(64)) // ehsize
	w(uint16(56)) // phentsize
	w(uint16(1))  // phnum
	w(uint16(0))
	w(uint16(0))
	w(uint16(0))
	w(uint32(1)) // PT_LOAD
	w(uint32(5)) // flags
	w(uint64(0))
	w(uint64(0x400000))
	w(uint64(0x400000))
	w(uint64(120))
	w(uint64(120))
	w(uint64(0x1000))
	b.Write(make([]byte, 120-b.Len()))
	return b.Bytes()
}

var defaultUnits = map[string]string{
	"vernimpd.service":               "[Service]\nUser=vernimp\nWorkingDirectory=/var/lib/vernimp\nStateDirectory=vernimp\nStateDirectoryMode=0750\nExecStart=/opt/vernimp/current/vernimpd\n",
	"vernimpd-backup.service":        "[Service]\nUser=vernimp\nWorkingDirectory=/var/lib/vernimp\nStateDirectory=vernimp\nStateDirectoryMode=0750\nExecStart=/opt/vernimp/current/vernimpd backup -out /var/lib/vernimp/backups -keep 14\n",
	"vernimpd-backup.timer":          "[Timer]\nOnCalendar=daily\n",
	"vernimp-updater.service":        "[Service]\nExecStart=/opt/vernimp/vernimp-updater\n",
	"vernimp-updater.path":           "[Path]\nPathExists=/etc/vernimp/update/inbox/request.json\n",
	"vernimp-update-backup.service":  "[Service]\nUser=vernimp\nWorkingDirectory=/var/lib/vernimp\nStateDirectory=vernimp\nStateDirectoryMode=0750\nExecStart=/opt/vernimp/vernimp-updater backup\n",
	"vernimp-update-restore.service": "[Service]\nUser=vernimp\nWorkingDirectory=/var/lib/vernimp\nStateDirectory=vernimp\nStateDirectoryMode=0750\nExecStart=/opt/vernimp/vernimp-updater restore\n",
}

// makeRelease writes a release tree that the installer's verification accepts
// below root/version and returns its manifest digest. units overrides the
// content of single unit files (a unit is "<name>").
func makeRelease(t *testing.T, root, version string, units map[string]string) string {
	t.Helper()
	dir := filepath.Join(root, version)
	files := map[string][]byte{
		"VERSION": []byte(version + "\n"), "vernimpd": minimalELF(), "vernimp-installer": minimalELF(), "vernimp-updater": append(minimalELF(), []byte(version)...),
		"deploy/install.sh": []byte("#!/bin/sh\n"), "web/static/index.html": []byte("<html></html>"), "web/brand/brand.json": []byte("{}"),
	}
	for name, content := range defaultUnits {
		if override, ok := units[name]; ok {
			content = override
		}
		files["deploy/"+name] = []byte(content)
	}
	sums := map[string]string{}
	for name, data := range files {
		must(t, os.MkdirAll(filepath.Join(dir, filepath.Dir(filepath.FromSlash(name))), 0o755))
		must(t, os.WriteFile(filepath.Join(dir, filepath.FromSlash(name)), data, 0o755))
		sum := sha256.Sum256(data)
		sums[name] = hex.EncodeToString(sum[:])
	}
	fields := map[string]any{"version": version, "commit": strings.Repeat("a", 40), "os": "linux", "arch": "amd64", "files": sums}
	if strings.HasSuffix(version, "+dirty") {
		fields["dirty"], fields["dirty_digest"] = true, strings.Repeat("d", 64)
	}
	manifest, err := json.Marshal(fields)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(dir, "release-manifest.json"), manifest, 0o644))
	sum := sha256.Sum256(manifest)
	return hex.EncodeToString(sum[:])
}
