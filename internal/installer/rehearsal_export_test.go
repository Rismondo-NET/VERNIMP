package installer

// Test-only bridge for the cross-version upgrade rehearsal in
// upgrade_rehearsal_test.go. That file is package installer_test, because it
// drives the real updater state machine, and the updater imports this package.
// Nothing here is compiled into a product binary.

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"debug/elf"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

// Fixed locations of one installation, as the installer records them.
const (
	RehearsalCurrent  = current
	RehearsalState    = statePath
	RehearsalConfig   = configPath
	RehearsalKEK      = keyPath
	RehearsalCA       = caPath
	RehearsalDataDir  = defaultData
	RehearsalDatabase = defaultData + "/" + dbName
	RehearsalDataMark = defaultData + "/" + dataMarker
	RehearsalUnitDir  = unitDir
	RehearsalDaemon   = "vernimpd.service"
	RehearsalTimer    = "vernimpd-backup.timer"
	RehearsalHoldFile = updates.Directory + "/" + updates.HoldFile
	RehearsalStopped  = updates.Directory + "/stopped"
	RehearsalStatus   = updates.Directory + "/" + updates.StatusFile
	RehearsalManifest = manifestName
	RehearsalArchRoot = archiveRoot
)

// RehearsalMediaKeys is the test publisher key and the trust that pins it. The
// installer's own media tests sign with the same key.
func RehearsalMediaKeys() (ed25519.PrivateKey, updates.Trust) { return testMediaKeys() }

// RehearsalELF is a static linux executable container of the architecture,
// followed by tag so that two releases never share a binary digest.
func RehearsalELF(arch, tag string) []byte {
	machine := elf.EM_X86_64
	if arch == "arm64" {
		machine = elf.EM_AARCH64
	}
	return append(elfFixture(machine), []byte(tag)...)
}

// RehearsalExecutableMode is the mode the installer gives a release file.
func RehearsalExecutableMode(name string) fs.FileMode { return executable(name) }

// RehearsalHost is one simulated machine: the installer's recording fake host.
type RehearsalHost struct {
	t *testing.T
	h *fakeHost
}

func NewRehearsalHost(t *testing.T) *RehearsalHost { return &RehearsalHost{t: t, h: fresh(t)} }

// Install runs the real installer command (install --release with the signed
// archive made from dir), answering the three setup questions with listen and
// the defaults.
func (r *RehearsalHost) Install(dir, listen string) (string, error) {
	return runHost(r.h, listen+"\n\n\ny\n", "install", "--release", dir)
}

// Command runs another installer command (status, repair) on this host.
func (r *RehearsalHost) Command(args ...string) (string, error) { return runHost(r.h, "", args...) }

// SetInternalCA replaces the installed internal CA certificate with a real one,
// keeping its recorded file metadata, so that the readiness probe can verify a
// loopback TLS listener under it.
func (r *RehearsalHost) SetInternalCA(pem []byte) {
	f, ok := r.h.files[caPath]
	if !ok {
		r.t.Fatal("no installed internal CA")
	}
	f.data = append([]byte(nil), pem...)
	r.h.files[caPath] = f
	r.h.initialized.CAPEM = append([]byte(nil), pem...)
}

// Open is what vernimp-updater does first: the update host of the installation,
// under the installer lock.
func (r *RehearsalHost) Open(clk clock.Clock) (*UpdateHost, error) {
	return openUpdateHost(context.Background(), clk, r.h)
}

// Stage puts a verified release tree at releases/<version>, as the updater's
// prepare step does: an existing tree must be the same release, a new one is
// copied with the installer's modes and read back through the release verifier.
func (r *RehearsalHost) Stage(tree, version, manifest string) error {
	dir := path.Join(releases, version)
	if _, err := r.h.inspect(dir); err == nil {
		b, err := r.h.installedBundle(dir, "amd64")
		if err != nil {
			return err
		}
		defer b.Close()
		if b.Digest() != manifest {
			return fmt.Errorf("a different release already occupies %s", dir)
		}
		return nil
	}
	if err := r.h.mkdir(dir, 0o755, rootOwner); err != nil {
		return err
	}
	err := filepath.WalkDir(tree, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == tree {
			return err
		}
		rel, err := filepath.Rel(tree, p)
		if err != nil {
			return err
		}
		name := path.Join(dir, filepath.ToSlash(rel))
		if d.IsDir() {
			return r.h.mkdir(name, 0o755, rootOwner)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return r.h.write(name, data, executable(filepath.ToSlash(rel)), rootOwner)
	})
	if err != nil {
		return err
	}
	b, err := r.h.installedBundle(dir, "amd64")
	if err != nil {
		return err
	}
	defer b.Close()
	if b.Digest() != manifest {
		return fmt.Errorf("staged release %s does not match its verified manifest", version)
	}
	return nil
}

// Unstage removes a staged release tree, as a root user with a shell could.
func (r *RehearsalHost) Unstage(version string) {
	dir := path.Join(releases, version)
	for p := range r.h.files {
		if p == dir || strings.HasPrefix(p, dir+"/") {
			delete(r.h.files, p)
		}
	}
}

// File returns a copy of a regular file's bytes.
func (r *RehearsalHost) File(name string) ([]byte, bool) {
	f, ok := r.h.files[name]
	if !ok || !f.mode.IsRegular() {
		return nil, false
	}
	return append([]byte(nil), f.data...), true
}

// Replace changes the bytes of an existing file and keeps its owner, mode and
// links: what an application write to an open file does.
func (r *RehearsalHost) Replace(name string, data []byte) {
	f, ok := r.h.files[name]
	if !ok || !f.mode.IsRegular() {
		r.t.Fatalf("no regular file %s to replace", name)
	}
	f.data = append([]byte(nil), data...)
	r.h.files[name] = f
}

// Link is the target of a symbolic link, or "" when name is not one.
func (r *RehearsalHost) Link(name string) string {
	f := r.h.files[name]
	if f.mode&fs.ModeSymlink == 0 {
		return ""
	}
	return f.target
}

// Exists reports whether anything stands at name.
func (r *RehearsalHost) Exists(name string) bool { _, ok := r.h.files[name]; return ok }

// Releases lists the release directories, sorted.
func (r *RehearsalHost) Releases() []string {
	var out []string
	for p, f := range r.h.files {
		if rel, ok := strings.CutPrefix(p, releases+"/"); ok && !strings.Contains(rel, "/") && f.mode.IsDir() {
			out = append(out, rel)
		}
	}
	slices.Sort(out)
	return out
}

// Active is the active state of a unit, as systemctl would report it.
func (r *RehearsalHost) Active(unit string) string {
	if a := r.h.states[unit].active; a != "" {
		return a
	}
	return "inactive"
}

// Started counts the non-blocking starts of a unit (the update helpers).
func (r *RehearsalHost) Started(unit string) int { return r.h.invocations[unit] }

// RehearsalInventory is what the installer recorded about the installation.
type RehearsalInventory struct {
	Version, Manifest, Phase, Instance, DataIdentity string
	Files                                            []string
	Answers                                          Answers
}

func (r *RehearsalHost) Inventory() RehearsalInventory {
	s := recordedState(r.t, r.h)
	return RehearsalInventory{Version: s.Version, Manifest: s.Manifest, Phase: s.Phase, Instance: s.Instance, DataIdentity: s.DataIdentity, Files: slices.Clone(s.Files), Answers: s.Answers}
}

// Tree is a digest of every entry below the prefixes (or of the whole host when
// none is given): path, type, mode, owner, link target and bytes. Two equal
// trees are byte for byte and metadata for metadata the same.
func (r *RehearsalHost) Tree(prefixes ...string) map[string]string {
	out := map[string]string{}
	for p, f := range r.h.files {
		if len(prefixes) > 0 && !slices.ContainsFunc(prefixes, func(x string) bool { return p == x || strings.HasPrefix(p, x+"/") }) {
			continue
		}
		sum := sha256.Sum256(f.data)
		out[p] = fmt.Sprintf("%v %d:%d links=%d dev=%d ino=%d -> %q %x", f.mode, f.owner.uid, f.owner.gid, f.links, f.dev, f.ino, f.target, sum)
	}
	return out
}

// Writes is the number of host mutations recorded so far.
func (r *RehearsalHost) Writes() int { return len(r.h.writes) }

// LegacyStateRecord rewrites the installer state in the shape the first
// updater wrote at CommitVersion, before the data marker existed: the original
// fields only, a device:inode data identity and no marker file in the data
// directory. The shape is spelled out here, independent of installState, so
// that a new field cannot leak into it.
func (r *RehearsalHost) LegacyStateRecord() {
	s := recordedState(r.t, r.h)
	data := r.h.files[defaultData]
	delete(r.h.files, path.Join(defaultData, dataMarker))
	type oldInstallState struct {
		Version      string   `json:"version"`
		Manifest     string   `json:"manifest_sha256"`
		Phase        string   `json:"phase"`
		Instance     string   `json:"instance_id,omitempty"`
		DataIdentity string   `json:"data_identity,omitempty"`
		Forced       bool     `json:"forced_unsupported"`
		Answers      Answers  `json:"answers"`
		Files        []string `json:"release_files,omitempty"`
	}
	legacy := oldInstallState{s.Version, s.Manifest, s.Phase, s.Instance, legacyID(data.fileState), s.Forced, s.Answers, s.Files}
	require(r.t, r.h.write(statePath, jsonFile(legacy), 0o600, rootOwner))
}
