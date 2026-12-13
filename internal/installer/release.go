package installer

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

const manifestName = "release-manifest.json"
const maxManifest = 1 << 20
const maxFile = 128 << 20
const maxBundle = 512 << 20

var versionPattern = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})(-dev\.[0-9a-f]{40}(\+dirty)?)?$`)
var goVersionPattern = regexp.MustCompile(`^go[0-9]+\.[0-9]+(\.[0-9]+)?$`)
var commitPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
var hashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var schemaNumber = regexp.MustCompile(`^[1-9][0-9]*$`)
var portablePath = regexp.MustCompile(`^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$`)

var units = []string{"vernimpd.service", "vernimpd-backup.service", "vernimpd-backup.timer", UpdaterService, UpdaterPath, UpdateBackup, UpdateRestore}
var updateRequired = []string{"vernimp-updater", "deploy/" + UpdaterService, "deploy/" + UpdaterPath, "deploy/" + UpdateBackup, "deploy/" + UpdateRestore}
var required = []string{"VERSION", "vernimpd", "vernimp-installer", "deploy/install.sh", "deploy/vernimpd.service", "deploy/vernimpd-backup.service", "deploy/vernimpd-backup.timer", "web/static/index.html", "web/brand/brand.json"}

type manifest struct {
	Schema       int               `json:"schema,omitempty"`
	Version      string            `json:"version"`
	AgentVersion string            `json:"agent_version,omitempty"`
	Commit       string            `json:"commit"`
	GoVersion    string            `json:"go_version"`
	OS           string            `json:"os"`
	Arch         string            `json:"arch"`
	Files        map[string]string `json:"files"`
	// Dirty marks a development build that included uncommitted changes. The
	// version then ends in "+dirty" and DirtyDigest identifies exactly those
	// changes. Neither is present in any other manifest.
	Dirty       bool   `json:"dirty,omitempty"`
	DirtyDigest string `json:"dirty_digest,omitempty"`
}

// Bundle holds only verified metadata and an open directory, never executable
// files in memory. Every file is hashed again when read for installation.
type Bundle struct {
	manifest
	root *os.Root
	raw  []byte
}

func (b *Bundle) Close() error       { return b.root.Close() }
func (b *Bundle) Digest() string     { return digest(b.raw) }
func digest(data []byte) string      { return fmt.Sprintf("%x", sha256.Sum256(data)) }
func supportedArch(arch string) bool { return arch == "amd64" || arch == "arm64" }

func decode(data []byte, result any) error {
	data = bytes.TrimSpace(data)
	if len(data) == 0 || data[0] != '{' {
		return errors.New("expected a JSON object")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(result); err != nil {
		return err
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return errors.New("unexpected content after JSON object")
	}
	return nil
}

// Manifest keys have one interpretation in the signer and every verifier.
// The generic installer JSON decoder alone accepts repeated and case-aliased
// fields. File names have their own case-collision checks after decoding.
func decodeManifest(raw []byte, result *manifest) error {
	if err := uniqueManifestFields(raw, false); err != nil {
		if errors.Is(err, updates.ErrManifestSchema) {
			return err
		}
		return errors.Join(updates.ErrManifestUnreadable, err)
	}
	// Schema 1 permits extra metadata. Only these typed fields may affect
	// verification or installation. New semantics require a schema bump.
	if err := json.Unmarshal(raw, result); err != nil {
		return errors.Join(updates.ErrManifestUnreadable, err)
	}
	return nil
}

func uniqueManifestFields(raw []byte, files bool) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	first, err := d.Token()
	if err != nil || first != json.Delim('{') {
		return errors.New("expected a manifest object")
	}
	seen := map[string]bool{}
	for d.More() {
		token, err := d.Token()
		field, ok := token.(string)
		if err != nil || !ok || seen[field] || (!files && manifestFieldAlias(field)) {
			return errors.New("repeated or invalid manifest field")
		}
		seen[field] = true
		var value json.RawMessage
		if err := d.Decode(&value); err != nil {
			return err
		}
		if !files && field == "files" {
			if err := uniqueManifestFields(value, true); err != nil {
				return err
			}
		}
		if !files && field == "schema" {
			// Compare the numeric spelling before decoding the manifest, so an
			// integer above the local int range still has the version cause.
			if bytes.Equal(value, []byte("1")) {
				continue
			}
			if schemaNumber.Match(value) {
				return updates.ErrManifestSchema
			}
			return errors.New("manifest schema must be a positive integer")
		}
	}
	_, err = d.Token()
	return err
}

func manifestFieldAlias(field string) bool {
	for _, canonical := range []string{"schema", "version", "agent_version", "commit", "go_version", "os", "arch", "files", "dirty", "dirty_digest"} {
		if field != canonical && strings.EqualFold(field, canonical) {
			return true
		}
	}
	return false
}

func releasePath(name string) bool {
	if !fs.ValidPath(name) || !portablePath.MatchString(name) || name == "." || strings.Contains(name, "/.vernimp-write-") {
		return false
	}
	if slices.Contains(required, name) || slices.Contains(updateRequired, name) || name == AgentBinary || linuxAgentArch(name) != "" {
		return true
	}
	switch name {
	case "deploy/vernimp-agent.service", "deploy/vernimp-agent-watchdog.service", "deploy/vernimp-agent-watchdog.path":
		return true
	}
	return strings.HasPrefix(name, "web/static/") || strings.HasPrefix(name, "web/brand/") && !strings.HasPrefix(name, "web/brand/_review/") ||
		name == "deploy/vernimpd.example.json" || name == "deploy/vernimpd.hardening.conf" || name == "deploy/backup-hook.sh" ||
		name == "LICENSE" || name == "NOTICE" || name == "THIRD-PARTY-NOTICES"
}

// VerifyRelease is read-only. The operator must authenticate the archive before
// executing the enclosed installer; these hashes detect corruption, not origin.
func VerifyRelease(dir, arch string) (*Bundle, error) {
	return verifyRelease(dir, arch, "")
}

func verifyRelease(dir, arch, pin string) (*Bundle, error) {
	dir = filepath.Clean(dir)
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() {
		return nil, errors.New("the release root must be an existing directory, not a link")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	b := &Bundle{root: root}
	if err := b.verify(arch, pin); err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("release verification: %w", err)
	}
	return b, nil
}

func (b *Bundle) verify(arch, pin string) error {
	raw, err := b.readRegular(manifestName, maxManifest)
	if err != nil {
		return errors.Join(updates.ErrManifestUnreadable, err)
	}
	if pin != "" && digest(raw) != pin {
		return errors.New("unpacked manifest SHA-256 does not match the archive manifest")
	}
	b.raw = raw
	if err := decodeManifest(raw, &b.manifest); err != nil {
		return err
	}
	if !versionPattern.MatchString(b.Version) || !commitPattern.MatchString(b.Commit) {
		return errors.New("invalid release version or commit")
	}
	if _, rev, dev := strings.Cut(b.Version, "-dev."); dev && strings.TrimSuffix(rev, "+dirty") != b.Commit {
		return errors.New("development release version does not match its commit")
	}
	// A build with uncommitted changes says so in its version, its flag and the
	// digest of those changes, or in none of them.
	if b.Dirty != strings.HasSuffix(b.Version, "+dirty") || b.Dirty == (b.DirtyDigest == "") || b.DirtyDigest != "" && !hashPattern.MatchString(b.DirtyDigest) {
		return errors.New("the manifest and version disagree about uncommitted changes in the build")
	}
	// Allow an absent toolchain only for manifests from the original installer.
	if b.GoVersion != "" && !goVersionPattern.MatchString(b.GoVersion) {
		return errors.New("invalid release Go version")
	}
	if b.OS != "linux" || !supportedArch(arch) || b.Arch != arch {
		return fmt.Errorf("the release must target linux/%s; use the archive for this architecture", arch)
	}
	if err := b.manifest.validateAgent(); err != nil {
		return err
	}
	for _, file := range required {
		if _, ok := b.Files[file]; !ok {
			return fmt.Errorf("release is missing %s in the manifest", file)
		}
	}
	if _, present := b.Files["vernimp-updater"]; present {
		for _, name := range updateRequired {
			if _, ok := b.Files[name]; !ok {
				return fmt.Errorf("update-capable release is missing %s", name)
			}
		}
	}
	dirs := map[string]bool{".": true}
	folded := make(map[string]string)
	for name, hash := range b.Files {
		if !releasePath(name) || !hashPattern.MatchString(hash) {
			return errors.New("invalid release file path or digest")
		}
		for p := name; p != "."; p = path.Dir(p) {
			key := strings.ToLower(p)
			if other, ok := folded[key]; ok && other != p {
				return errors.New("release paths differ only by case")
			}
			folded[key] = p
			if p != name {
				dirs[p] = true
			}
		}
	}
	seen := 0
	total := 0
	err = fs.WalkDir(b.root.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if !dirs[name] {
				return fmt.Errorf("unexpected release directory %q", name)
			}
			return nil
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("release entry %q is not a regular file", name)
		}
		if name == manifestName {
			return nil
		}
		if _, ok := b.Files[name]; !ok {
			return fmt.Errorf("unexpected release file %q", name)
		}
		data, err := b.read(name)
		if err != nil {
			return err
		}
		total += len(data)
		if total > maxBundle {
			return errors.New("release exceeds its size limit")
		}
		seen++
		if name == "VERSION" && string(bytes.TrimSpace(data)) != b.Version {
			return errors.New("VERSION does not match the manifest")
		}
		if (name == "vernimpd" || name == "vernimp-installer" || name == "vernimp-updater") && !isStaticLinuxELF(data, arch) {
			return fmt.Errorf("%s is not a static linux/%s executable", name, arch)
		}
		if name == AgentBinary && !windowsAMD64(data) {
			return errors.New("release agent is not a windows/amd64 executable")
		}
		if agentArch := linuxAgentArch(name); agentArch != "" && !isStaticLinuxELF(data, agentArch) {
			return fmt.Errorf("%s is not a static linux/%s executable", name, agentArch)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if seen != len(b.Files) {
		return errors.New("files listed in the release manifest are missing")
	}
	return nil
}

func isStaticLinuxELF(data []byte, arch string) bool {
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return false
	}
	defer f.Close()
	machine := elf.EM_X86_64
	if arch == "arm64" {
		machine = elf.EM_AARCH64
	}
	if f.Class != elf.ELFCLASS64 || f.Data != elf.ELFDATA2LSB || f.Machine != machine || f.Type != elf.ET_EXEC || f.Entry == 0 {
		return false
	}
	load := false
	for _, p := range f.Progs {
		if p.Type == elf.PT_INTERP || p.Type == elf.PT_DYNAMIC {
			return false
		}
		if p.Type == elf.PT_LOAD {
			load = true
		}
	}
	return load
}

func (b *Bundle) read(name string) ([]byte, error) {
	if name == manifestName {
		return b.raw, nil
	}
	data, err := b.readRegular(name, maxFile)
	if err != nil {
		return nil, err
	}
	if digest(data) != b.Files[name] {
		return nil, fmt.Errorf("SHA-256 mismatch for %q: %w", name, updates.ErrAsset)
	}
	return data, nil
}

func (b *Bundle) readRegular(name string, limit int64) ([]byte, error) {
	for dir := path.Dir(name); dir != "."; dir = path.Dir(dir) {
		st, err := b.root.Lstat(dir)
		if err != nil || !st.IsDir() {
			return nil, fmt.Errorf("release parent %q is not a real directory", dir)
		}
	}
	st, err := b.root.Lstat(name)
	if err != nil || !st.Mode().IsRegular() || st.Size() > limit {
		return nil, fmt.Errorf("release entry %q is not a bounded regular file", name)
	}
	f, err := openReleaseFile(b.root, name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(st, opened) || !singleLink(f) {
		return nil, fmt.Errorf("release entry %q changed or has links", name)
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, fmt.Errorf("could not read bounded release file %q", name)
	}
	return data, nil
}
