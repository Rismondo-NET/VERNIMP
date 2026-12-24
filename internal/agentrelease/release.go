// Package agentrelease reads platform-specific agent artifacts from installed releases.
package agentrelease

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
)

const Binary = "vernimp-agent.exe"
const LinuxAMD64 = "vernimp-agent-linux-amd64"
const LinuxARM64 = "vernimp-agent-linux-arm64"
const MaxBinary = 32 << 20
const Directory = "/opt/vernimp/releases"

var official = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)
var development = regexp.MustCompile(`^0\.0\.0-dev\.[0-9a-f]{12}$`)
var releases = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})(-dev\.[0-9a-f]{40}(\+dirty)?)?$`)
var hashes = regexp.MustCompile(`^[a-f0-9]{64}$`)

func ValidVersion(version string) bool {
	return official.MatchString(version) || development.MatchString(version)
}
func ValidSHA256(digest string) bool { return hashes.MatchString(digest) }

type Artifact struct {
	Release  string
	Version  string
	SHA256   string
	Platform string
}

// BinaryName is the release manifest entry of a platform's agent executable.
func BinaryName(platform string) string {
	switch platform {
	case "":
		return Binary
	case "linux-amd64":
		return LinuxAMD64
	case "linux-arm64":
		return LinuxARM64
	default:
		return ""
	}
}

// Catalog's root is the installer-owned directory. A checkout or an older
// installed release makes no agent artifact available. Root writes the
// verified detached signature of a release as <release>.sig.json beside the
// release directory; see Proof.
type Catalog struct {
	Directory string
	Current   string
}

func Running() Catalog {
	exe, err := os.Executable()
	if err != nil {
		return Catalog{}
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		return Catalog{}
	}
	dir := filepath.Dir(exe)
	if filepath.Dir(dir) != Directory || filepath.Base(exe) != "vernimpd" {
		return Catalog{}
	}
	return Catalog{Directory: Directory, Current: filepath.Base(dir)}
}

func (c Catalog) open(release string) (*os.Root, error) {
	if c.Directory == "" || !releases.MatchString(release) {
		return nil, os.ErrNotExist
	}
	dir := filepath.Join(c.Directory, release)
	st, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return nil, errors.New("installed release must be a directory")
	}
	return os.OpenRoot(dir)
}

func openFile(root *os.Root, name string, limit int64) (*os.File, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("invalid agent release file")
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	current, err := f.Stat()
	if err != nil || !os.SameFile(info, current) {
		_ = f.Close()
		return nil, errors.New("agent release file changed")
	}
	return f, nil
}

func read(root *os.Root, name string, limit int64) ([]byte, error) {
	f, err := openFile(root, name, limit)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(data)) > limit {
		err = errors.New("agent release file exceeds size limit")
	}
	return data, err
}

func metadata(root *os.Root, release, platform string) (Artifact, error) {
	data, err := read(root, "release-manifest.json", 1<<20)
	if err != nil {
		return Artifact{}, err
	}
	var m struct {
		Version string            `json:"version"`
		Agent   string            `json:"agent_version"`
		Files   map[string]string `json:"files"`
	}
	if json.Unmarshal(data, &m) != nil || m.Version != release {
		return Artifact{}, errors.New("invalid installed release manifest")
	}
	name := BinaryName(platform)
	hash := m.Files[name]
	if name == "" || (hash == "" && (platform != "" || m.Agent == "")) {
		return Artifact{}, os.ErrNotExist
	}
	if !ValidVersion(m.Agent) || !ValidSHA256(hash) {
		return Artifact{}, errors.New("invalid installed agent metadata")
	}
	return Artifact{Release: release, Version: m.Agent, SHA256: hash, Platform: platform}, nil
}

func (c Catalog) Latest() (Artifact, error) {
	return c.LatestFor("")
}

func (c Catalog) LatestFor(platform string) (Artifact, error) {
	root, err := c.open(c.Current)
	if err != nil {
		return Artifact{}, err
	}
	defer root.Close()
	return metadata(root, c.Current, platform)
}

// File is an installed agent executable whose SHA-256 was checked, at its first
// byte. It is sent from the open file: many slow downloads at once must not
// hold as many copies in memory.
type File struct {
	*os.File
	Size int64
}

func (c Catalog) Open(want Artifact) (*File, error) {
	root, err := c.open(want.Release)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	have, err := metadata(root, want.Release, want.Platform)
	if err != nil || have != want {
		return nil, errors.New("installed agent metadata changed")
	}
	f, err := openFile(root, BinaryName(want.Platform), MaxBinary)
	if err != nil {
		return nil, err
	}
	sum := sha256.New()
	size, err := io.Copy(sum, io.LimitReader(f, MaxBinary+1))
	if err == nil && (size > MaxBinary || hex.EncodeToString(sum.Sum(nil)) != have.SHA256) {
		err = errors.New("installed agent SHA-256 does not match the manifest")
	}
	if err == nil {
		_, err = f.Seek(0, io.SeekStart)
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return &File{f, size}, nil
}

func (c Catalog) Read(want Artifact) ([]byte, error) {
	f, err := c.Open(want)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data := make([]byte, f.Size)
	if _, err := io.ReadFull(f, data); err != nil {
		return nil, err
	}
	if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != want.SHA256 {
		return nil, errors.New("installed agent SHA-256 does not match the manifest")
	}
	return data, nil
}
