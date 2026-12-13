package installer

import (
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strings"
)

// Manifest shape and releasePath from v0.1.17, commit
// d9712dd6475fc2a9c6ebfd15a2d05ac2e4ba2853, internal/installer/release.go.
// Keep this independent of the current inventory and manifest rules.
type manifestV0117 struct {
	Version      string            `json:"version"`
	AgentVersion string            `json:"agent_version,omitempty"`
	Commit       string            `json:"commit"`
	GoVersion    string            `json:"go_version"`
	OS           string            `json:"os"`
	Arch         string            `json:"arch"`
	Files        map[string]string `json:"files"`
	Dirty        bool              `json:"dirty,omitempty"`
	DirtyDigest  string            `json:"dirty_digest,omitempty"`
}

var v0117PortablePath = regexp.MustCompile(`^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$`)
var v0117Required = []string{
	"VERSION", "vernimpd", "vernimp-installer", "deploy/install.sh", "deploy/vernimpd.service",
	"deploy/vernimpd-backup.service", "deploy/vernimpd-backup.timer", "web/static/index.html", "web/brand/brand.json",
}
var v0117UpdateRequired = []string{
	"vernimp-updater", "deploy/vernimp-updater.service", "deploy/vernimp-updater.path",
	"deploy/vernimp-update-backup.service", "deploy/vernimp-update-restore.service",
}

func v0117ReleasePath(name string) bool {
	if !fs.ValidPath(name) || !v0117PortablePath.MatchString(name) || name == "." || strings.Contains(name, "/.vernimp-write-") {
		return false
	}
	if slices.Contains(v0117Required, name) || slices.Contains(v0117UpdateRequired, name) || name == "vernimp-agent.exe" {
		return true
	}
	return strings.HasPrefix(name, "web/static/") || strings.HasPrefix(name, "web/brand/") && !strings.HasPrefix(name, "web/brand/_review/") ||
		name == "deploy/vernimpd.example.json" || name == "deploy/vernimpd.hardening.conf"
}

// CheckV0117Bridge is a release-build gate. The bundle has already checked
// that its manifest is the complete, exact inventory of the staged tree.
func (b *Bundle) CheckV0117Bridge() error {
	var legacy manifestV0117
	if err := decode(b.raw, &legacy); err != nil {
		return fmt.Errorf("v0.1.17 bridge manifest: %w", err)
	}
	for _, name := range append(slices.Clone(v0117Required), v0117UpdateRequired...) {
		if _, ok := b.Files[name]; !ok {
			return fmt.Errorf("v0.1.17 bridge is missing %q", name)
		}
	}
	for name := range b.Files {
		if !v0117ReleasePath(name) {
			return fmt.Errorf("v0.1.17 bridge does not accept %q", name)
		}
	}
	return nil
}
