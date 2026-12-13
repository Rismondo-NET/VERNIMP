package updater

import (
	"errors"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/installer"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

func TestPreparedManifestMustMatchTagCommitAndVersion(t *testing.T) {
	c := updates.Candidate{Version: "2.0.0", Commit: strings.Repeat("a", 40)}
	b := new(installer.Bundle)
	b.Version, b.Commit, b.Files = c.Version, c.Commit, map[string]string{"vernimp-updater": strings.Repeat("b", 64)}
	if err := matchRelease(b, c); err != nil {
		t.Fatal(err)
	}
	b.Commit = strings.Repeat("c", 40)
	if err := matchRelease(b, c); !errors.Is(err, updates.ErrRelease) {
		t.Fatal("accepted a manifest from another tag commit")
	}
	b.Commit, b.Version = c.Commit, "3.0.0"
	if err := matchRelease(b, c); !errors.Is(err, updates.ErrRelease) {
		t.Fatal("accepted a manifest with another version")
	}
}

func TestPreparedReleaseBuiltFromUncommittedChangesIsNeverTaken(t *testing.T) {
	c := updates.Candidate{Version: "2.0.0", Commit: strings.Repeat("a", 40)}
	b := new(installer.Bundle)
	b.Version, b.Commit, b.Files = c.Version, c.Commit, map[string]string{"vernimp-updater": strings.Repeat("b", 64)}
	b.Dirty, b.DirtyDigest = true, strings.Repeat("d", 64)
	if err := matchRelease(b, c); !errors.Is(err, updates.ErrRelease) {
		t.Fatal("a release built from uncommitted changes was accepted", err)
	}
	b.Dirty, b.DirtyDigest = false, ""
	if err := matchRelease(b, c); err != nil {
		t.Fatal("a clean release was refused", err)
	}
}
