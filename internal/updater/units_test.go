package updater

import (
	"github.com/Rismondo-NET/VERNIMP/internal/installer"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func readUnit(t *testing.T, h managedHost, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(h.paths.units, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestInstallUnitsRefreshesOnlyChangedUnitsAndReloadsOnce(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, _, sys := testHost(t)
	old := makeRelease(t, h.paths.releases, "1.0.0", nil)
	newer := makeRelease(t, h.paths.releases, "2.0.0", map[string]string{"vernimpd.service": "[Service]\nUser=vernimp\nWorkingDirectory=/var/lib/vernimp\nStateDirectory=vernimp\nStateDirectoryMode=0750\nExecStart=/opt/vernimp/current/vernimpd -new-flag\n"})
	must(t, h.installUnits(t.Context(), "1.0.0", old))
	if sys.reloads != 1 {
		t.Fatalf("first install reloaded %d times", sys.reloads)
	}
	if got := readUnit(t, h, "vernimpd.service"); !strings.Contains(got, "ExecStart=/opt/vernimp/current/vernimpd\n") {
		t.Fatal(got)
	}
	must(t, h.installUnits(t.Context(), "1.0.0", old))
	if sys.reloads != 1 {
		t.Fatalf("an unchanged release reloaded systemd (%d)", sys.reloads)
	}
	must(t, h.installUnits(t.Context(), "2.0.0", newer))
	if sys.reloads != 2 || !strings.Contains(readUnit(t, h, "vernimpd.service"), "-new-flag") {
		t.Fatalf("the new unit was not installed (%d reloads)", sys.reloads)
	}
	if info, err := os.Stat(filepath.Join(h.paths.units, "vernimpd.service")); err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("unit mode %v: %v", info, err)
	}
	// The undo path installs the previous release's units again.
	must(t, h.installUnits(t.Context(), "1.0.0", old))
	if sys.reloads != 3 || strings.Contains(readUnit(t, h, "vernimpd.service"), "-new-flag") {
		t.Fatal("the old unit was not restored")
	}
}

func TestInstallUnitsRefusesATreeThatDoesNotMatchItsManifestOrDigest(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, _, sys := testHost(t)
	digest := makeRelease(t, h.paths.releases, "1.0.0", nil)
	if err := h.installUnits(t.Context(), "1.0.0", strings.Repeat("0", 64)); err == nil {
		t.Fatal("accepted a manifest digest the journal does not record")
	}
	must(t, os.WriteFile(filepath.Join(h.paths.releases, "1.0.0", "deploy", "vernimpd.service"), []byte("[Service]\nExecStart=/bin/evil\n"), 0o644))
	if err := h.installUnits(t.Context(), "1.0.0", digest); err == nil {
		t.Fatal("installed a unit whose content differs from the verified manifest")
	}
	if sys.reloads != 0 {
		t.Fatal("systemd reloaded after a refused unit")
	}
	if _, err := os.Stat(filepath.Join(h.paths.units, "vernimpd.service")); err == nil {
		t.Fatal("a refused unit was written")
	}
	if err := h.installUnits(t.Context(), "../1.0.0", digest); err == nil {
		t.Fatal("accepted a path as a version")
	}
}

func TestRenderUnitForACustomDataDirectory(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	data := []byte(defaultUnits["vernimpd-backup.service"])
	got, err := installer.RenderUnit("vernimpd-backup.service", data, "/srv/vernimp")
	must(t, err)
	for _, want := range []string{"WorkingDirectory=/srv/vernimp\n", "ReadWritePaths=/srv/vernimp\n", "-out /srv/vernimp/backups "} {
		if !strings.Contains(string(got), want) {
			t.Fatalf("missing %q in\n%s", want, got)
		}
	}
	if strings.Contains(string(got), "StateDirectory=vernimp") {
		t.Fatal("kept StateDirectory for a custom data directory")
	}
	same, err := installer.RenderUnit("vernimpd-backup.service", data, "/var/lib/vernimp")
	if err != nil || string(same) != string(data) {
		t.Fatal("changed a unit for the default data directory")
	}
	if _, err := installer.RenderUnit("vernimpd.service", []byte("[Service]\n"), "/srv/vernimp"); err == nil {
		t.Fatal("rendered a unit without the directives it replaces")
	}
}

func TestUnitRefreshInTheSwitchAndUndoPhases(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, inst, sys := testHost(t)
	prev := makeRelease(t, h.paths.releases, "1.0.0", nil)
	next := makeRelease(t, h.paths.releases, "2.0.0", map[string]string{"vernimp-updater.service": "[Service]\nExecStart=/opt/vernimp/vernimp-updater\nTimeoutStartSec=4h\n"})
	s := stepState(PhaseSwitch)
	s.PreviousManifest, s.Manifest = prev, next
	s.PublisherProof = signCandidate(*s.Candidate, next)
	if _, err := h.Step(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	if inst.link != "2.0.0" || !strings.Contains(readUnit(t, h, "vernimp-updater.service"), "4h") {
		t.Fatal("the switch did not install the candidate's units")
	}
	for _, phase := range []string{PhaseUndoLink, PhaseAbortStart} {
		s.Phase = phase
		if _, err := h.Step(t.Context(), s); err != nil {
			t.Fatal(err)
		}
		if inst.link != "1.0.0" || strings.Contains(readUnit(t, h, "vernimp-updater.service"), "4h") {
			t.Fatalf("%s did not put the previous release and its units back", phase)
		}
		s.Phase = PhaseSwitch
		if _, err := h.Step(t.Context(), s); err != nil {
			t.Fatal(err)
		}
	}
	if sys.reloads < 3 {
		t.Fatalf("only %d reloads", sys.reloads)
	}
	// A unit refresh that fails after the link moved is a failed switch.
	sys.failure["reload"] = errUnit
	s.Phase = PhaseUndoLink
	if _, err := h.Step(t.Context(), s); err == nil {
		t.Fatal("a failed reload went unnoticed")
	}
}
