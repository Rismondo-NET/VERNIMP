package installer

import (
	"strings"
	"testing"
)

var dirtyCommit = strings.Repeat("c", 40)

// dirtyRelease is a development build that included uncommitted changes.
func dirtyRelease(t *testing.T, base string) string {
	t.Helper()
	d, m := testRelease(t, "amd64")
	m.Version, m.Commit = base+"-dev."+dirtyCommit+"+dirty", dirtyCommit
	m.Dirty, m.DirtyDigest = true, strings.Repeat("d", 64)
	m.Files["VERSION"] = digest([]byte(m.Version + "\n"))
	writeTestFile(t, d, "VERSION", []byte(m.Version+"\n"))
	writeTestFile(t, d, manifestName, jsonFile(m))
	return d
}

func TestManifestKeepsVersionFlagAndDigestOfUncommittedChangesTogether(t *testing.T) {
	t.Parallel()
	good := dirtyRelease(t, "1.2.4")
	b, err := VerifyRelease(good, "amd64")
	require(t, err)
	if !b.Dirty || b.DirtyDigest != strings.Repeat("d", 64) || b.Version != "1.2.4-dev."+dirtyCommit+"+dirty" {
		t.Fatalf("a dirty manifest was not read as dirty: %+v", b.manifest)
	}
	b.Close()
	for name, alter := range map[string]func(*manifest){
		"flag without suffix":    func(m *manifest) { m.Version = "1.2.4-dev." + dirtyCommit },
		"suffix without flag":    func(m *manifest) { m.Dirty = false },
		"flag without digest":    func(m *manifest) { m.DirtyDigest = "" },
		"digest without flag":    func(m *manifest) { m.Dirty, m.Version = false, "1.2.4-dev."+dirtyCommit },
		"malformed digest":       func(m *manifest) { m.DirtyDigest = "xyz" },
		"suffix on a final":      func(m *manifest) { m.Version = "1.2.4+dirty" },
		"commit does not match":  func(m *manifest) { m.Commit = strings.Repeat("e", 40) },
		"suffix with other text": func(m *manifest) { m.Version = "1.2.4-dev." + dirtyCommit + "+dirty2" },
	} {
		t.Run(name, func(t *testing.T) {
			d := dirtyRelease(t, "1.2.4")
			raw, err := readFileForTest(d + "/" + manifestName)
			require(t, err)
			var m manifest
			require(t, decode(raw, &m))
			alter(&m)
			m.Files["VERSION"] = digest([]byte(m.Version + "\n"))
			writeTestFile(t, d, "VERSION", []byte(m.Version+"\n"))
			writeTestFile(t, d, manifestName, jsonFile(m))
			if b, err := VerifyRelease(d, "amd64"); err == nil {
				b.Close()
				t.Fatal("accepted an inconsistent manifest")
			}
		})
	}
	// A clean manifest has neither field: its bytes are what they were before.
	clean, _ := testRelease(t, "amd64")
	raw, err := readFileForTest(clean + "/" + manifestName)
	require(t, err)
	if strings.Contains(string(raw), "dirty") {
		t.Fatal("a clean manifest mentions the dirty fields")
	}
}

func TestVerifyReleaseShowsADirtyBuild(t *testing.T) {
	t.Parallel()
	d := dirtyRelease(t, "1.2.4")
	archive, sum := testArchive(t, d, "amd64")
	clean, _ := testRelease(t, "amd64")
	cleanArchive, cleanSum := testArchive(t, clean, "amd64")
	h := fresh(t)
	for _, tc := range []struct {
		name string
		args []string
		want bool
	}{
		{"archive only", []string{"verify-release", "--archive", archive, "--expect-sha256", sum}, true},
		{"unpacked", []string{"verify-release", "--archive", archive, "--expect-sha256", sum, "--release", d}, true},
		{"clean archive", []string{"verify-release", "--archive", cleanArchive, "--expect-sha256", cleanSum}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := runHost(h, "", tc.args...)
			require(t, err)
			if strings.Contains(out, "DIRTY BUILD") != tc.want || tc.want && !strings.Contains(out, strings.Repeat("d", 64)) {
				t.Fatalf("dirty status wrong in %q", out)
			}
		})
	}
}

func TestOnlyALabInstallationTakesADirtyRelease(t *testing.T) {
	t.Parallel()
	dirty := dirtyRelease(t, "1.2.4")
	t.Run("fresh install needs the declaration", func(t *testing.T) {
		h := fresh(t)
		out, err := runHost(h, "\n\n\n", "install", "--release", dirty)
		if err == nil || len(h.writes) != 0 || !strings.Contains(err.Error(), "--allow-dirty") {
			t.Fatalf("installed uncommitted bytes under a commit's name: %v %v", err, h.writes)
		}
		if out, err := runHost(h, "", "preflight", "--release", dirty); err == nil || !strings.Contains(out, "STOP") || !strings.Contains(out, "uncommitted") {
			t.Fatalf("preflight did not stop: %v\n%s", err, out)
		}
		_ = out
	})
	t.Run("the declaration records a lab installation", func(t *testing.T) {
		h := fresh(t)
		out, err := runHost(h, "\n\n\n", "install", "--release", dirty, "--allow-dirty")
		require(t, err)
		if s := recordedState(t, h); !s.AllowDirty || !strings.HasSuffix(s.Version, "+dirty") {
			t.Fatalf("lab installation not recorded: %+v", s)
		}
		if out, err := runHost(h, "", "status"); err != nil || !strings.Contains(out, "Lab installation") || !strings.Contains(out, "uncommitted") {
			t.Fatalf("status does not show it: %v\n%s", err, out)
		}
		c := &command{host: h}
		s, err := c.state()
		require(t, err)
		if !s.AllowDirty {
			t.Fatal("the lab record is not in root's state")
		}
		if !(&UpdateHost{state: s}).Lab() {
			t.Fatal("the updater cannot see the installer-recorded lab declaration")
		}
		_ = out
	})
	t.Run("a production installation refuses it, flag or not", func(t *testing.T) {
		h := fresh(t)
		installHost(t, h, releaseVersion(t, "1.2.3", ""))
		if s := recordedState(t, h); s.AllowDirty || (&UpdateHost{state: &s}).Lab() {
			t.Fatal("an ordinary install was recorded as a lab installation")
		}
		_, err := runHost(h, "", "uninstall")
		require(t, err)
		before := len(h.writes)
		for _, args := range [][]string{{"install", "--release", dirty}, {"install", "--release", dirty, "--allow-dirty"}} {
			if _, err := runHost(h, "", args...); err == nil || !strings.Contains(err.Error(), "not installed as a lab installation") || len(h.writes) != before {
				t.Fatalf("a production installation took a dirty release (%v): %v", args, err)
			}
		}
		c := &command{host: h}
		s, err := c.state()
		require(t, err)
		if s.AllowDirty {
			t.Fatal("production reported as lab")
		}
	})
	t.Run("the flag on a clean release does not make a lab installation", func(t *testing.T) {
		h := fresh(t)
		out, err := runHost(h, "\n\n\n", "install", "--release", releaseVersion(t, "1.2.3", ""), "--allow-dirty")
		require(t, err)
		if s := recordedState(t, h); s.AllowDirty {
			t.Fatalf("a clean install with the flag was recorded as a lab installation: %+v", s)
		}
		_ = out
	})
	t.Run("a lab installation moves between dirty and clean releases", func(t *testing.T) {
		h := fresh(t)
		_, err := runHost(h, "\n\n\n", "install", "--release", dirtyRelease(t, "1.2.4"), "--allow-dirty")
		require(t, err)
		_, err = runHost(h, "", "uninstall")
		require(t, err)
		installHost(t, h, releaseVersion(t, "1.2.4", dirtyCommit))
		if s := recordedState(t, h); s.Version != "1.2.4" || !s.AllowDirty {
			t.Fatalf("clean release over a lab installation: %+v", s)
		}
	})
}
