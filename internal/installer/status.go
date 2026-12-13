package installer

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"path"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

func (c *command) repairSource(s *installState, arch string) (*Bundle, error) {
	dir := path.Join(releases, s.Version)
	if err := c.host.trustedParent(path.Join(dir, manifestName)); err != nil {
		return nil, err
	}
	b, err := c.host.installedBundle(dir, arch)
	if err != nil {
		return nil, err
	}
	if b.Digest() != s.Manifest {
		b.Close()
		return nil, errors.New("installed release does not match the recorded manifest; do not repair from it")
	}
	return b, nil
}

func (c *command) statusDrift(ctx context.Context, s *installState, arch string, link fileState, linkErr error) error {
	drift := false
	report := func(name, what string) {
		c.say("Drift: %s: %s\n", name, what)
		drift = true
	}
	check := func(name string, kind, mode fs.FileMode, own owner) bool {
		st, err := c.host.inspect(name)
		if errors.Is(err, fs.ErrNotExist) {
			report(name, "missing")
			return false
		}
		if err != nil || st.mode.Type() != kind || (kind == 0 && st.links != 1) {
			report(name, "cannot inspect safely or unexpected file type/link count")
			return false
		}
		if chmodBits(st.mode) != mode {
			c.say("Drift: %s: mode %s (%#o), expected %#o\n", name, chmodBits(st.mode), st.mode.Perm(), mode)
			drift = true
		}
		if st.owner != own {
			c.say("Drift: %s: owner %d:%d, expected %d:%d\n", name, st.owner.uid, st.owner.gid, own.uid, own.gid)
			drift = true
		}
		return true
	}
	checkContent := func(name string, data []byte) {
		if got, err := c.host.read(name, maxFile); err != nil || !bytes.Equal(got, data) {
			report(name, "content differs or cannot be read safely")
		}
	}
	if linkErr != nil || link.mode&fs.ModeSymlink == 0 || link.target != path.Join("releases", s.Version) || link.owner != rootOwner {
		report(current, "expected a root-owned link to the recorded release")
	}
	if err := c.managedUnits(ctx); err != nil {
		report(unitDir, err.Error())
	}
	if err := c.checkDataIdentity(s.Answers.DataDir, s); err != nil {
		report(s.Answers.DataDir, err.Error())
	}
	if service, found, err := c.host.account(ctx); err != nil || !found {
		report(account, "service account is missing or unsafe")
	} else {
		confOwner := owner{0, service.gid}
		check(configDir, fs.ModeDir, 0o750, confOwner)
		check(configPath, 0, 0o640, confOwner)
		check(s.Answers.DataDir, fs.ModeDir, 0o750, service)
		if slices.Contains(s.Files, "vernimp-updater") {
			check(updates.Directory, fs.ModeDir, 0o750, confOwner)
			check(path.Join(updates.Directory, updates.Inbox), fs.ModeDir, 0o700, service)
			c.statusRuntime(service, report, checkContent, check)
		}
		if s.Forced && check(forcedPath, 0, 0o640, confOwner) {
			checkContent(forcedPath, []byte(overrideMarker))
		}
	}
	check(caPath, 0, 0o644, rootOwner)
	dir := path.Join(releases, s.Version)
	b, err := c.repairSource(s, arch)
	if err != nil {
		report(releases, "recorded release cannot be verified; repair cannot use it")
		for _, name := range []string{optDir, releases, dir} {
			check(name, fs.ModeDir, 0o755, rootOwner)
		}
	} else {
		defer b.Close()
		if b.Files["vernimp-updater"] != "" && check(UpdaterExecutable, 0, 0o755, rootOwner) {
			if data, err := b.read("vernimp-updater"); err != nil {
				report(UpdaterExecutable, "cannot read the recorded updater executable")
			} else {
				checkContent(UpdaterExecutable, data)
			}
		}
		dirs := map[string]bool{optDir: true, releases: true, dir: true}
		for _, name := range append(releaseInventory(b), manifestName) {
			p := path.Join(dir, name)
			check(p, 0, executable(name), rootOwner)
			for parent := path.Dir(p); parent != dir; parent = path.Dir(parent) {
				dirs[parent] = true
			}
		}
		names := make([]string, 0, len(dirs))
		for name := range dirs {
			names = append(names, name)
		}
		slices.Sort(names)
		for _, name := range names {
			check(name, fs.ModeDir, 0o755, rootOwner)
		}
	}
	for _, name := range units {
		if b != nil && b.Files["deploy/"+name] == "" && slices.Contains(units[3:], name) {
			continue
		}
		if err := c.host.trustedParent(unitDir + name); err != nil {
			report(unitDir+name, "unit parent is not trusted")
			continue
		}
		if !check(unitDir+name, 0, 0o644, rootOwner) || b == nil {
			continue
		}
		data, err := plannedUnit(b, name, s.Answers.DataDir)
		if err != nil {
			report(unitDir+name, "cannot render the recorded unit")
		} else {
			checkContent(unitDir+name, data)
		}
	}
	if drift {
		return errors.New("installation drift found; review the findings before running repair")
	}
	return nil
}
