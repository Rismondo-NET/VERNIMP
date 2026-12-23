package installer

// What a restore of separate tenants adds to that of an ordinary installation:
// a database for each tenant, the start records outside the data folder and the
// drop-in of the supervisor. Everything else is the same command.

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
)

// startRecordLimit is far above any start record.
const startRecordLimit = 64 << 20

// tenantFolders is the one layout of the installer.
func tenantFolders() app.TenantLaunch {
	return app.TenantLaunch{Attempt: tenantConversionDir, State: tenantRoot + "/state", Records: tenantRoot + "/records", External: tenantRoot + "/history", First: tenantRoot + "/first"}
}

// tenantTarget refuses a server on which separate tenants could not start.
func (c *command) tenantTarget(s *installState, m backup.Manifest, cfg app.Config) error {
	switch {
	case m.ServerVersion != s.Version:
		return otherVersion(m, s)
	case m.InstanceID == s.Instance:
		return errors.New("this server is the instance of the backup, from before its tenants were separated. Install VERNIMP on a new server and restore there")
	case s.Answers.DataDir != defaultData:
		return fmt.Errorf("separate tenants need the standard data folder %s. Install VERNIMP on a new server with that folder and restore there", defaultData)
	case cfg.KEKVersion > 1:
		return fmt.Errorf("separate tenants use key version 1. Remove kek_version from %s and run this command again", configPath)
	}
	for _, name := range []string{tenantRoot, tenantConversionDir, tenantLocalMarker} {
		if there, err := c.present(name); err != nil {
			return err
		} else if there {
			return fmt.Errorf("%s is left from an earlier conversion to separate tenants. Restore on a new server", name)
		}
	}
	if names, err := c.host.entries(tenantDropDir); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	} else if len(names) > 0 {
		return fmt.Errorf("%s holds settings of your own for the service. Separate tenants need their own there. Move them away and run this command again", tenantDropDir)
	}
	return nil
}

func otherVersion(m backup.Manifest, s *installState) error {
	return fmt.Errorf("this backup was made by VERNIMP %s, and this server has %s. Separate tenants are restored with the version of the backup only. Install %[1]s on a new server, restore there, and update it afterwards", quietControls(m.ServerVersion), s.Version)
}

func (c *command) sayTenants(tenants []backup.RestoredTenant) {
	if len(tenants) == 0 {
		return
	}
	c.say("\nTenants\n\n")
	closed, lost := false, false
	for _, t := range tenants {
		state := "complete"
		if t.State != "active" {
			state = "complete, " + t.State
		}
		if t.Problem != "" {
			state, closed, lost = "NOT RESTORED: "+t.Problem, true, lost || t.Problem != backup.LeftOut
		}
		c.say("   %s: %s\n", quietControls(t.Name), state)
	}
	if closed {
		c.say("\nA tenant that is not restored stays closed on this server, and it cannot be added later.\n")
	}
	if lost {
		c.say("If you have an intact copy of the archive that is missing or damaged, stop here, put it\nin the folder of the backup and run this command again.\n")
	}
}

// hand gives everything in a folder to the service account.
func (c *command) hand(dir string, service owner) error {
	names, err := c.host.entries(dir)
	if err != nil {
		return err
	}
	for _, name := range names {
		name = path.Join(dir, name)
		mode := fs.FileMode(0o600)
		if st, err := c.host.inspect(name); err != nil {
			return err
		} else if st.mode.IsDir() {
			if err := c.hand(name, service); err != nil {
				return err
			}
			mode = 0o700
		}
		if err := c.host.metadata(name, mode, service); err != nil {
			return err
		}
	}
	return nil
}

// placeTenants copies the start records to their folders and installs the
// drop-in. They can lie on another file system than the data. An interrupted
// run does the same again.
func (c *command) placeTenants(ctx context.Context, from string, service owner) error {
	if there, err := c.present(from); err != nil || !there {
		return err
	}
	if err := c.host.write(tenantLocalMarker, []byte(tenantLocalContent), 0o644, rootOwner); err != nil {
		return err
	}
	for _, dir := range []string{tenantRoot, tenantBackupRoot} {
		if err := c.host.mkdir(dir, 0o750, owner{0, service.gid}); err != nil {
			return err
		}
	}
	folders := []string{tenantConversionDir}
	for _, name := range tenantLocalDirs() {
		folders = append(folders, tenantRoot+"/"+name)
	}
	for _, dir := range folders {
		if err := c.copyRecords(from+dir, dir, service); err != nil {
			return fmt.Errorf("the start records could not be put into %s: %w", dir, err)
		}
	}
	if err := c.host.mkdir(tenantDropDir, 0o755, rootOwner); err != nil {
		return err
	}
	if err := c.host.write(tenantDrop, []byte(tenantDropText(true)), 0o644, rootOwner); err != nil {
		return err
	}
	return c.host.control(ctx, "daemon-reload", "")
}

// copyRecords fills a folder while root owns it and hands it over last, so one
// that belongs to the service account is complete.
func (c *command) copyRecords(from, to string, service owner) error {
	if st, err := c.host.inspect(to); err == nil && st.owner == service {
		return nil
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := c.host.mkdir(to, 0o700, rootOwner); err != nil {
		return err
	}
	names, err := c.host.entries(from)
	if err != nil {
		return err
	}
	for _, name := range names {
		source, target := path.Join(from, name), path.Join(to, name)
		st, err := c.host.inspect(source)
		if err != nil {
			return err
		}
		if st.mode.IsDir() {
			if err := c.copyRecords(source, target, service); err != nil {
				return err
			}
			continue
		}
		data, err := c.host.read(source, startRecordLimit)
		if err != nil {
			return err
		}
		if err := c.host.write(target, data, 0o600, service); err != nil {
			return err
		}
	}
	return c.host.metadata(to, 0o700, service)
}
