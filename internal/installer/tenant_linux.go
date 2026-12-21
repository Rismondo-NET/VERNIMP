package installer

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

var _ tenantHost = linuxHost{}

func (h linuxHost) tenantCheck(ctx context.Context) error {
	// Bind the embedded drop-in to the same installation whose manifest
	// and server were just checked. Never mix installer and runtime versions.
	self, err := os.Stat("/proc/self/exe")
	if err != nil {
		return errTenantLayout
	}
	installer, err := os.Stat(current + "/vernimp-installer")
	if err != nil || !os.SameFile(self, installer) {
		return errTenantLayout
	}
	// No password, secret or caller-supplied argument. The preflight uses
	// the service identity and its own temporary systemd credential.
	run, cancel := clock.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	cmd, err := hostCommand(run, "/usr/bin/systemd-run", tenantProbeArgs()...)
	if err != nil {
		return err
	}
	return cmd.Run()
}

func (h linuxHost) tenantManager(ctx context.Context, installed bool) bool {
	raw, err := nativeCommand(ctx, "/usr/bin/systemctl", "show", "--all", "--property=DropInPaths,NeedDaemonReload", "--", "vernimpd.service")
	return err == nil && tenantManagerState(raw, installed)
}

func (h linuxHost) publishTenant(data []byte) error {
	if h.trustedParent(tenantDropDir) != nil {
		return errTenantWrite
	}
	if _, err := h.inspect(tenantDropDir); errors.Is(err, fs.ErrNotExist) {
		if os.Mkdir(tenantDropDir, 0755) != nil || syncDirectory(unitDir) != nil {
			return errTenantWrite
		}
	} else if err != nil {
		return errTenantWrite
	}
	if h.trustedParent(tenantDrop) != nil {
		return errTenantWrite
	}
	entries, err := h.entries(tenantDropDir)
	if err != nil || len(entries) != 0 {
		return errTenantWrite
	}
	return h.writeWithRename(tenantDrop, data, 0644, rootOwner, h.renameNoReplace)
}
