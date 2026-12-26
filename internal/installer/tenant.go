package installer

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"path"
	"strings"

	serviceunits "github.com/Rismondo-NET/VERNIMP/internal/installer/units"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

const tenantUnit = serviceunits.Tenant

const (
	tenantRoot    = "/srv/vernimp"
	tenantDropDir = unitDir + "vernimpd.service.d"
	tenantDrop    = tenantDropDir + "/tenant.conf"

	// tenantLocalMarker records that the installer provisioned the tenant
	// storage on the local filesystem. Only the installer writes it.
	tenantLocalMarker  = configDir + "/tenant-local"
	tenantLocalContent = "local-v1\n"
)

var (
	errTenantDrop   = errors.New("cannot establish an ordinary service layout; do not use single-database maintenance on a tenant installation")
	errTenantLayout = errors.New("tenant service requires an intact standard installation, independent storage and stopped, disabled units; inspect the installation")
	errTenantWrite  = errors.New("tenant service installation incomplete or uncertain; keep services stopped and inspect the drop-in and effective unit")
)

type tenantHost interface {
	Host
	tenantCheck(context.Context) error
	tenantManager(context.Context, bool) bool
	publishTenant([]byte) error
}

func tenantProbeArgs() []string {
	return []string{
		"--quiet", "--wait", "--collect", "--unit=vernimp-tenant-check.service", "--service-type=exec",
		"--property=User=vernimp", "--property=Group=vernimp", "--property=UMask=0077",
		"--property=LoadCredential=kek:" + keyPath, "--property=WorkingDirectory=" + defaultData,
		"--property=RuntimeMaxSec=150s", "--property=TimeoutStopSec=15s",
		"--property=ProtectSystem=strict", "--property=ProtectHome=yes", "--property=PrivateTmp=yes",
		"--property=NoNewPrivileges=yes", "--property=CapabilityBoundingSet=",
		"--property=RestrictAddressFamilies=AF_UNIX", "--property=ReadWritePaths=" + defaultData + " " + tenantRoot + "/authority " + tenantRoot + "/history " + tenantRoot + "/first " + tenantRoot + "/records",
		"--", current + "/vernimpd", "tenant-check-start", "-config", configPath, "-authority", tenantRoot + "/authority",
	}
}

func tenantManagerState(raw string, installed bool) bool {
	drop := "DropInPaths="
	if installed {
		drop += tenantDrop
	}
	return raw == drop+"\nNeedDaemonReload=no" || raw == "NeedDaemonReload=no\n"+drop
}

// Ordinary maintenance knows only the single database. Do not let a repair,
// purge or update silently apply those assumptions to a supervised service.
// The caller holds the shared installer lock.
func (c *command) requireCombinedService() error {
	there, err := c.present(tenantDrop)
	if err != nil {
		return errors.New("cannot inspect " + tenantDrop + ". Check access to the service configuration with sudo systemctl cat vernimpd.service")
	}
	if there {
		return errTenantDrop
	}
	return nil
}

// The authority and all evidence beneath the mount are read by vernimpd as
// the service user, never by the installer running as root.
//
// With dropIn the supervisor drop-in must already be installed exactly as this
// installer would write it; without, it must be absent.
func (c *command) tenantLayout(ctx context.Context, h tenantHost, arch string, dropIn bool) bool {
	if !c.tenantInstallation(ctx, h, arch, dropIn) || h.trustedParent(tenantRoot+"/authority") != nil {
		return false
	}
	local, err := c.tenantLocal()
	if err != nil || !tenantVolume(h, local) {
		return false
	}
	if dropIn {
		return tenantDropIntact(h, local) && tenantStopped(ctx, h, true)
	}
	return noTenantDrop(h) && tenantStopped(ctx, h, false)
}

// tenantInstallation checks the standard installation a tenant service is
// built on: an installed stable release matching its record, the default
// database and credential paths and no update or name change in progress.
func (c *command) tenantInstallation(ctx context.Context, h tenantHost, arch string, dropIn bool) bool {
	journal := c.noInterruptedUpdate
	if dropIn {
		journal = c.noUpdatePhase
	}
	if ctx.Err() != nil || journal() != nil || h.trustedParent(tenantDropDir) != nil ||
		h.trustedParent(tenantRoot) != nil {
		return false
	}
	s, err := c.state()
	if err != nil || s == nil || s.Phase != installed || s.Forced || s.AllowDirty ||
		strings.Contains(s.Version, "-") || s.Answers.DataDir != defaultData {
		return false
	}
	names, err := c.readNames()
	if err != nil || names.Pending != nil {
		return false
	}
	cfg, err := c.retainedConfig()
	if err != nil || cfg.Database != defaultData+"/"+dbName || cfg.ServiceUser != account ||
		cfg.KEKFile != s.Answers.config().KEKFile || cfg.KEKSourceFile != keyPath || cfg.KEKVersion > 1 {
		return false
	}
	key, err := h.inspect(keyPath)
	if err != nil || !key.mode.IsRegular() || key.links != 1 || key.owner != rootOwner ||
		(chmodBits(key.mode) != 0600 && chmodBits(key.mode) != 0400) {
		return false
	}
	link, linkErr := h.inspect(current)
	if c.statusDrift(ctx, s, arch, link, linkErr) != nil {
		return false
	}
	for _, p := range []string{updates.Directory + "/stopped", updates.Directory + "/" + updates.HoldFile, path.Join(updates.Directory, updates.Inbox, updates.RequestFile)} {
		if _, e := h.inspect(p); !errors.Is(e, fs.ErrNotExist) {
			return false
		}
	}
	return true
}

// tenantVolume judges the storage root. Without the local marker it must be
// an independent mount, apart from its parent and the platform data. With
// the marker it must be a plain directory of the local filesystem with no
// mount at or below it, so the two layouts never mix.
func tenantVolume(h tenantHost, local bool) bool {
	volume, err := h.inspect(tenantRoot)
	if err != nil || !volume.mode.IsDir() || volume.owner.uid != 0 || volume.mode.Perm()&0022 != 0 {
		return false
	}
	parent, err := h.inspect(path.Dir(tenantRoot))
	if err != nil || !parent.mode.IsDir() {
		return false
	}
	if local {
		return parent.dev == volume.dev && h.checkMounts(tenantRoot) == nil
	}
	data, err := h.inspect(defaultData)
	return err == nil && data.mode.IsDir() && parent.dev != volume.dev && data.dev != volume.dev
}

// noTenantDrop accepts an absent or empty drop-in directory only.
func noTenantDrop(h tenantHost) bool {
	if _, e := h.inspect(tenantDropDir); !errors.Is(e, fs.ErrNotExist) {
		if e != nil || h.trustedParent(tenantDrop) != nil {
			return false
		}
		entries, e := h.entries(tenantDropDir)
		if e != nil || len(entries) != 0 {
			return false
		}
	}
	return true
}

// tenantDropText is the one drop-in this installer writes for a layout.
func tenantDropText(local bool) string {
	if local {
		return serviceunits.TenantLocal
	}
	return tenantUnit
}

// tenantDropBefore is the drop-in that earlier releases wrote for a layout.
func tenantDropBefore(local bool) string {
	if local {
		return serviceunits.TenantLocalBefore
	}
	return serviceunits.TenantBefore
}

// tenantDropIntact accepts only a drop-in published for the layout, byte for
// byte: the one of this installer or the one of the earlier releases. A local
// drop-in on a mounted layout, or the reverse, fails.
func tenantDropIntact(h tenantHost, local bool) bool {
	return tenantDropIs(h, tenantDropText(local)) || tenantDropIs(h, tenantDropBefore(local))
}

func tenantDropIs(h tenantHost, want string) bool {
	if h.trustedParent(tenantDrop) != nil {
		return false
	}
	entries, err := h.entries(tenantDropDir)
	if err != nil || len(entries) != 1 || entries[0] != path.Base(tenantDrop) {
		return false
	}
	got, err := h.readTrusted(tenantDrop, int64(len(want))+1, func(st fileState) error {
		if !st.mode.IsRegular() || st.links != 1 || st.owner != rootOwner || chmodBits(st.mode) != 0644 {
			return errTenantLayout
		}
		return nil
	})
	return err == nil && string(got) == want
}

// tenantLocal reports whether the root-owned marker records a local layout.
// A marker that is present but not exactly as written is an error.
func (c *command) tenantLocal() (bool, error) {
	if c.host.trustedParent(tenantLocalMarker) != nil {
		return false, errTenantLayout
	}
	raw, err := c.host.readTrusted(tenantLocalMarker, int64(len(tenantLocalContent))+1, func(st fileState) error {
		if !st.mode.IsRegular() || st.links != 1 || st.owner != rootOwner || chmodBits(st.mode) != 0644 {
			return errTenantLayout
		}
		return nil
	})
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil || string(raw) != tenantLocalContent {
		return false, errTenantLayout
	}
	return true, nil
}

func tenantStopped(ctx context.Context, h tenantHost, installed bool) bool {
	for _, name := range units {
		u, err := h.unit(ctx, name)
		if err != nil || u.load != "loaded" || u.active != "inactive" || u.fragment != unitDir+name {
			return false
		}
		switch name {
		case "vernimpd.service", "vernimpd-backup.timer", UpdaterPath, UpdaterService:
			if u.enabled != "disabled" {
				return false
			}
		default:
			if u.enabled != "static" {
				return false
			}
		}
	}
	return h.tenantManager(ctx, installed) && ctx.Err() == nil
}

func (c *command) tenantService(ctx context.Context, i systemInfo) (err error) {
	h, ok := c.host.(tenantHost)
	if !ok || !supportedArch(i.arch) || i.managerVersion < serviceDirectives["LoadCredential"] {
		return errTenantLayout
	}
	lock, err := h.lock()
	if err != nil {
		return err
	}
	defer func() {
		if lock.Close() != nil {
			err = errTenantWrite
		} else if err == nil {
			c.say("Tenant supervisor installed. The service remains disabled and stopped. Verify the effective unit and independent storage before starting it.\n")
		}
	}()
	return c.tenantServiceLocked(ctx, h, i.arch)
}

// tenantServiceLocked installs the drop-in of the recorded layout. The caller
// holds the installer lock.
func (c *command) tenantServiceLocked(ctx context.Context, h tenantHost, arch string) error {
	if !c.tenantLayout(ctx, h, arch, false) {
		return errTenantLayout
	}
	if h.tenantCheck(ctx) != nil {
		return errors.New("offline tenant start check failed or could not be confirmed; keep services stopped and inspect the original conversion records")
	}
	// A check can take time. Revalidate under the same installer lock before
	// publishing. The service runs its own preflight on every actual start.
	if !c.tenantLayout(ctx, h, arch, false) {
		return errTenantLayout
	}
	local, err := c.tenantLocal()
	if err != nil {
		return errTenantLayout
	}
	data := []byte(tenantDropText(local))
	if h.publishTenant(data) != nil || ctx.Err() != nil || h.trustedParent(tenantDrop) != nil {
		return errTenantWrite
	}
	got, err := h.readTrusted(tenantDrop, int64(len(data)), func(st fileState) error {
		if !st.mode.IsRegular() || st.links != 1 || st.owner != rootOwner || chmodBits(st.mode) != 0644 {
			return errTenantWrite
		}
		return nil
	})
	if err != nil || !bytes.Equal(got, data) || h.control(ctx, "daemon-reload", "") != nil || !tenantStopped(ctx, h, true) {
		return errTenantWrite
	}
	return nil
}
