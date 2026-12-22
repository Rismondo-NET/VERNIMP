// Package units holds the optional service definitions compiled into the installer.
package units

// Tenant is the supervised service override. The archive's file inventory
// must remain readable by earlier installers and updaters.
const Tenant = `# Opt-in Linux test installation only. See docs/RUNBOOK.md.
# Keep the service name so the systemd credential path stays the same.
[Unit]
RequiresMountsFor=/srv/vernimp
BindsTo=srv-vernimp.mount
After=srv-vernimp.mount
AssertPathIsMountPoint=/srv/vernimp

[Service]
ExecStart=
ExecStartPre=/opt/vernimp/current/vernimpd tenant-check-start -config /etc/vernimp/vernimpd.json -authority /srv/vernimp/authority
ExecStart=/opt/vernimp/current/vernimpd tenant-supervisor -config /etc/vernimp/vernimpd.json -authority /srv/vernimp/authority
ReadWritePaths=
ReadWritePaths=/srv/vernimp/authority /srv/vernimp/history /srv/vernimp/first /srv/vernimp/records
Restart=no
KillMode=mixed
TimeoutStartSec=150s
TimeoutStopSec=330s
`

// TenantLocal is the supervised service override for a tenant installation
// whose storage the installer provisioned on the local filesystem, recorded
// by the root-owned marker /etc/vernimp/tenant-local. It requires no mount
// of its own; an installation without that marker keeps Tenant unchanged.
const TenantLocal = `# Linux installation with local tenant storage. See docs/RUNBOOK.md.
# Keep the service name so the systemd credential path stays the same.
[Unit]
RequiresMountsFor=/srv/vernimp
AssertPathIsDirectory=/srv/vernimp/authority
AssertPathExists=/etc/vernimp/tenant-local

[Service]
ExecStart=
ExecStartPre=/opt/vernimp/current/vernimpd tenant-check-start -config /etc/vernimp/vernimpd.json -authority /srv/vernimp/authority
ExecStart=/opt/vernimp/current/vernimpd tenant-supervisor -config /etc/vernimp/vernimpd.json -authority /srv/vernimp/authority
ReadWritePaths=
ReadWritePaths=/srv/vernimp/authority /srv/vernimp/history /srv/vernimp/first /srv/vernimp/records
Restart=no
KillMode=mixed
TimeoutStartSec=150s
TimeoutStopSec=330s
`
