(() => {
  'use strict';
  const V = window.Vernimp;
  const { register, plain } = V.causes;

  register({
    disk_space: plain('alert', 'the server is running out of disk space', 'Free space on the named volume or enlarge it. Move verified backups off the server first. The alert closes by itself.'),
    platform_admin_needed: plain('lock', 'only a platform administrator can do this', 'Ask a platform administrator. The console of all tenants uses this certificate, so an administrator of one tenant cannot change it, deliver it or take out its key.'),
    tenant_network_missing: plain('unreachable', 'a network is not assigned to this tenant', 'Ask the platform administrator to assign the network to this tenant, or change the address. The alert closes by itself.'),
    tenant_files_remain: plain('alert', 'the files of a deleted tenant could not be removed', 'Correct the named reason on the server. VERNIMP tries again every minute, and the alert closes by itself.'),
    tenant_unavailable: plain('alert', 'the tenant is closed', 'Keep the database files as they are. Follow “A tenant stays closed after a start” in the runbook. Restart the service, unless the reason in Settings → Tenants says that the tenant opens by itself.'),
  });
})();
