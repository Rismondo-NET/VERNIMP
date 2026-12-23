// Historical test evidence for the setup editors. No capability, policy or
// current service state can be inferred from these notes. See docs/RUNBOOK.md.
(() => {
  'use strict';
  const V = window.Vernimp;
  const simulated = 'Simulated delivery only. Test a complete renewal on a separate system first.';
  const device = new Map([
    ...['f5_bigip', 'flytimp', 'kubernetes', 'netscaler', 'opnsense', 'packetfence', 'panos', 'proxmox-ve', 'proxmox-backup',
      'proxmox-mail', 'redfish', 'vcenter', 'azure-key-vault', 'aws-acm']
      .map(id => [id, simulated]),
    ...['truenas', 'truenas-core'].map(id => [id, 'Production delivery reported for TrueNAS. Edition unconfirmed. Simulated tests cover this edition.']),
    ['fortios', 'Production delivery reported. Tested on FortiOS 8.0.3 for import and selection. Rollback was simulated.'],
    ['entra-appproxy', 'Production delivery reported. Tested with Microsoft Graph beta for upload, selection and thumbprint read-back.'],
    ['hostagent', 'Tests vary by service. Check the service when you add a binding.'],
  ]);
  const service = new Map([
    ['rdgw', 'Production delivery reported. Lab tested on Windows Server 2025 for delivery, live checks and rollback.'],
    ['nginx', 'Lab tested on Linux for delivery and live checks. Rollback was tested after a failed configuration test, before reload.'],
    ['ldaps', 'Production delivery reported. Setup and recovery were tested with simulations. Check the certificate on port 636 after delivery.'],
  ]);
  for (const kind of ['http_sys_app', 'reporting_services', 'sql_server', 'wap', 'wmsvc']) service.set(kind, simulated);
  // DNS providers carry their own help and test notes in the server's catalogue (/dns-providers).
  V.evidence = { device, service };
})();
