// Historical test evidence for the services of a host. No capability, policy or
// current service state can be inferred from these notes. See docs/RUNBOOK.md.
(() => {
  'use strict';
  const V = window.Vernimp;
  const simulated = 'Simulated delivery only. Test a complete renewal on a separate system first.';
  const service = new Map([
    ['rdgw', 'Production delivery reported. Lab tested on Windows Server 2025 for delivery, live checks and rollback.'],
    ['nginx', 'Lab tested on Linux for delivery and live checks. Rollback was tested after a failed configuration test, before reload.'],
    ['ldaps', 'Production delivery reported. Setup and recovery were tested with simulations. Check the certificate on port 636 after delivery.'],
    ['nps', 'Lab tested on Windows Server 2025 for delivery, renewal and roll back. VERNIMP cannot check a sign-in: connect one device after the first delivery.'],
  ]);
  for (const kind of ['adfs', 'exchange', 'http_sys_app', 'reporting_services', 'sql_server', 'wap', 'wmsvc']) service.set(kind, simulated);
  // DNS providers carry their own help and test notes in the server's catalogue (/dns-providers).
  V.evidence = { service };
})();
