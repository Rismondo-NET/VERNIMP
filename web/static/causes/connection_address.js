(() => {
  'use strict';
  const V = window.Vernimp;
  const { register } = V.causes;

  // A single IP can be added here. Network defaults stay on the server.
  const listStep = (c) => {
    const env = c?.evidence?.environment;
    const label = V.ui.ENVIRONMENTS[env] || 'this environment';
    return `If the device belongs in ${label}, review its private IPs here or in Settings → Device addresses. Otherwise choose the correct environment. Then try again.`;
  };
  const entry = (icon, short, text) => ({ icon, short, step: (c) => ({ text: typeof text === 'function' ? text(c) : text, want: '' }) });

  register({
    device_name_unresolved: entry('unreachable', 'the management host did not resolve',
      'Check the spelling of the management host, or enter the device’s IP address. A name that only answers through multicast DNS, such as a .local name, may not resolve on the server.'),
    device_addresses_not_configured: entry('refused', 'no device addresses are configured for this environment', listStep),
    device_address_outside_environment: entry('refused', 'the management host is outside the device addresses', listStep),
    device_address_partly_outside: entry('refused', 'an address of the management host is outside the device addresses',
      (c) => `Every address must be allowed, including IPv6. ${listStep(c)}`),
    device_address_not_private: entry('refused', 'the management host has a public address', 'Lab devices must use private addresses. Choose another environment, or use the device’s private address.'),
    device_address_loopback: entry('refused', 'the management host is this server itself',
      (c) => c?.evidence?.environment === 'lab'
        ? 'For a system on this same computer, turn on Allow a loopback address. The loopback network must also be in the lab networks under Settings → Server settings → Device networks. Otherwise enter the device’s own address.'
        : 'Enter the device’s own address. Only a lab connection may use a loopback address.'),
    device_address_blocked: entry('refused', 'the management host points to an address VERNIMP never contacts',
      'Enter the device’s routable address. A device address list cannot allow link-local, multicast, shared or platform addresses.'),
  });
})();
