(() => {
  'use strict';
  const V = window.Vernimp;
  const { register } = V.causes;

  // Where the device addresses of each environment are corrected. There is no
  // console page for them: they are installation configuration on the server.
  const listStep = (c) => {
    const env = c?.evidence?.environment;
    const how = env === 'production' ? 'to the production device addresses with vernimp-installer reconfigure'
      : env === 'lab' ? 'to lab_networks in the server configuration and restarts the service'
        : env === 'staging' ? 'to staging_device_networks in the server configuration and restarts the service'
          : 'to the device addresses of this environment';
    return `If the device belongs to this environment, an administrator of the VERNIMP server adds its network ${how}. If it belongs to another environment, choose that one. Then try again.`;
  };
  const entry = (icon, short, text) => ({ icon, short, step: (c) => ({ text: typeof text === 'function' ? text(c) : text, want: '' }) });

  register({
    device_name_unresolved: entry('unreachable', 'the management host did not resolve',
      'Check the spelling of the management host, or enter the device’s IP address. A name that only answers through multicast DNS, such as a .local name, may not resolve on the server.'),
    device_addresses_not_configured: entry('refused', 'no device addresses are configured for this environment', listStep),
    device_address_outside_environment: entry('refused', 'the management host is outside the device addresses', listStep),
    device_address_partly_outside: entry('refused', 'an address of the management host is outside the device addresses',
      (c) => `Every address of the name counts, IPv6 included. Remove the extra address from DNS, use a name or address that has only addresses inside the list, or list that network too. ${listStep(c)}`),
    device_address_not_private: entry('refused', 'the management host has a public address', 'Lab devices must use private addresses. Choose another environment, or use the device’s private address.'),
    device_address_loopback: entry('refused', 'the management host is this server itself',
      (c) => c?.evidence?.environment === 'lab'
        ? 'For a system on this same computer, turn on Allow a loopback address. The loopback network must also be in lab_networks in the server configuration. Otherwise enter the device’s own address.'
        : 'Enter the device’s own address. Only a lab connection may use a loopback address.'),
    device_address_blocked: entry('refused', 'the management host points to an address VERNIMP never contacts',
      'Enter the device’s routable address. A device address list cannot allow link-local, multicast, shared or platform addresses.'),
  });
})();
