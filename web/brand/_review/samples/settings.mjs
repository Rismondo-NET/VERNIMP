export const sampleRoutes = [
  "settings/ca",
  "settings/acme",
  "settings/dns",
  "settings/dns/new",
  "consumers/connections/con_s1",
  "consumers/connections/con_s1/pins",
  "settings/trust",
  "settings/policy",
  "settings/users",
  "settings/signin",
  "settings/monitoring",
];

export function shapes({ production }) {
  return [
    ["policy", {}, '/api/v1/policy'],
    ["users", {}, '/api/v1/users'],
    ["signInConfig", {}, '/api/v1/auth/entra/config'],
    ["caProfiles", {}, '/api/v1/ca-profiles'],
    ["dnsProfiles", {}, '/api/v1/dns-profiles'],
    ["connectionProfiles", {}, '/api/v1/connection-profiles'],
    ["adapters", {}, '/api/v1/adapters'],
    ["dnsProviders", {}, '/api/v1/dns-providers'],
    ["connectionPins", { id: 'con_s1' }, `/api/v1/connection-profiles/${production.prodConnId}/pins`],
  ];
}

export function liveRoutes({ production }) {
  return [
    ['settings-ca', 'settings/ca'],
    ['settings-ca-new', 'settings/ca/new'],
    ['settings-acme', 'settings/acme'],
    ['settings-acme-new', 'settings/acme/new'],
    ['settings-dns', 'settings/dns'],
    ['settings-blackouts', 'settings/blackouts'],
    ['settings-secret-stores', 'settings/secret-stores'],
    ['settings-dns-new', 'settings/dns/new'],
    ['settings-scep', 'settings/scep'],
    ['settings-reports', 'settings/reports'],
    ['settings-devices', 'settings/devices'],
    ['connection', `consumers/connections/${production.prodConnId}`],
    ['connection-new', 'consumers/connections/new'],
    ['settings-policy', 'settings/policy'],
    ['settings-server', 'settings/server'],
    ['settings-tenants', 'settings/tenants'],
    ['settings-trust', 'settings/trust'],
    ['settings-users', 'settings/users'],
    ['settings-teams', 'settings/teams'],
    ['settings-users-new', 'settings/users/new'],
    ['settings-signin', 'settings/signin'],
    ['settings-backup', 'settings/backup'],
    ['settings-cleanup', 'settings/cleanup'],
    ['settings-monitoring', 'settings/monitoring'],
    ['settings-notifications', 'settings/notifications'],
    ['settings-connection-pins', `consumers/connections/${production.prodConnId}/pins`],
    ['settings-address', 'settings/address'],
    ['settings-updates', 'settings/updates'],
    ['settings-setup', 'settings/setup'],
  ];
}
