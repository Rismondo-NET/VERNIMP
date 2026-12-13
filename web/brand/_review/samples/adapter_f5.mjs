export async function liveRoutes({ get }) {
  const { adapters } = await get('/api/v1/adapters');
  const adapter = adapters.find((item) => item.type === 'f5_bigip');
  const binding = adapter?.binding_kinds.find((item) => item.kind === 'client-ssl');
  if (adapter?.display_name !== 'F5 BIG-IP' || !adapter.capabilities.receives_private_key
      || binding?.params.join(',') !== 'profile' || binding.endpoint_optional) {
    throw new Error('BIG-IP is missing its connection or client SSL binding form data');
  }
  return [['settings-connection-f5', 'consumers/connections/new']];
}
