export async function liveRoutes({ get }) {
  const { adapters } = await get('/api/v1/adapters');
  const adapter = adapters.find((item) => item.type === 'netscaler');
  const binding = adapter?.binding_kinds.find((item) => item.kind === 'sslcertkey');
  if (adapter?.display_name !== 'Citrix NetScaler ADC' || !adapter.capabilities.receives_private_key
      || binding?.params.join(',') !== 'certkey' || binding.endpoint_optional) {
    throw new Error('NetScaler is missing its connection or certkey binding form data');
  }
  return [['settings-connection-netscaler', 'consumers/connections/new']];
}
