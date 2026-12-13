export async function liveRoutes({ get }) {
  const { adapters } = await get('/api/v1/adapters');
  const panos = adapters.find((adapter) => adapter.type === 'panos');
  const kinds = Object.fromEntries(panos?.binding_kinds.map((kind) => [kind.kind, kind]) || []);
  if (panos?.display_name !== 'Palo Alto PAN-OS' || panos.connection ||
      !kinds['management-tls-profile']?.affects_control_channel ||
      kinds['ssl-tls-profile']?.affects_control_channel ||
      kinds['ssl-tls-profile']?.params?.join() !== 'name' ||
      kinds['inbound-inspection']?.params?.join() !== 'vsys,name') {
    throw new Error('The PAN-OS adapter manifest cannot populate the target and binding forms.');
  }
  return [['panos-target-form', 'consumers/connections/new']];
}
