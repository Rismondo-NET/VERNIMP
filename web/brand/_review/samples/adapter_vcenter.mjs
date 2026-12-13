export async function liveRoutes({ get }) {
  const { adapters } = await get('/api/v1/adapters');
  const adapter = adapters.find(({ type }) => type === 'vcenter');
  const binding = adapter?.binding_kinds?.[0];
  if (adapter?.display_name !== 'VMware vCenter' || binding?.kind !== 'machine-ssl'
    || !binding.endpoint_from_target || !binding.affects_control_channel || !adapter.capabilities?.apply_observe_only) {
    throw new Error('The vCenter manifest does not describe the Machine SSL target form.');
  }
  return [];
}
