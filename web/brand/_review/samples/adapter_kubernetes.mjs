export async function liveRoutes({ get }) {
  const { adapters } = await get('/api/v1/adapters');
  const adapter = adapters.find(({ type }) => type === 'kubernetes');
  const binding = adapter?.binding_kinds?.[0];
  if (adapter?.display_name !== 'Kubernetes' || adapter.connection || adapter.binding_kinds.length !== 1 || adapter.snippets?.length !== 2
    || binding.kind !== 'tls-secret' || binding.params?.join() !== 'namespace,secret_name' || binding.listed !== 'TLS secret'
    || binding.snippets?.length !== 2 || !binding.endpoint_optional || !adapter.capabilities?.requires_trusted_ca) {
    throw new Error('The Kubernetes manifest does not describe the TLS secret target form.');
  }
  return [['kubernetes-target-form', 'consumers/connections/new']];
}
