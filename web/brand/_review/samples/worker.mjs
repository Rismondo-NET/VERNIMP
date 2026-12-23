export async function liveRoutes({ get }) {
  const aHost = (await get('/api/v1/hosts')).hosts.find((h) => h.state === 'active');
  return [
    ['agents', 'agents'],
    ['computer', `hosts/${aHost.id}`],
  ];
}
