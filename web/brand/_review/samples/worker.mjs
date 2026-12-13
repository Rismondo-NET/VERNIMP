export async function liveRoutes({ get }) {
  const aHost = (await get('/api/v1/hosts')).hosts.find((h) => h.state === 'active');
  return [
    ['hosts', 'hosts'],
    ['host', `hosts/${aHost.id}`],
  ];
}
