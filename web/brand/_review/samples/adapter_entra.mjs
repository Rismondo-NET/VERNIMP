export async function liveRoutes({ get }) {
  const entraConnection = (await get('/api/v1/connection-profiles')).connectionProfiles.find((p) => p.adapter === 'entra-appproxy');
  return [
    ['settings-connection-entra', `consumers/connections/${entraConnection.id}`],
  ];
}
