// Review tool: the state that a walk starts from, made through the API of the real server, so that a walk
// which looks at one area does not have to click its way there first.

const fail = (what, r) => { throw new Error(`${what} answered ${r.status}: ${JSON.stringify(r.body)}`); };

/** A certificate, issued and delivered to the lab firewall, seen live. It needs the profiles "Lab CA", "Lab DNS" and "Lab firewall". */
export async function seedDelivered({ api, get, wait, server, ADMIN }) {
  const must = async (method, path, body) => {
    const r = await api.call(method, path, body);
    return r.status < 300 ? r.body : fail(`${method} ${path}`, r);
  };
  const named = async (path, key, name) => (await get(path))[key].find((x) => x.name === name).id;
  const names = [`*.lab.${server.zone}`, `lab.${server.zone}`];
  const { id: certificateId } = await must('POST', '/api/v1/certificates', { name: 'Lab wildcard', names, environment: 'lab', keyPolicy: 'ecdsa-p256',
    caProfileId: await named('/api/v1/ca-profiles', 'caProfiles', 'Lab CA'), dnsProfileId: await named('/api/v1/dns-profiles', 'dnsProfiles', 'Lab DNS') });
  const connectionId = await named('/api/v1/connection-profiles', 'connectionProfiles', 'Lab firewall');
  const { id } = await must('POST', '/api/v1/system-setups', { connectionProfileId: connectionId, plan: { certificateId, unattended: false, names,
    places: [{ kind: 'system.global/admin-server-cert', params: {}, endpoints: [{ host: server.device.host, port: server.device.port, sni: `fw.lab.${server.zone}` }] }] } });
  const path = `/api/v1/system-setups/${id}`;
  // Each answer names the review that the next approval or the next step belongs to.
  let now = await get(path);
  for (let step = 0; step < 4 && (step === 0 || now.needs === 'approval'); step++) {
    if (now.needs === 'approval') await must('POST', '/api/v1/approvals', { setupId: id, revision: now.review.revision, password: ADMIN.password });
    now = await must('POST', `${path}/continue`, { revision: now.review.revision });
  }
  let last;
  try {
    await wait(async () => { last = await get(path); return last.state === 'finished'; }, 'the seeded certificate to be delivered', 90000);
  } catch (error) {
    throw new Error(`${error.message}: ${JSON.stringify(last && { state: last.state, needs: last.needs, steps: last.steps })}`);
  }
  const consumer = (await get('/api/v1/consumers')).consumers.find((c) => c.connectionProfileId === connectionId || c.name === 'Lab firewall');
  return { certificateId, connectionId, consumerId: consumer.id };
}

/** A production certificate, not issued yet, and a production system on the second device double. */
export async function seedProduction({ api, dev, server }) {
  const must = async (method, path, body) => {
    const r = await api.call(method, path, body);
    return r.status < 300 ? r.body : fail(`${method} ${path}`, r);
  };
  const { device, dnsProviderId } = server.production;
  const ca = (await must('GET', '/api/v1/ca-profiles')).caProfiles.find((x) => x.name === 'Lab CA');
  const dns = await must('POST', '/api/v1/dns-profiles', { name: 'Production DNS', provider: dnsProviderId, zones: [server.zone], credential: { management_url: server.dns.managementUrl, dns_address: server.dns.dnsAddress } });
  const cert = await must('POST', '/api/v1/certificates', { name: 'Production shop', names: [`shop.${server.zone}`], environment: 'production', keyPolicy: 'ecdsa-p256', caProfileId: ca.id, dnsProfileId: dns.id });
  const connection = await must('POST', '/api/v1/connection-profiles', { name: 'Production firewall lab double', adapter: server.adapterType, host: device.host, port: device.port, environment: 'lab', pins: [device.pin], token: device.token, allowLoopback: true });
  const consumer = await must('POST', '/api/v1/consumers', { name: 'Production firewall', adapter: server.adapterType, connectionProfileId: connection.id });
  const legacy = await dev.control('POST', '/fixture/legacy-production-consumer?' + new URLSearchParams({ consumer: consumer.id }));
  if (!legacy?.ok) throw new Error('could not seed the production system');
  return { prodDnsId: dns.id, prodCertId: cert.id, prodConnId: connection.id, prodConsumerId: consumer.id };
}

/** The same with the certificate issued, and delivered to the production system. Every step has its own approval. */
export async function seedProductionDelivered(c) {
  const { api, get, wait, server, ADMIN } = c;
  const production = await seedProduction(c);
  const must = async (method, path, body) => {
    const r = await api.call(method, path, body);
    return r.status < 300 ? r.body : fail(`${method} ${path}`, r);
  };
  const approve = async (question) => {
    const { named } = await must('POST', '/api/v1/approvals/preview', question);
    await must('POST', '/api/v1/approvals', { kind: 'single_use', action: question.action, objects: named, password: ADMIN.password });
  };
  const { prodCertId: certificateId, prodConsumerId: consumerId } = production, { device } = server.production;
  const place = { certificateId, kind: 'system.global/admin-server-cert', params: {} };
  await approve({ action: 'pair', certificateId, consumerId, bindingKind: place.kind, bindingParams: place.params });
  const { id: bindingId } = await must('POST', `/api/v1/consumers/${consumerId}/bindings`, { ...place, firstDelivery: 'hold', endpoints: [{ host: device.host, port: device.port, sni: `shop.${server.zone}` }] });
  await approve({ action: 'issue', certificateId });
  await must('POST', `/api/v1/certificates/${certificateId}/issue`);
  await wait(async () => (await get(`/api/v1/certificates/${certificateId}`)).versions.length > 0, 'the production certificate to be issued', 60000);
  const { id: versionId } = (await get(`/api/v1/certificates/${certificateId}`)).versions[0];
  await approve({ action: 'deliver', certificateId, consumerId, bindingId, versionId });
  await must('POST', `/api/v1/consumers/${consumerId}/deploy`, { bindingId, versionNumber: 1 });
  await wait(async () => (await get('/api/v1/deployments')).deployments.find((d) => d.consumerId === consumerId)?.state === 'succeeded', 'the production certificate to be delivered', 90000);
  return production;
}
