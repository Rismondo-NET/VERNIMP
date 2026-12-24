// GET /systems and /systems/{id} for walks with invented answers. A walk describes a consumer or a host; the system
// follows from them, with every service not seen yet.

/** What GET /systems/{id} says about a consumer, a host, or a consumer on a host. */
export function systemAnswer(host, consumer, connectionId = host?.connection_profile_id) {
  const id = host?.id || connectionId || consumer.id, name = consumer?.name || host.hostname;
  const places = (consumer?.bindings || []).map((b) => {
    const e = b.endpoints?.[0], newest = b.versions?.[0];
    return { bindingId: b.id, label: b.label || b.kind, ...(e && { endpoint: `${e.host}:${e.port}` }), certificate: { id: b.certificateId, name: b.certificateName }, system: { id, name },
      consumerId: consumer.id, seen: 'never', currentVersion: newest?.number || 0, servedVersion: 0, servedNotAfter: null, checkedAt: null, attemptedAt: null, chainResult: '', installedVersion: 0, installedAt: null };
  });
  return { id, name, type: host ? 'VERNIMP agent' : consumer.adapter || consumer.adapterType, via: host ? 'agent' : 'direct', environment: (host || consumer).environment, paused: !!consumer?.paused,
    status: { level: 'grey', code: places.length ? 'not_seen' : 'unused' }, certificates: places.length, servedNotAfter: null, lastCheckedAt: null, consumers: consumer ? [{ id: consumer.id, name: consumer.name }] : [],
    ...(connectionId && { connectionId }), ...(host && { hostId: host.id, agent: { state: host.state, version: host.agent_version } }), places, incidents: [] };
}

/** The rule that answers for the systems, from the other rules of the walk. */
export function systemRule(rules) {
  const read = (path) => {
    const answer = rules.find((r) => r.match('https://console.example.test/api/v1/' + path, 'GET'))?.fulfill;
    return answer && [undefined, 200].includes(answer.code) ? answer.body : null;
  };
  const all = () => ({ consumers: read('consumers')?.consumers || [], hosts: (read('hosts')?.hosts || []).filter((h) => h.state !== 'revoked'), profiles: read('connection-profiles')?.connectionProfiles || [] });
  const system = (host, consumer) => {
    const { profiles } = all(), wanted = (host || consumer)[host ? 'connection_profile_id' : 'connectionProfileId'];
    return systemAnswer(host, consumer, profiles.some((p) => p.id === wanted) ? wanted : '');
  };
  let path = '';
  return { match: (url, method) => method === 'GET' && /^\/api\/v1\/systems(\/|$)/.test(path = new URL(url).pathname),
    get fulfill() {
      const { consumers, hosts } = all(), id = path.split('/')[4];
      const on = (h) => consumers.find((c) => c.connectionProfileId && c.connectionProfileId === h.connection_profile_id);
      if (!id) return { body: { systems: [...hosts.map((h) => system(h, on(h))), ...consumers.filter((c) => !hosts.some((h) => on(h) === c)).map((c) => system(null, c))].map(({ places, incidents, ...row }) => row) } };
      const consumer = read('consumers/' + id), host = read('hosts/' + id) || (consumer && hosts.find((h) => h.connection_profile_id && h.connection_profile_id === consumer.connectionProfileId));
      if (!consumer && !host) return { code: 404, body: { error: 'not found' } };
      const used = consumer || on(host);
      return { body: system(host, used && (read('consumers/' + used.id) || used)) };
    } };
}
