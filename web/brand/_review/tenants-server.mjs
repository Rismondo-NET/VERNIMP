// A stand-in for the server of an installation with tenants: it serves the real console and keeps invented tenants in
// memory, with suspensions, deletions and answers that get lost. 127.0.0.1 only.
import { createServer } from 'node:http';
import { existsSync, readFileSync } from 'node:fs';
import { extname, join, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../../static/', import.meta.url));
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.woff2': 'font/woff2', '.json': 'application/json' };
const DAY = 24 * 3600e3, MB = 1024 ** 2;
const NAMES = ['Aldermoor Logistics', 'Birchwood Clinic', 'Calder & Finch', 'Dunmore Foods', 'Eastvale Schools', 'Fenwick Print', 'Glenhaven Hotels', 'Harrowgate Bank', 'Ivybridge Water', 'Juniper Labs',
  'Kestrel Aviation', 'Larkspur Media', 'Marlowe Insurance', 'Northgate Rail', 'Oakhurst Dental', 'Pinecrest Energy', 'Quarrystone Works', 'Ravenscar Ports', 'Silverdale Care', 'Thornbury Council',
  'Umberfield Farms', 'Vantage Optics', 'Westmere University', 'Yarrow Pharmacy', 'Zephyr Cloud', 'Ashcombe Law', 'Brindle Motors', 'Copperfield Retail', 'Drayton Security', 'Elmstead Housing',
  'Foxglove Travel', 'Greystone Mining', 'Hollybank Vets', 'Inverdale Fishing Cooperative and Harbour Authority of the Northern Islands', 'Jarrow Steel', 'Kingsley Theatre', 'Lindale Textiles', 'Mossgate IT', 'Netherby Brewery'];

export function tenantServer(count, { now = Date.now } = {}) {
  const at = (offset) => new Date(now() + offset).toISOString();
  const active = (id, name, i) => ({ id, name, state: 'active', isDefault: false, backupRetentionDays: [90, 30, 0][i % 3], networks: i % 2 ? [{ network: `10.${i}.0.0/24`, environment: 'production', connections: true }] : [],
    dnsServers: [], assignmentRevision: 'r' + i, createdAt: at(-(400 - i) * DAY), stateSince: at(-(400 - i) * DAY), open: true,
    administrators: [['mara.lind', 'joel.voss'], ['tess.holm'], ['ops.desk', 'mara.lind', 'ida.berg', 'noah.falk']][i % 3], administratorGroups: i % 5 === 1 ? ['Directory administrators'] : [],
    certificates: { count: 12 + (i * 37) % 260, expired: 0, due: i % 7 === 3 ? 2 : 0, nextExpiryAt: at((9 + (i * 11) % 70) * DAY) }, openProblems: i % 11 === 5 ? 3 : 0,
    databaseBytes: Math.round((40 + (i * 53) % 700) * MB), backupBytes: Math.round((200 + (i * 91) % 4000) * MB), backupArchives: 14 + i % 9, lastBackupAt: at(-(5 + i % 20) * 3600e3) });
  const tenants = [{ ...active('main', 'Hallam Managed Services', 0), isDefault: true, networks: undefined, dnsServers: undefined, assignmentRevision: undefined, administratorGroups: [] },
    ...Array.from({ length: count - 1 }, (_, i) => NAMES[i] || `Customer ${i + 1}`).map((name, i) => active(`ten_${(i + 1).toString(16).padStart(24, '0')}`, name, i + 1))];
  const [, a, b, c, d, , f] = tenants;
  if (count > 6) {
    Object.assign(a, { certificates: { ...a.certificates, expired: 1, due: 3 }, openProblems: 2 });
    Object.assign(b, { state: 'suspended', open: false, stateSince: at(-12 * DAY), certificates: { count: 48, expired: 2, due: 3, nextExpiryAt: at(4 * DAY) } });
    Object.assign(c, { certificates: undefined, openProblems: undefined, open: false, closedReason: 'Its database could not be verified. Restore the tenant from a backup or contact support with the audit log.' });
    Object.assign(d, { state: 'deleting', open: false, stateSince: at(-3 * DAY), change: { kind: 'deleting', endsAt: at(27 * DAY) } });
    Object.assign(f, { administrators: [], administratorGroups: [], lastBackupAt: null });
    tenants.push({ id: 'ten_00000000000000000000dead', name: '', formerName: 'Oldbridge Catering', state: 'deleted', isDefault: false, backupRetentionDays: 0, stateSince: at(-40 * DAY), createdAt: at(-500 * DAY), open: false,
      administrators: [], administratorGroups: [], databaseBytes: 0, backupBytes: 310 * MB, backupArchives: 9, lastBackupAt: null });
  }
  const state = { active: 'main', csrf: 'csrf-1', wait: 30, tenants, sent: [], reads: 0, answered: 0, contents: {}, hold: null, lose: '', refuse: null, slow: 0, suspendFor: 6000 };
  const user = { id: 'usr_mara', role: 'admin', name: 'mara.lind', source: 'local' };
  function step() {
    for (const t of tenants) {
      if (t.change?.kind === 'suspending') {
        const age = now() - t.began;
        t.change.work = { requests: age < state.suspendFor / 2 ? 1 : 0, runningJobs: age < state.suspendFor ? 2 : 0 };
        if (age > state.suspendFor) Object.assign(t, { state: 'suspended', stateSince: at(0), change: undefined });
      }
      if (t.opens && now() > t.opens) Object.assign(t, { open: true, opens: undefined });
    }
  }
  const session = () => {
    const mine = tenants.filter((t) => t.state === 'active').map(({ id, name }) => ({ id, name }));
    return { user, csrfToken: state.csrf, activeTenantId: state.active, tenantIds: mine.map((t) => t.id), tenants: mine, platformAdmin: true, serverTime: at(0), version: '0.0.0-review',
      closedTenants: tenants.filter((t) => t.closedReason).map((t) => t.id) };
  };
  const writes = {
    'tenants/state'({ id, previousState, state: to }) {
      const t = tenants.find((x) => x.id === id);
      const is = t.change?.kind === 'suspending' ? 'suspending' : t.state;
      if (id === state.active) return [409, { error: 'You are working in this tenant. Switch to another tenant first.' }];
      if (is !== previousState) return [409, { error: 'The state of this tenant changed in the meantime. Look at the list again.' }];
      if (is === 'active') Object.assign(t, { open: false, began: now(), change: { kind: 'suspending', endsAt: at(120e3), work: { requests: 1, runningJobs: 2 } } });
      else if (is === 'suspending') Object.assign(t, { open: true, change: undefined });
      else if (is === 'suspended') Object.assign(t, { state: 'active', stateSince: at(0), opens: now() + 1500 });
      else Object.assign(t, { state: 'suspended', stateSince: at(0), change: undefined });
      return [200, { id, state: is === 'active' ? 'suspending' : to, restartRequired: false }];
    },
    'tenants/delete'({ id, name, ownPassword }) {
      const t = tenants.find((x) => x.id === id);
      if (ownPassword !== 'review-password') return [403, { error: 'the password is wrong' }];
      if (t.state !== 'suspended' || t.name !== name) return [409, { error: 'This tenant changed in the meantime.' }];
      Object.assign(t, { state: 'deleting', stateSince: at(0), change: { kind: 'deleting', endsAt: at(state.wait * DAY) } });
      return [200, { id, state: 'deleting', dueAt: t.change.endsAt }];
    },
    'tenants/rename'({ id, previousName, name }) {
      const t = tenants.find((x) => x.id === id);
      if (tenants.some((x) => x !== t && x.name === name) || t.name !== previousName) return [409, { error: 'The registry changed or the name is in use. Reload the tenant list.' }];
      t.name = name;
      return [200, { id, name }];
    },
    'tenants/retention'({ id, days }) { tenants.find((x) => x.id === id).backupRetentionDays = days; return [200, { id, backupRetentionDays: days }]; },
    'tenants/deletion-wait'({ days }) { state.wait = days; return [200, { deletionWaitDays: days }]; },
    'tenants/networks/review': () => [200, { revision: 'rev', stops: '', narrows: '', othersNarrow: '', unresolved: 0, othersUnresolved: 0, installation: 0, unchecked: false, removed: { networks: [], dnsServers: [] } }],
    'tenants/networks'({ id, networks, dnsServers }) { Object.assign(tenants.find((x) => x.id === id), { networks, dnsServers }); return [200, { id, networks, dnsServers, restartRequired: false }]; },
    'tenants/create'({ name, backupRetentionDays }) {
      if (tenants.some((x) => x.name === name)) return [409, { error: 'A tenant with this name exists already.' }];
      const id = 'ten_' + String(tenants.length).padStart(24, 'c');
      tenants.push({ ...active(id, name, 2), backupRetentionDays, open: false, opens: now() + 1500, networks: [], administrators: ['mara.lind'], certificates: { count: 0, expired: 0, due: 0, nextExpiryAt: null }, openProblems: 0,
        databaseBytes: 900 * 1024, backupBytes: 0, backupArchives: 0, lastBackupAt: null, createdAt: at(0), stateSince: at(0) });
      return [201, { id, name, state: 'active', backupRetentionDays, restartRequired: false }];
    },
    'session/switch'({ tenantId }) { state.active = tenantId; state.csrf += 'x'; return [200, session()]; },
  };
  const reads = {
    session, tenants: () => ({ tenants: tenants.map(({ opens, began, ...t }) => t), deletionWaitDays: state.wait }), alerts: () => ({ alerts: [] }), 'installation/alerts': () => ({ alerts: [] }), health: () => ({ status: 'ok' }),
    users: () => ({ users: [{ ...user, role: 'admin', state: 'active' }, { id: 'usr_tess', name: 'tess.holm', role: 'operator', source: 'local' }], platformEntries: [{ name: 'mara.lind', at: at(-3600e3) }, { name: 'joel.voss', at: at(-2 * DAY) }] }),
    'settings/access-policy': () => ({ revision: 1, requests: { enabled: true }, windowsDestinations: { enabled: true }, preauthorization: { enabled: false }, adoption: { enabled: true }, unassigned: { enabled: false }, windowsHosts: [], windowsGroups: [], rules: [] }),
    certificates: () => ({ certificates: [] }),
  };
  const server = createServer(async (request, response) => {
    const path = new URL(request.url, 'http://127.0.0.1').pathname;
    const reply = (code, body) => { response.writeHead(code, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }); response.end(JSON.stringify(body)); };
    if (path.startsWith('/api/v1/')) {
      const name = path.slice(8);
      step();
      if (request.method === 'GET') {
        if (/^tenants\/[^/]+\/contents$/.test(name)) return state.contents ? reply(200, { certificates: { count: 48, expired: 2, due: 3 }, work: { waitingJobs: 3, unconfirmedJobs: 1 }, hosts: 12, targets: 21, connections: 4, authorities: 1, enrollmentProfiles: 2, ...state.contents }) : reply(503, { error: 'The tenant cannot be read now.' });
        if (name === 'tenants') {
          state.reads++;
          const { hold } = state;
          if (hold) { // This answer has the state of now and arrives late.
            const old = structuredClone(reads.tenants());
            state.hold = null;
            await hold;
            return reply(200, old);
          }
        }
        if (state.fail === name) return reply(500, { error: 'The registry could not be read.' });
        return reads[name] ? reply(200, reads[name]()) : reply(404, { error: 'not in this review' });
      }
      let text = '';
      for await (const chunk of request) text += chunk;
      state.sent.push({ name, body: JSON.parse(text || '{}') });
      if (state.slow) await new Promise((done) => setTimeout(done, state.slow));
      state.answered++;
      const [code, body] = state.refuse?.[name] || writes[name]?.(JSON.parse(text)) || [404, { error: 'not in this review' }];
      if (state.lose === name) { state.lose = ''; response.writeHead(code, { 'Content-Type': 'application/json' }); response.write('{'); return setTimeout(() => request.socket.destroy(), 20); }
      return reply(code, body);
    }
    const file = join(root, normalize(path === '/' ? 'index.html' : path));
    if (!file.startsWith(join(root)) || !existsSync(file)) { response.writeHead(path === '/cause-labels.js' ? 200 : 404, { 'Content-Type': TYPES['.js'] }); return response.end(''); }
    response.writeHead(200, { 'Content-Type': TYPES[extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-store' });
    response.end(readFileSync(file));
  });
  return new Promise((done) => server.listen(0, '127.0.0.1', () => done({ url: `http://127.0.0.1:${server.address().port}`, state, stop: () => { server.closeAllConnections(); server.close(); } })));
}
