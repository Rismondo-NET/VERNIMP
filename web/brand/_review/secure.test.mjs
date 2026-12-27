// "Add a certificate": what the flow works out from the server's answers, what the review says, and that one
// confirmation gives exactly the approvals the person has read. The flow runs in a browser in secure-flow.test.mjs; the
// server's part is in internal/lifecycle and internal/e2e (system_setup_test.go).
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const NOW = Date.parse('2026-12-13T10:00:00Z');
const DAY = 864e5;
const at = (days) => new Date(NOW + days * DAY).toISOString();
// Values made in the sandbox have its own prototypes.
const plain = (value) => JSON.parse(JSON.stringify(value));

function flow({ role = 'admin', scripts = [], history, answer = () => { throw new Error('unexpected call'); } } = {}) {
  const calls = [];
  const V = {
    views: {}, current: { data: {}, name: 'secure' }, settingsTitle: () => '',
    api: { isSample: () => false, keyed: () => () => 'key', call: async (name, options = {}) => { calls.push({ name, ...plain(options) }); return answer(name, options, calls); } },
    actions: { register: () => {} }, app: { session: { user: { role, source: 'local' } }, reload: () => {} },
    forms: { CANCELLED: Symbol('cancelled'), explain: (e) => e.message },
  };
  const ctx = vm.createContext({ window: { Vernimp: V }, location: { origin: 'https://console.example.test', pathname: '/', hash: '' }, URL, URLSearchParams, Intl, setTimeout, document: { querySelector: () => null },
    history, localStorage: { getItem: () => null, setItem: () => {} } });
  for (const script of ['ui', 'confirm', 'tables', 'model', 'pieces', 'causes', 'causes/generic', 'causes/setup', 'causes/windows_targets', 'approvals', 'views-certs', 'secure-model', 'views-secure', ...scripts])
    vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), ctx);
  V.ui.clock.now = () => NOW;
  V.api.ApiError = class extends Error {};
  // Lists count as lists only when they are made inside.
  const inside = (value) => vm.runInContext('JSON.parse', ctx)(JSON.stringify(value));
  return { V, calls, inside, logic: V.secureModel };
}

const admin = { kind: 'global/admin', description: 'Server certificate of the administrative HTTPS listener (system global)', affects_control_channel: true };
const portal = { kind: 'user/portal', description: 'Certificate of the sign-in portal', endpoint_optional: true };
const profile = { kind: 'profile/tls', description: 'TLS profile', params: ['entry'], endpoint_optional: true };
const adapter = { type: 'box', display_name: 'Box (REST)', capabilities: {}, binding_kinds: [admin, portal, profile] };
const connection = { id: 'con', adapter: 'box', name: 'Branch firewall', host: 'fw.example.test', port: 8443, environment: 'lab' };

test('a place is the same place however its parameters are ordered, and options are not part of it', () => {
  const { logic } = flow();
  assert.equal(logic.placeKey('iis', { site: 'A & B', port: '443', ip: '' }), logic.placeKey('iis', { port: '443', site: 'A & B', 'option.mode': 'Auto' }));
  assert.deepEqual(plain(logic.parseKey(logic.placeKey('iis', { site: 'A & B', port: '443' }))), { kind: 'iis', params: { port: '443', site: 'A & B' } });
});

test('a wildcard stands for exactly one label', () => {
  const { logic } = flow();
  for (const [pattern, name, want] of [['*.example.test', 'a.example.test', true], ['*.example.test', 'a.b.example.test', false], ['*.example.test', 'example.test', false],
    ['A.example.test', 'a.EXAMPLE.test', true], ['*.example.test', 'aexample.test', false]]) assert.equal(logic.covers(pattern, name), want, `${pattern} ${name}`);
});

test('places come with their certificate, who manages them and how the result is seen', () => {
  const { logic } = flow();
  const answer = { inventory: { objects: [{ name: 'old', fingerprint: 'AB', dns_names: ['fw.example.test'], not_after: at(5) }],
    bindings: { 'global/admin': ['old'], 'user/portal': ['gone'], 'profile/tls?entry=web+shop': [], 'other/kind': ['old'] } }, known: { ab: { selfSigned: true, certificateName: 'Old' } } };
  const places = plain(logic.connectionPlaces({ answer, adapter, connection, managed: [{ key: 'profile/tls?entry=web+shop', certificateName: 'Shop' }] }));
  assert.deepEqual(places.map((p) => [p.label, p.detail, p.certificate?.title ?? null, p.managed?.certificateName ?? null]),
    [['Administrative HTTPS listener', '', 'fw.example.test', null], ['Sign-in portal', '', 'gone', null], ['TLS profile', 'web shop', null, 'Shop']]);
  assert.equal(places[0].certificate.selfSigned, true);
  assert.deepEqual([places[0].check, places[0].endpoint.port], ['wire', 8443]);
  // The port of another service is not guessed.
  assert.deepEqual([places[1].endpoint.port, places[1].optional], [0, true]);
});

test('a place without a delivery is not finished, however it was saved, and only one the certificate came from is done', () => {
  const { logic } = flow();
  const setups = [{ id: 'set', state: 'open', connectionProfileId: 'con', certificateId: 'crt', plan: { places: [{ kind: 'user/portal', params: {} }] } }];
  const at = (kind, more) => ({ kind, certificateId: 'crt', certificateName: 'Shop', delivered: false, ...more });
  const [consumer] = [{ id: 'cns', connectionProfileId: 'con', bindings: [at('web_ui'), at('held', { firstDelivery: 'hold' }), at('user/portal'), at('taken', { imported: true }), at('done', { delivered: true })] }];
  // One that waits for its first delivery is offered again, with what was saved for it.
  assert.deepEqual(plain(logic.managedPlaces([consumer], setups)).map((p) => [p.key, p.unfinished?.id || p.unfinished]),
    [['web_ui', true], ['user/portal', 'set'], ['taken', null], ['done', null]]);
});

test('a service on a computer that waits for its first delivery is offered, and never counts as renewed', () => {
  const { V, logic } = flow();
  const binding = (id, more) => ({ id, kind: 'service', params: { path: '/etc/' + id }, endpoints: [], certificateId: 'crt', certificateName: 'Shop', delivered: false, ...more });
  const consumer = { id: 'cns', connectionProfileId: 'con', bindings: [binding('waits', { firstDelivery: 'automatic' }), binding('old'), binding('done', { delivered: true })] };
  // The service is recognised by its path. What else is suggested for it now differs from what was saved.
  V.hostInventory = { adoptionRows: () => consumer.bindings.map((b) => ({ key: b.id, kind: b.kind, label: b.id, params: { ...b.params, unit: 'new' }, paired: { c: consumer, b } })) };
  const host = { hostname: 'web.example.test', linux: {}, observations: { inventory: { result: { certificates: [{ fingerprint: 'ab', not_after: at(5) }] } } } };
  const agent = { type: 'agent', capabilities: {}, binding_kinds: [{ kind: 'service', description: 'Service', agent_platform: 'linux', params: ['path', 'unit'] }] };
  const places = plain(logic.withWaiting(logic.hostPlaces({ host, adapter: agent, consumers: [consumer], managed: logic.managedPlaces([consumer]) }), [consumer]));
  assert.deepEqual(places.map((p) => [p.detail, p.managed && (p.managed.unfinished ? 'not finished' : 'renewed'), p.waits || '']), [['waits', null, 'crt'], ['old', 'not finished', ''], ['done', 'renewed', '']]);
  assert.deepEqual(places[0].params, { path: '/etc/waits' });
});

test('a Windows server is read although some of its services name no place that can be chosen', () => {
  const { logic } = flow({ scripts: ['parts', 'views-hosts'] });
  const [dc, signing] = ['ab'.repeat(32), 'cd'.repeat(32)];
  const agent = { type: 'agent', capabilities: {}, binding_kinds: [{ kind: 'ldaps', description: 'Active Directory LDAPS', agent_platform: 'windows', params: ['dc_fqdn'] },
    { kind: 'iis', description: 'IIS website', agent_platform: 'windows', params: ['site', 'ip', 'port', 'hostname'] }] };
  const host = { hostname: 'dc.example.test', windows_role_report: 'local:ldaps+iis', observations: { inventory: { result: {
    certificates: [{ fingerprint: dc, not_after: at(90), details: { dns_names: ['dc.example.test'] } }, { fingerprint: signing, not_after: at(90) }],
    discovery: { coverage: { ldaps: 'partial', adfs: 'read', iis: 'read' }, uses: [{ provider: 'ldaps', place: 'Local TLS dc.example.test:636', fingerprint: dc },
      { provider: 'ldaps', place: 'Local TLS dc.example.test:3269', fingerprint: dc }, { provider: 'adfs', place: 'Token-Signing primary', fingerprint: signing }, { provider: 'http_sys', place: 'ip 0.0.0.0:5986', fingerprint: signing },
        // The registration of the website is the website. It is listed once.
        { provider: 'iis', place: 'Shop *:8443:', fingerprint: dc }, { provider: 'http_sys', place: 'ip 0.0.0.0:8443', fingerprint: dc }] } } } } };
  const places = plain(logic.hostPlaces({ host, adapter: agent }));
  assert.deepEqual(places.map((p) => [p.detail, !!p.reason, p.managed]), [['dc.example.test:636', false, null], ['dc.example.test:3269', true, null],
    ['Shop, port 8443', false, null], ['Token-Signing primary', true, null], ['ip 0.0.0.0:5986', true, null]]);
  // Somebody at the computer stopped deliveries. Only somebody there can allow them again, and the place says how.
  const stopped = plain(logic.hostPlaces({ host: { ...host, windows_role_report: 'blocked' }, adapter: agent }));
  assert.match(stopped.find((p) => p.detail === 'Shop, port 8443').reason, /a local administrator runs VERNIMP-Setup\.exe there\.$/);
});

test('network policies are chosen by name, and those with the same certificate belong together', () => {
  const { logic } = flow({ scripts: ['parts', 'views-hosts'] });
  const [radius, other] = ['ab'.repeat(32), 'cd'.repeat(32)];
  const agent = { type: 'agent', capabilities: {}, binding_kinds: [{ kind: 'nps', description: 'NPS', agent_platform: 'windows', params: ['policy'], own_consumer: true, read_back_only: true }] };
  const uses = [['Network policy B_ro _ Gast', radius, 'Büro & Gast'], ['Network policy B_ro _ Gast (2)', radius, 'büro & Gast'], ['Network policy Guests', other, 'Guests'],
    ['Policy Machines', radius, 'Machines', 'form'], ['Network policy Wi_Fi', radius, undefined, 'name'], ['Network policy Wi_Fi (2)', radius, undefined, 'name']]
    .map(([place, fingerprint, policy, manual]) => ({ place, fingerprint, policy, manual }));
  const host = (version) => ({ hostname: 'radius1.example.test', windows_payload_version: version, windows_role_report: 'managed:nps', observations: { inventory: { result: {
    certificates: [radius, other].map((fingerprint) => ({ fingerprint, not_after: at(90), details: { dns_names: ['radius.example.test'] } })),
    discovery: { coverage: {}, uses: [], services: [{ service: 'nps', state: 'read', uses }] } } } } });
  const places = plain(logic.hostPlaces({ host: host('1.1.46'), adapter: agent }));
  assert.deepEqual(places.map((p) => [p.label, p.detail, p.check, !!p.reason]), [['Network Policy Server', 'Büro & Gast', 'readback', false], ['Network Policy Server', 'büro & Gast', 'readback', false],
    ['Network Policy Server', 'Policy Machines', 'readback', true], ['Network Policy Server', 'Network policy Wi_Fi', 'readback', true], ['Network Policy Server', 'Network policy Wi_Fi (2)', 'readback', true], ['Network Policy Server', 'Guests', 'readback', false]]);
  assert.match(places[2].reason, /Protected EAP \(PEAP\)[^]*nps\.msc/);
  assert.match(places[3].reason, /cannot use the name of this policy[^]*Rename the policy in nps\.msc/, 'a name that cannot be used does not vanish');
  assert.deepEqual(places[1].params, { policy: 'büro & Gast' });
  assert.deepEqual(plain(logic.parseKey(places[0].key)), { kind: 'nps', params: { policy: 'Büro & Gast' } });
  const same = (p, list = places) => plain(logic.renewedTogether(list, p)).map((x) => x.detail);
  assert.deepEqual([same(places[0]), same(places[5])], [['Büro & Gast', 'büro & Gast'], ['Guests']], 'one that cannot be changed is never ticked');
  assert.deepEqual(same(places[0], places.map((p, i) => i === 1 ? { ...p, managed: { certificateId: 'c' } } : p)), ['Büro & Gast'], 'one that VERNIMP renews already stays');
  assert.deepEqual([same({ ...places[0], kind: 'iis' }), same(undefined)], [['Büro & Gast'], []], 'no other service is ticked by itself');
  const seen = [{ issuer: 'CA 1' }, { issuer: 'CA 1' }, { issuer: 'CA 2' }, { issuer: 'own.example.test', selfSigned: true }, { issuer: '' }];
  assert.deepEqual([logic.otherIssuers(seen, 'CA 2'), logic.otherIssuers(seen, 'CA 3'), logic.otherIssuers(seen, undefined)].map(plain), [['CA 1'], ['CA 1', 'CA 2'], []], 'a changed issuer is named, an unknown one is not guessed');
  // A report without the exact name is from an older agent, also after the agent was updated.
  uses.forEach((u) => { delete u.policy; delete u.manual; });
  assert.match(plain(logic.hostPlaces({ host: host('1.1.46'), adapter: agent }))[0].reason, /does not have the exact name of this policy\. Inspect the computer again/);
  const old = plain(logic.hostPlaces({ host: host('1.1.44'), adapter: agent }));
  assert.ok(old.every((p) => /Update the Windows agent to 1\.1\.46/.test(p.reason)), JSON.stringify(old));
});

const mailKind = { kind: 'exchange', description: 'Mail services of Exchange (Exchange Server 2019)', agent_platform: 'windows', params: [], default_port: 25, own_consumer: true, endpoint_optional: true,
  options: [{ name: 'option.replaces', label: 'Certificate to replace', default: '', values: [], certificate: true }] };
const siteKind = { kind: 'iis', description: 'IIS website', agent_platform: 'windows', params: ['site', 'ip', 'port', 'hostname'] };
const mailAgent = { type: 'agent', capabilities: { async_external_actor: true }, binding_kinds: [siteKind, mailKind] };
const [mailLeaf, ownLeaf, relayLeaf] = ['ab'.repeat(32), 'cd'.repeat(32), 'ef'.repeat(32)];
function mailServer(more = {}, version = '1.1.48', state = 'read') {
  const site = (place, fingerprint) => [{ provider: 'iis', place, fingerprint }, { provider: 'exchange', place: 'IIS ' + place, fingerprint }];
  const uses = [{ place: 'Receive connector between servers on port 2525: Default EX1', policy: 'Default EX1', fingerprint: ownLeaf }, { place: 'Receive connector on port 587: Client', policy: 'Client', fingerprint: mailLeaf },
    { place: 'Receive connector on port 25: B_ro 8443', policy: 'Büro 8443', fingerprint: mailLeaf }, { place: 'IMAP', fingerprint: mailLeaf }, { place: 'POP', note: 'no_tls' },
    { place: 'Send connector: Outbound', policy: 'Outbound', fingerprint: relayLeaf }, ...(more.uses || [])];
  const row = (kind, name, ports, fingerprint, named = false) => ({ id: name, kind, name, ports, named, moves: false, certificates: [fingerprint] });
  const plan = [row('hub', 'Default EX1', [2525], ownLeaf), row('front', 'Client', [587], mailLeaf), row('front', 'Büro 8443', [25], mailLeaf), row('send', 'Outbound', [], relayLeaf, true), row('mail', 'IMAP', [], mailLeaf)];
  return { hostname: 'ex1.example.test', windows_payload_version: version, windows_role_report: 'managed:exchange+iis', observations: { inventory: { result: {
    certificates: [{ fingerprint: ownLeaf, not_after: at(900), details: { common_name: 'EX1', name: 'EX1', issuer: 'EX1' } }, { fingerprint: relayLeaf, not_after: at(30), details: { dns_names: ['relay.example.test'] } },
      { fingerprint: mailLeaf, not_after: at(90), details: { dns_names: ['mail.example.test', 'smtp.example.test'], issuer: 'Example CA' } }],
    discovery: { coverage: { iis: 'read', exchange: 'partial', http_sys: 'read' }, services: [{ service: 'exchange', state, uses, plan, ...more }].map((s) => ({ ...s, uses })),
      uses: [...site('Default Web Site *:443:', mailLeaf), ...site('Exchange Back End *:444:', ownLeaf), { provider: 'exchange', place: 'Exchange SMTP assigned', fingerprint: ownLeaf }, { provider: 'http_sys', place: 'ip 0.0.0.0:8443', fingerprint: mailLeaf }] } } } } };
}

test('the mail services of Exchange are one place, and the person chooses which certificate is replaced', () => {
  const { logic } = flow({ scripts: ['parts', 'views-hosts'] });
  const places = logic.hostPlaces({ host: mailServer(), adapter: mailAgent });
  assert.deepEqual(plain(places.filter((p) => p.label === 'IIS website').map((p) => [p.detail, p.note])), [['Exchange Back End, port 444', 'Exchange servers use this website between each other. Normally it keeps its own certificate.'], ['Default Web Site, port 443', 'Website of Exchange']]);
  const [mail, ...others] = places.filter((p) => p.kind === 'exchange');
  assert.equal(others.length, 0);
  assert.deepEqual([mail.key, mail.label, mail.reason, mail.detail], ['exchange', 'Mail services of Exchange', '', '']);
  // What clients see comes first, what servers use between each other last.
  assert.deepEqual(plain(mail.choices.map((c) => [c.fingerprint, c.port, c.services])), [
    [mailLeaf, '25', ['Client (port 587)', 'Büro 8443 (port 25)', 'IMAP']],
    [relayLeaf, '', ['send connector Outbound']],
    [ownLeaf, '2525', ['Default EX1 (port 2525, between servers)']]]);
  assert.deepEqual([mail.params['option.replaces'], mail.certificate.title, String(mail.endpoint.port)], [mailLeaf, 'mail.example.test', '25']);
  // The names, the end and the address to check follow the choice, but not an address somebody entered.
  logic.replaceAt(mail, relayLeaf);
  assert.deepEqual([mail.params['option.replaces'], mail.certificate.title, mail.endpoint.port], [relayLeaf, 'relay.example.test', '']);
  assert.deepEqual(plain(logic.wantedNames([mail], {})), ['relay.example.test']);
  logic.replaceAt(mail, ownLeaf);
  mail.endpoint.port = '465';
  logic.replaceAt(mail, mailLeaf);
  assert.equal(mail.endpoint.port, '465');
  assert.deepEqual(plain(logic.websiteBeside(places, mail).map((p) => p.detail)), ['Default Web Site, port 443']);
  assert.ok(places.some((p) => p.detail === 'ip 0.0.0.0:8443'), 'the name of a connector does not hide another application');
  assert.ok(!places.some((p) => p.detail === 'Exchange SMTP assigned'), 'the snapshot adds nothing to what the ports said');
  // One place however it is linked, and the link says which certificate is meant.
  assert.deepEqual(plain(mail.choices.map((c) => c.named.map((s) => s.name))), [[], ['Outbound'], []]);
  assert.equal(logic.placeKey('exchange', mail.params), 'exchange');
  assert.deepEqual(plain(logic.parseKey(logic.placeLink('exchange', mail.params))), { kind: 'exchange', params: { 'option.replaces': mailLeaf } });
  // The choice survives reading again. One that is no longer in use does not.
  const draft = { places: [], chosen: new Set(['exchange']) };
  for (const [chosen, want] of [[relayLeaf, relayLeaf], ['12'.repeat(32), mailLeaf]]) {
    draft.places = [Object.assign(logic.hostPlaces({ host: mailServer(), adapter: mailAgent }).find((p) => p.kind === 'exchange'))];
    draft.places[0].params = { 'option.replaces': chosen };
    logic.takeRead(draft, logic.hostPlaces({ host: mailServer(), adapter: mailAgent }));
    assert.equal(draft.places.find((p) => p.key === 'exchange').params['option.replaces'], want);
  }
});

test('Exchange cannot be chosen before VERNIMP knows its certificates, and what is missing is said', () => {
  const { logic } = flow({ scripts: ['parts', 'views-hosts'] });
  const old = logic.hostPlaces({ host: mailServer({}, '1.1.47'), adapter: mailAgent }).filter((p) => p.label === 'Mail services of Exchange');
  assert.equal(old.length, 1);
  assert.match(old[0].reason, /Update the Windows agent to 1\.1\.48 or later/);
  // A list that is not complete is no list: the reason is said before anything is chosen.
  const [part] = logic.hostPlaces({ host: mailServer({ plan: undefined }), adapter: mailAgent }).filter((p) => p.kind === 'exchange');
  assert.match(part.reason, /does not list every connector of Exchange\. Open the computer and choose Inspect now/);
  const unread = logic.unreadPlaces({ adapter: mailAgent, connection: {}, platform: 'windows' }).find((p) => p.kind === 'exchange');
  assert.match(unread.reason, /has to read first which certificates/);
  assert.equal(logic.mailUnread(mailServer()), null);
  assert.match(logic.mailUnread(mailServer({}, '1.1.48', 'unavailable')).summary, /Exchange Management Shell opens/);
  assert.match(logic.mailUnread(mailServer({ uses: [{ place: 'Receive connector on port 717: Relay' }] }, '1.1.48', 'partial')).summary, /no answer from Relay \(port 717\)\./);
  // Exchange takes no wildcard for a connector.
  assert.deepEqual(plain(logic.onlyByWildcard(['*.example.test', 'mail.example.test'], ['mail.example.test', 'smtp.example.test', 'other.test'])), ['smtp.example.test']);
});

test('a website with a certificate on every address and one on 127.0.0.1 offers both, and ticks them together if it is the same one', () => {
  const { logic } = flow({ scripts: ['parts', 'views-hosts'] });
  const [web, own] = ['ab'.repeat(32), 'cd'.repeat(32)];
  const agent = { type: 'agent', capabilities: {}, binding_kinds: [{ kind: 'iis', description: 'IIS website', agent_platform: 'windows', params: ['site', 'ip', 'port', 'hostname'], address_param: 'ip', default_port: 443 }] };
  const read = (uses) => plain(logic.hostPlaces({ adapter: agent, host: { hostname: 'mail.example.test', windows_role_report: 'local:iis', observations: { inventory: { result: {
    certificates: [web, own].map((fingerprint) => ({ fingerprint, not_after: at(90), details: { dns_names: ['mail.example.test'] } })),
    discovery: { coverage: { iis: 'read' }, uses: uses.map(([place, fingerprint]) => ({ provider: 'iis', place, fingerprint })) } } } } } }));
  const words = (list) => plain(list).map((p) => p.detail);
  const same = read([['Default Web Site *:443:', web], ['Default Web Site 127.0.0.1:443:', web], ['Back End *:444:', web], ['Default Web Site *:8443:', web], ['Other 127.0.0.1:443:', web]]);
  assert.ok(same.every((p) => !p.reason));
  assert.deepEqual(words(same).slice(0, 2), ['Default Web Site, port 443', 'Default Web Site, 127.0.0.1, port 443']);
  assert.deepEqual(plain(same).slice(0, 2).map((p) => [p.check, !!p.endpoint]), [['wire', true], ['readback', false]], 'the check would see the certificate of the other addresses');
  for (const p of same.slice(0, 2)) assert.deepEqual(words(logic.renewedTogether(same, p)), words(same).slice(0, 2), 'whichever is ticked, and nothing of another site or port');
  assert.deepEqual(words(logic.renewedTogether(same.map((p, i) => i === 1 ? { ...p, managed: { certificateId: 'c' } } : p), same[0])), ['Default Web Site, port 443'], 'one that VERNIMP renews already stays');
  const differ = read([['Default Web Site *:443:', web], ['Default Web Site 127.0.0.1:443:', own]]);
  assert.deepEqual([words(logic.renewedTogether(differ, differ[0])), words(logic.siteElsewhere(differ, differ[0]))], [['Default Web Site, port 443'], ['Default Web Site, 127.0.0.1, port 443']], 'another certificate is named, not ticked');
  const outside = read([['Default Web Site *:443:', web], ['Default Web Site 192.0.2.7:443:', web]]);
  assert.deepEqual(words(logic.renewedTogether(outside, outside[0])), ['Default Web Site, port 443'], 'the agent refuses any other single address beside every address');
  const alike = read([['Shop *:443:', web], ['Shop [::]:443:', web], ['Shop *:443:shop.example.test', web], ['Shop 127.0.0.1:443:shop.example.test', web]]);
  for (const p of alike) assert.deepEqual(words(logic.renewedTogether(alike, p)), [p.detail], 'these share one registration, so ticking both would only be refused');
});

test('expired comes first, then self-signed, then the next to expire, and what was not read last', () => {
  const { logic } = flow();
  const place = (label, certificate, read = true) => ({ label, detail: '', certificate, read });
  const order = logic.order([place('valid', { notAfter: at(200) }), place('empty', null), place('unread', null, false), place('own', { selfSigned: true, notAfter: at(300) }),
    place('soon', { notAfter: at(9) }), place('expired', { notAfter: at(-1) })], NOW);
  assert.equal(order.map((p) => p.label).join(), 'expired,own,soon,valid,unread,empty');
});

test('names come from the certificates in use, then from the address, and never from an IP address', () => {
  const { logic } = flow();
  const p = (...names) => ({ certificate: { names } });
  assert.deepEqual(plain(logic.wantedNames([p('A.example.test', '192.0.2.4'), p('a.example.test', 'b.example.test')], connection)), ['a.example.test', 'b.example.test']);
  assert.deepEqual(plain(logic.wantedNames([{ certificate: null }], connection)), ['fw.example.test']);
  assert.deepEqual(plain(logic.wantedNames([{ certificate: null }], { host: '192.0.2.4' })), []);
  assert.deepEqual(plain(logic.wantedNames([{ certificate: null }], { host: 'fw' })), []);
});

test('the plan asks the live check for a name the certificate covers, and keeps the choice about renewal', () => {
  const { logic } = flow();
  const place = { key: 'a', kind: 'global/admin', params: {}, label: 'Admin', detail: '', certificate: { names: ['www.example.test'] }, endpoint: { host: '192.0.2.4', port: 443, sni: '' } };
  const state = { places: [place, { ...place, key: 'b' }], chosen: new Set(['a']), names: [{ name: 'www.example.test', on: true }, { name: 'x.invalid', on: false }], certificateId: null, caProfileId: '' };
  const plan = plain(logic.planOf(state, { caProfileId: 'ca', dnsProfileIds: ['dns'], existing: [] }));
  assert.deepEqual(plan, { places: [{ kind: 'global/admin', params: {}, endpoints: [{ host: '192.0.2.4', port: 443, sni: 'www.example.test' }] }],
    names: ['www.example.test'], caProfileId: 'ca', dnsProfileIds: ['dns'], unattended: true });
  const reuse = plain(logic.planOf({ ...state, certificateId: 'crt', unattended: false }, { existing: [{ id: 'crt', names: ['*.example.test'] }] }));
  // The names in use go along, so that the review can say which of them the certificate lacks.
  assert.deepEqual([reuse.certificateId, reuse.names, reuse.caProfileId, reuse.unattended], ['crt', ['www.example.test'], undefined, false]);
});

test('a saved draft is opened from its plan alone and saved unchanged, for every kind of place and whatever the window held', () => {
  const { logic, inside } = flow();
  const option = [{ name: 'option.missing', default: 'stop' }];
  const kinds = [admin, { ...portal, options: option }, { ...profile, options: option }, { kind: 'tls_secret', description: 'TLS secret', params: ['namespace', 'secret_name'], endpoint_optional: true },
    { kind: 'directory', description: 'Directory service', endpoint_from_target: true }, { kind: 'signing', description: 'Signing certificate', read_back_only: true }, { kind: 'windows_store', description: 'Certificate store' }];
  const target = { ...adapter, binding_kinds: kinds };
  const at = (n) => ({ host: `n${n}.example.test`, port: 8000 + n, sni: '' });
  const many = (n) => Array.from({ length: n }, (_, i) => at(i + 1));
  const fresh = { names: ['a.example.test', 'fw.example.test'], caProfileId: 'ca2', dnsProfileIds: ['dns2'] };
  const params = { 'global/admin': {}, 'user/portal': {}, 'profile/tls': { entry: 'web' }, tls_secret: { namespace: 'prod', secret_name: 'shop' }, directory: {}, signing: {}, windows_store: {} };
  const create = { 'option.missing': 'create' };
  const cases = [
    ...kinds.map((k) => [`${k.kind} without an address`, k.kind, {}, [], fresh]),
    ...['global/admin', 'user/portal', 'profile/tls', 'tls_secret'].flatMap((kind) => [1, 2, 8].map((n) => [`${kind} with ${n}`, kind, {}, many(n), fresh])),
    ['create if missing', 'profile/tls', create, many(2), fresh],
    ['an option that was not saved', 'profile/tls', {}, many(1), fresh],
    ['a server name', 'user/portal', create, [{ ...at(1), sni: 'www.example.test' }, at(2)], fresh],
    ['an IP address without a server name', 'user/portal', {}, [{ host: '192.0.2.7', port: 443, sni: '' }], fresh],
    ['a certificate that exists', 'user/portal', create, many(2), { names: ['a.example.test'], certificateId: 'crt' }],
    ['only this delivery', 'global/admin', {}, many(1), { ...fresh, unattended: false }],
  ];
  // The server stores an address without a server name with an empty one.
  const stored = (plan) => ({ ...plan, places: plan.places.map((p) => ({ ...p, endpoints: p.endpoints.map((e) => ({ sni: '', ...e })) })) });
  for (const [name, kind, more, endpoints, certificate] of cases) {
    const place = { kind, params: { ...params[kind], ...more }, endpoints };
    const plan = { places: [place], unattended: true, ...certificate };
    const system = { adapter: target, connection, managed: [] };
    const reported = () => logic.connectionPlaces(inside({ answer: { inventory: { objects: [{ name: 'old', fingerprint: 'AB', dns_names: ['old.example.test'], not_after: at(5) }], bindings: { [logic.placeKey(kind, params[kind])]: ['old'] } } }, ...system }));
    // The window holds an older version: another address, option and name, and the wish of a link.
    const other = inside({ ...plan, version: 'v1', certificateId: '', names: ['old.example.test'], places: [{ kind, params: { ...params[kind], 'option.missing': 'other' }, endpoints: [{ host: 'old.example.test', port: 1, sni: '' }] }] });
    const held = logic.draftOf(undefined, other, inside(system));
    logic.takeRead(held, reported());
    held.wantedCertificate = 'linked';
    for (const window of [undefined, held]) for (const reads of [[reported()], [[]], [reported(), reported()], [reported(), []]]) {
      const draft = logic.draftOf(window, inside({ ...plan, setupId: 'sup', version: 'v2' }), inside(system));
      for (const places of reads) logic.takeRead(draft, places);
      assert.equal(draft.wantedCertificate, undefined, name);
      const check = inside({ existing: [{ id: 'crt', names: ['a.example.test'] }, { id: 'linked', names: plan.names }], caProfileId: 'ca1', dnsProfileIds: ['dns1'] });
      assert.deepEqual(stored(plain(logic.planOf(draft, check))), plan, name);
      // The same version again is the draft of this window, with what was changed in it.
      assert.equal(logic.draftOf(draft, { version: 'v2' }), draft);
    }
  }
});

test('a place of a plan saved in this window stays when the next read does not report it', () => {
  const { logic, inside } = flow();
  const secret = { kind: 'tls_secret', description: 'TLS secret', params: ['namespace', 'secret_name'], endpoint_optional: true };
  const system = inside({ adapter: { ...adapter, binding_kinds: [secret] }, connection, managed: [] });
  const params = (name) => ({ namespace: 'prod', secret_name: name });
  const reported = (...names) => logic.connectionPlaces(inside({ ...plain(system), answer: { inventory: { objects: [], bindings: Object.fromEntries(names.map((n) => [logic.placeKey(secret.kind, params(n)), []])) } } }));
  const draft = logic.draftOf(undefined, undefined, system);
  logic.takeRead(draft, reported('shop', 'mail', 'other'));
  for (const n of ['shop', 'mail']) draft.chosen.add(logic.placeKey(secret.kind, params(n)));
  draft.names = [{ name: 'a.example.test', on: true }];
  draft.caProfileId = 'ca';
  const plan = () => logic.planOf(draft, inside({ existing: [], dnsProfileIds: [] }));
  const saved = plain(plan());
  assert.equal(saved.places.length, 2);
  logic.wasSaved(draft, plan(), 'sup', 'v1');
  logic.takeRead(draft, reported('shop'));
  assert.deepEqual(plain(plan()).places.map((p) => p.params.secret_name).sort(), ['mail', 'shop']);
  // Nothing else is kept: a place that was not chosen goes with the report.
  assert.equal(draft.places.length, 2);
});

test('what no field shows stays with a changed draft, and what follows from the certificate is worked out again', () => {
  const { logic, inside } = flow();
  const saved = { version: 'v1', places: [{ kind: 'user/portal', params: { 'option.missing': 'create' }, endpoints: [{ host: '192.0.2.7', port: 443, sni: '' }, { host: '192.0.2.8', port: 443, sni: '' }] }],
    names: ['a.example.test'], caProfileId: 'ca', dnsProfileIds: ['dns2'], unattended: true };
  const draft = logic.draftOf(undefined, inside(saved), inside({ adapter, connection, managed: [] }));
  draft.names[0].on = false;
  draft.names.push({ name: 'b.example.test', on: true });
  const plan = plain(logic.planOf(draft, inside({ existing: [], dnsProfileIds: ['dns1'] })));
  assert.deepEqual(plan.places, [{ kind: 'user/portal', params: { 'option.missing': 'create' }, endpoints: [{ host: '192.0.2.7', port: 443, sni: 'b.example.test' }, saved.places[0].endpoints[1]] }]);
  assert.deepEqual([plan.names, plan.dnsProfileIds], [['b.example.test'], ['dns1']]);
});

const steps = (...states) => states.map((state, i) => ({ key: ['prepare', 'issue', 'place', 'renew'][i], place: i === 2 ? 0 : -1, ...(typeof state === 'string' ? { state } : state) }));
const review = (fields = {}) => ({ revision: 'r1.0', system: 'Branch firewall', host: 'fw.example.test', port: 8443, adapter: 'box', environment: 'lab', ownerTeam: '', unattended: true, fresh: false,
  certificate: { id: '', name: 'fw.example.test', names: ['fw.example.test'], environment: 'lab', issuer: 'Lab CA', issuerEnvironment: 'lab' }, missingNames: [], validatedBy: [], beyondTeam: [],
  places: [{ kind: 'global/admin', params: {}, options: {}, endpoints: [{ host: 'fw.example.test', port: 8443 }], check: 'wire' }], standing: null, previous: null, agents: [], approvals: [], production: [], problems: [], ...fields });
const setup = ({ review: r, ...fields } = {}) => ({ id: 'sup', state: 'open', connectionProfileId: 'con', connectionName: 'Branch firewall', certificateId: 'crt', mayApprove: true, mayManage: true, needs: '', author: 'admin',
  plan: { places: [{ kind: 'global/admin', params: {}, bindingId: 'bnd', endpoints: [] }], names: ['fw.example.test'], unattended: true }, steps: steps('done', 'done', 'seen', 'done'), review: review(r), ...fields });
const cert = (fields = {}) => ({ id: 'crt', name: 'fw.example.test', names: ['fw.example.test'], currentVersion: 1, versions: [{ id: 'v1', number: 1, notAfter: at(80) }],
  rows: [{ consumer: { id: 'cns', name: 'Branch firewall' }, binding: { id: 'bnd', kind: 'global/admin', endpoints: [] } }], ...fields });
const words = (markup) => markup.text.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
const page = (s, c = cert(), role) => {
  const { V, inside } = flow({ role });
  return V.views['secure-setup'].render({ setup: inside(s), cert: c && inside(c), session: { user: { source: 'local' } }, kinds: new Map([admin, portal, profile].map((k) => [k.kind, k])) }).text;
};

test('a reload remembers the separate address decision only for this review', () => {
  const history = { state: null, replaceState(value) { this.state = structuredClone(value); } };
  const show = (initial, fields = {}, user = 'admin', activeTenantId = '') => {
    const { V, inside } = flow({ history });
    if (initial) V.secure.drafts.set('con', { setupId: 'sup', version: 'v1', allowed: ['fw.example.test'] });
    const view = V.views['secure-setup'], data = { setup: inside(setup({ state: 'draft', version: 'v1', ...fields })),
      session: { user: { id: user, role: 'admin' }, activeTenantId }, kinds: new Map([[admin.kind, admin]]) };
    const text = view.render(data).text;
    view.bind({ querySelector: () => null }, data);
    return text;
  };
  const reminder = /fw\.example\.test stays allowed, also if you discard this/;
  assert.match(show(true), reminder);
  assert.doesNotMatch(JSON.stringify(history.state), /fw\.example\.test/);
  assert.match(show(false), reminder);
  assert.doesNotMatch(show(false, { id: 'other' }), reminder);
  assert.doesNotMatch(show(false, { version: 'v2' }), reminder);
  assert.doesNotMatch(show(false, {}, 'other'), reminder);
  assert.doesNotMatch(show(false, {}, 'admin', 'tenant'), reminder);
  assert.doesNotMatch(show(false, { mayApprove: false }), reminder);
  assert.doesNotMatch(show(false, { mayManage: false }), reminder);
});

test('the page draws the state the server names and decides nothing itself', () => {
  // The certificate and its delivery look fine, and the server says otherwise: the server counts.
  const stopped = page(setup({ needs: 'repair', steps: steps('done', 'done', { state: 'person', action: 'resume', problem: { code: 'setup_delivery_paused', message: 'Delivery is paused.', evidence: { consumerId: 'cns' } } }, 'waiting') }));
  assert.match(stopped, /It stopped\. Solve the cause below/);
  assert.match(stopped, /Delivery is paused\.[\s\S]*href="#consumers\/cns"/);
  assert.doesNotMatch(stopped, /In progress|serves the new certificate/);
  // Nothing is in progress unless the server names a job.
  assert.doesNotMatch(page(setup({ steps: steps('done', 'waiting', 'waiting', 'waiting') }), null), /In progress|is checking the names|Installing/);
  assert.match(page(setup({ steps: steps('done', { state: 'working', jobId: 'j' }, 'waiting', 'waiting') }), cert({ versions: [] })), /Lab CA is checking the names/);
  const at443 = (e) => cert({ rows: [{ consumer: { id: 'cns' }, binding: { id: 'bnd', endpoints: [{ host: 'fw.example.test', port: 8443, checkedAt: at(0), ...e }] } }] });
  const seen = page(setup({ state: 'finished' }), at443({ fingerprintMatch: true }));
  assert.match(seen, /Branch firewall serves the new certificate[\s\S]*fw\.example\.test:8443<\/code> serves the new certificate/);
  // A check took place there. That alone does not say what was found.
  assert.doesNotMatch(page(setup({ state: 'finished' }), at443({ fingerprintMatch: false })), /8443<\/code> serves/);
});

const delivered = () => cert({ rows: [{ consumer: { id: 'cns', name: 'Branch firewall' }, binding: { id: 'bnd', kind: 'global/admin', endpoints: [{ host: 'fw.example.test', port: 8443 }],
  deployment: { id: 'dpl', mode: 'deploy', stage: 'bound', bindings: [{ bindingId: 'bnd' }] } } }] });

test('an address that was not looked at yet can be checked at once', () => {
  const html = page(setup({ needs: 'repair', steps: steps('done', 'done', { state: 'person', action: 'check', problem: { code: 'setup_not_seen', message: 'Not seen.', evidence: {} } }, 'waiting') }), delivered());
  assert.match(html, /data-action="probe-binding"/);
  assert.equal(html.match(/class="[^"]*primary/g).length, 1);
});

test('a service that the host holds says when VERNIMP goes on, and can be asked at once', () => {
  const failure = { code: 'binding_service_changed', message: 'Changed.', evidence: { opensAt: at(1) } };
  const held = cert({ rows: [{ consumer: { id: 'cns', name: 'Shop', worker: { id: 'wrk', hostname: 'srv.example.test' } }, binding: { id: 'bnd', kind: 'global/admin', versions: [{ id: 'v1', number: 1 }], endpoints: [],
    deployment: { id: 'dpl', jobId: 'job', mode: 'deploy', state: 'needs_attention', versionNumber: 1, bindings: [], failure: { ...failure, summary: 'Changed.', severity: 'error' } } } }] });
  const show = (evidence) => page(setup({ needs: 'repair', steps: steps('done', 'done', { state: 'person', action: 'retry', problem: { ...failure, evidence } }, 'waiting') }), held);
  const html = show(failure.evidence);
  assert.match(html, /It does not check by itself before the maintenance window opens/);
  assert.match(html, /data-action="retry-delivery"[^>]*data-again="yes"[^>]*>Check again</);
  assert.match(html, /Open the delivery</);
  assert.match(show({ windowTooShort: true }), /It does not check by itself\. The maintenance window is shorter than 15 minutes/);
});

test('a finished setup shows first what was lost since', () => {
  const lost = (fields, step, c) => page(setup({ state: 'finished', needs: 'repair', updatedAt: at(-9), steps: step, ...fields }), c);
  const gone = (removed) => ({ state: 'gone', action: 'restart', problem: { code: 'setup_object_removed', message: 'It was removed.', evidence: { removed } } });
  const certificate = lost({ certificateId: '' }, steps('done', gone('certificate'), 'waiting', 'waiting'), null);
  assert.match(certificate, /<h1[^>]*>The certificate for Branch firewall is gone<\/h1>[\s\S]*Finished on .*2026/);
  assert.match(lost({}, steps('done', 'done', gone('place'), 'waiting')), /<h1[^>]*>A place on Branch firewall is gone<\/h1>/);
  const unseen = lost({}, steps('done', 'done', { state: 'person', action: 'check', problem: { code: 'setup_not_seen', message: 'Not seen.', evidence: {} } }, 'waiting'), delivered());
  assert.match(unseen, /<h1[^>]*>Branch firewall needs attention<\/h1>/);
  for (const html of [certificate, unseen]) {
    assert.doesNotMatch(html, /<h1[^>]*>[^<]*serves the new certificate|The certificate is on/);
    assert.equal(html.match(/class="[^"]*primary/g).length, 1, 'one main button');
  }
  // A renewal under way is neither.
  const renewing = page(setup({ state: 'finished', updatedAt: at(-60), steps: steps('done', 'done', { state: 'working', jobId: 'j' }, 'waiting') }));
  assert.match(renewing, /<h1[^>]*>Branch firewall<\/h1>[\s\S]*Finished on/);
});

test('the choice about renewal is saved with the version that was read, and a refusal is shown on the draft as it is now', async () => {
  let refuse = true;
  const { V, calls, inside } = flow({ answer: () => { if (refuse) throw Object.assign(new Error('The plan was changed.'), { status: 409 }); return { id: 'sup', version: 'v3' }; } });
  let reloads = 0;
  V.app.reload = async () => { reloads++; };
  const box = { checked: false };
  const form = { querySelector: (s) => s === '#secure-unattended' ? box : null };
  const root = { querySelector: (s) => s === '#secure-confirm' ? form : null };
  const data = (version) => inside({ setup: setup({ state: 'draft', steps: [], version, review: { production: [{ type: 'certificate', name: 'Shop' }], approvals: [{ action: 'standing', place: -1 }] } }), cert: null, session: { user: { source: 'local' } } });
  const shown = (version) => V.views['secure-setup'].render({ ...data(version), kinds: new Map([[admin.kind, admin]]) }).text;
  V.views['secure-setup'].bind(root, data('v1'));
  await box.onchange();
  assert.deepEqual([calls[0].name, calls[0].body.version, calls[0].body.plan.unattended, reloads], ['updateSystemSetup', 'v1', false, 1]);
  assert.match(shown('v2'), /id="secure-unattended" checked[\s\S]*id="secure-confirm-error" role="alert">The plan was changed\./);
  refuse = false;
  V.views['secure-setup'].bind(root, data('v2'));
  await box.onchange();
  assert.deepEqual([calls[1].body.version, reloads], ['v2', 2]);
  assert.doesNotMatch(shown('v3'), /The plan was changed/);
});

test('a stopped setup says that an administrator goes beyond the rules of the team', () => {
  const stopped = { needs: 'repair', steps: steps('done', 'waiting', { state: 'person', action: 'continue', problem: { code: 'setup_not_allowed', message: 'Not allowed.', evidence: {} } }, 'waiting') };
  const html = page(setup({ ...stopped, review: { ownerTeam: 'Engineering', beyondTeam: ['the name fw.example.test'] } }));
  assert.match(html, /This goes beyond what Engineering may do: the name fw\.example\.test\.[\s\S]*data-action="secure-continue"/);
  assert.doesNotMatch(page(setup(stopped)), /goes beyond/);
});

test('a stopped setup shows the review of now beside the one button that agrees to it', () => {
  const stop = (more) => ({ needs: 'repair', steps: steps('done', 'done', { state: 'person', action: 'continue', problem: { code: 'failed', message: 'the maintenance window of this certificate on the system changed. Review the place again', evidence: {} } }, 'waiting'), ...more });
  const place = (window) => ({ kind: 'global/admin', params: {}, options: {}, endpoints: [{ host: 'fw.example.test', port: 8443 }], check: 'wire', window });
  const off = { days: 'off', startUtc: '', endUtc: '', timeZone: '' }, night = { ...off, days: 'daily', startUtc: '22:00', endUtc: '04:00', timeZone: 'Europe/Vienna' };
  const show = (window, more) => page(setup(stop({ review: { revision: 'now.1', places: [place(window)] }, ...more })));
  for (const [window, says] of [
    [{ system: true, ...off }, /Maintenance window: the same as the system, any time\./],
    [{ system: true, ...night }, /Maintenance window: the same as the system, every day, 22:00 to 04:00 Europe\/Vienna, ends the next day\./],
    [{ system: true, ...off, days: '' }, /Maintenance window: the same as the system, a window that has to be corrected\./],
    [{ system: false, ...off }, /Maintenance window: its own, any time\. The certificate already has it/],
  ]) {
    const html = show(window), [review, progress] = html.split('aria-label="Progress"');
    assert.match(review, says);
    assert.match(review, /<h2[^>]*>\s*Review\s*<\/h2>[^]*The maintenance window of this certificate on the system changed\. Review the place again\.<[^]*Maintenance window: /, 'the cause comes first');
    assert.match(review, /Maintenance window: [^]*data-action="secure-continue"[^>]*data-revision="now\.1"/);
    assert.equal(html.match(/data-action="secure-continue"/g).length, 1);
    assert.doesNotMatch(html, /Next step\.|then retry/);
    assert.doesNotMatch(progress, /secure-continue|on the system changed/);
    assert.match(words({ text: progress }), /The cause is in the review above\./);
  }
  // Who may not continue reads the same and has no button. Another stop keeps its own action and shows no review.
  assert.doesNotMatch(show({ system: true, ...off }, { mayManage: false }), /secure-continue|then continue/);
  assert.match(show({ system: true, ...off }, { mayManage: false }), /the same as the system/);
  assert.doesNotMatch(page(setup({ needs: 'repair', steps: steps('done', 'done', { state: 'person', action: 'check', problem: { code: 'setup_not_seen', message: 'Not seen.', evidence: {} } }, 'waiting') })), /<h2[^>]*>\s*Review\s*</);
  // Before the start a system without a window needs no line about it.
  const draft = (window) => page(setup({ state: 'draft', steps: [], review: { places: [place(window)] } }), null);
  assert.doesNotMatch(draft({ system: true, ...off }), /Maintenance window/);
  assert.match(draft({ system: true, ...night }), /the same as the system, every day/);
});

test('what is gone is said, and the way out is to start again', () => {
  const gone = page(setup({ needs: 'repair', certificateId: '', steps: steps('done', { state: 'gone', action: 'restart', problem: { code: 'setup_object_removed', message: 'The certificate was removed, or this setup may not use it any more.', evidence: { removed: 'certificate' } } }, 'waiting', 'waiting') }), null);
  assert.match(gone, /The certificate was removed[\s\S]*data-action="secure-restart"[^>]*>Start again/);
  assert.doesNotMatch(gone, /Removed<\/dt>|secure-continue|Solve the cause/);
});

test('a wait names the authority, the host or the window and says when it goes on', () => {
  const working = (key, more = {}) => key === 'issue' ? steps('done', { state: 'working', jobId: 'j' }, 'waiting', 'waiting') : steps('done', 'done', { state: 'working', jobId: 'j', ...more }, 'waiting');
  const queued = { id: 'j', state: 'queued', nextRunAt: at(0.01), cause: { code: 'ca_rate_limited', summary: 'The CA is limiting requests.' } };
  assert.match(page(setup({ steps: working('issue') }), cert({ versions: [], issueJob: queued })), /Waiting for Lab CA\. [\s\S]*VERNIMP tries again/);
  const on = (consumer) => cert({ rows: [{ consumer: { id: 'cns', name: 'Shop', ...consumer }, binding: { id: 'bnd', endpoints: [] } }] });
  assert.match(page(setup({ steps: working('place') }), on({ worker: { hostname: 'srv.example.test', last_seen: at(-1) } })), /Waiting for srv\.example\.test\. Its agent last reported/);
  assert.match(page(setup({ steps: working('place') }), on({ worker: { hostname: 'srv.example.test', last_seen: at(0) } })), /Installing and checking…/);
  assert.match(page(setup({ steps: steps('done', 'done', { state: 'waiting', opensAt: at(1) }, 'waiting') }), on({})), /Nothing is delivered to <a[^>]*>Shop<\/a> before .*It then starts by itself/);
});

test('whoever approves later reads the same review as at the start', () => {
  const facts = (html) => /<dl class="definition secure-summary">.*?<\/dl>/s.exec(html)[0];
  const r = { approvals: [{ action: 'pair', place: 0 }] };
  const draft = page(setup({ state: 'draft', steps: [], review: r }), null);
  const waiting = setup({ needs: 'approval', steps: steps({ state: 'done' }, 'waiting', { state: 'person', action: 'approve' }, 'waiting'), review: r });
  assert.equal(facts(page(waiting)), facts(draft));
  assert.match(page(waiting), /Waits for an approval\./);
  const other = page({ ...waiting, mayApprove: false });
  assert.equal(facts(other), facts(draft));
  assert.match(other, /An administrator has to approve this\.[\s\S]*#secure\/sup/);
  assert.doesNotMatch(other, /secure-password|>Approve</);
  const rejected = steps('done', 'waiting', { state: 'person', action: 'approve', problem: { code: 'setup_approval_lapsed', evidence: { state: 'rejected', at: at(-1) } } }, 'waiting');
  assert.match(page({ ...waiting, steps: rejected }), /An approval for this was rejected/);
});

/** A server that asks for the given approvals one after another. */
function asks(...actions) {
  const left = announced(...actions);
  return (name, options) => {
    if (name === 'continueSystemSetup') return setup({ needs: left.length ? 'approval' : '', review: { revision: `r1.${left.length}`, approvals: left } });
    if (name === 'session') return session;
    if (name === 'createApproval') { left.shift(); return { id: 'apv' }; }
    throw new Error('unexpected ' + name + JSON.stringify(options));
  };
}
const given = (calls) => calls.filter((c) => c.name === 'createApproval').map((c) => c.body);
const announced = (...actions) => actions.map((action) => ({ action, place: action === 'pair' ? 0 : -1 }));
const session = { user: { source: 'local' } };
const confirmed = (source) => ({ user: { source }, recentConfirmation: { method: 'password', signIn: true, confirmedAt: at(-0.01), expiresAt: at(0.03) } });

test('one confirmation gives exactly the approvals of the review that was read', async () => {
  const { V, calls } = flow({ answer: asks('pair', 'standing', 'issue') });
  const end = await V.secure.run(setup(), announced('pair', 'standing', 'issue'), 'secret', null);
  assert.equal(end.needs, '');
  // The page names the review. What the approval is for is written by the server.
  assert.deepEqual(given(calls), [3, 2, 1].map((left) => ({ setupId: 'sup', revision: `r1.${left}`, password: 'secret' })));
  assert.deepEqual(calls.filter((c) => c.name === 'continueSystemSetup').map((c) => c.body), Array(4).fill({ revision: 'r1.0' }));
});

test('facts that changed while it goes on stop the run, although the approval was announced', async () => {
  const { V, calls } = flow({ answer: (name) => name === 'continueSystemSetup' && setup({ needs: 'approval', review: { revision: 'r2.1', approvals: announced('issue') } }) });
  await V.secure.run(setup(), announced('issue'), 'secret', null);
  assert.deepEqual(given(calls), []);
});

test('an approval that was not announced stops the run and is not given', async () => {
  const { V, calls } = flow({ answer: asks('pair', 'issue') });
  const end = await V.secure.run(setup(), announced('pair'), 'secret', null);
  assert.equal(given(calls).length, 1);
  assert.equal(end.review.approvals[0].action, 'issue');
});

test('a person who may not approve starts the setup and gives nothing', async () => {
  const { V, calls } = flow({ role: 'scoped', answer: asks('pair') });
  await V.secure.run(setup({ mayApprove: false }), [], '', null);
  assert.deepEqual(calls.map((c) => c.name), ['continueSystemSetup']);
});

test('a changed plan or a refused password ends the run at that approval', async () => {
  for (const [status, text] of [[409, 'The plan was changed. Review it again.'], [403, 'the password is wrong']]) {
    const server = asks('pair', 'issue');
    const { V, calls } = flow({ answer: (name, options) => { if (name === 'createApproval') throw Object.assign(new Error(text), { status }); return server(name, options); } });
    await assert.rejects(V.secure.run(setup(), announced('pair', 'issue'), 'secret', null), { message: text });
    assert.equal(given(calls).length, 1);
  }
});

test('the sign-in covers every approval of the review, and nothing is asked', async () => {
  for (const source of ['local', 'ldap', 'entra']) {
    const { V, calls } = flow({ answer: (name, options) => name === 'session' ? confirmed(source) : server(name, options) });
    const server = asks('pair', 'standing', 'issue');
    V.app.session.user.source = source;
    await V.secure.run(setup(), announced('pair', 'standing', 'issue'), '', null);
    assert.deepEqual(given(calls), [3, 2, 1].map((left) => ({ setupId: 'sup', revision: `r1.${left}` })), source);
    assert.ok(!calls.some((c) => c.name === 'reauthApproval'), source);
  }
});

test('the review says when it was confirmed, or asks for the password, also for an approval that gets wider', () => {
  const { V, inside } = flow();
  const form = (session) => V.views['secure-setup'].render({ setup: inside(setup({ state: 'draft', steps: [], review: { approvals: announced('standing'),
    standing: { actions: ['deliver', 'renew'], expiresAt: at(40), places: [{ system: 'Mail', kind: 'user/portal', params: {} }, { system: 'Branch firewall', kind: 'global/admin', params: {} }], others: 1 },
    previous: { actions: ['renew'], places: 2, addedAgents: [], approverDisabled: true } } })), cert: null, session, kinds: new Map([[admin.kind, admin], [portal.kind, portal]]) });
  assert.doesNotMatch(form(confirmed('local')).text, /secure-password/);
  assert.match(form(confirmed('local')).text, /data-confirmed>Confirmed \d\d:\d\d when you signed in\.</);
  assert.match(form(session).text, /id="secure-password"/);
  assert.doesNotMatch(form(session).text, /data-confirmed|chose at sign-in|a moment ago/);
  const text = words(form(session));
  assert.match(text, /these 3 places: Mail, Sign-in portal Branch firewall, Administrative HTTPS listener 1 place of other teams/);
  assert.match(text, /The approval ends .* This place joins the approval that exists for its renewal\. It then also covers: deliver a certificate version to a system\. Whoever gave it may no longer approve/);
});

const facts = (fields) => {
  const { V, inside } = flow();
  return words(V.secure.reviewFacts({ setup: inside(setup({ state: 'draft', review: fields })), kinds: new Map([[admin.kind, admin], [portal.kind, portal]]) }));
};

test('the setup review shows the delivery notice with the change before confirmation', () => {
  const text = page(setup({ state: 'draft', review: { deliveryNotices: ['Exchange may also use this certificate. <label>'] } }));
  assert.match(text, /During the change[\s\S]*class="notice[^"]*"[^>]*>Exchange may also use this certificate\. &lt;label&gt;[\s\S]*Afterwards[\s\S]*Order and deliver/);
});

test('a key that the computer makes is asked for, named in the review and never said to be sent', () => {
  const { logic, inside } = flow();
  const state = { places: [], chosen: new Set(), names: [{ name: 'web.example.test', on: true }], caProfileId: 'ca', keyOn: 'computer' };
  assert.equal(logic.planOf(state, { dnsProfileIds: [] }).keyOn, 'computer');
  assert.equal('keyOn' in logic.planOf({ ...state, keyOn: '' }, { dnsProfileIds: [] }), false, 'VERNIMP makes it unless a person says otherwise');
  assert.equal('keyOn' in logic.planOf({ ...state, certificateId: 'crt' }, { existing: [] }), false, 'a certificate that exists has its answer');
  assert.equal(logic.draftOf(null, inside({ places: [], names: [], keyOn: 'computer' }), { adapter, connection }).keyOn, 'computer');
  assert.match(facts({ keyOnComputer: true }), /Private key Made on Branch firewall and never sent VERNIMP cannot download or back up this key/);
  assert.doesNotMatch(facts(), /Private key/);
  const say = (fields) => words({ text: page(setup({ state: 'draft', steps: [], review: { approvals: announced('pair', 'standing'), ...fields } }), null) });
  assert.match(say(), /Put fw\.example\.test and its private key on Branch firewall/);
  const local = say({ keyOnComputer: true });
  assert.match(local, /Put fw\.example\.test on Branch firewall ?, [^.]*\. Its private key is made there and never sent/);
  assert.match(local, /Renew fw\.example\.test ?, make each new key on Branch firewall and install each new version there without asking again/);
  assert.doesNotMatch(local, /and its private key on/);
});

test('a key stays on its computer: only that system can take the certificate', () => {
  const { V } = flow();
  const here = { keyDeliveryRestricted: true, keyComputer: { id: 'web01', name: 'web01' } };
  const reach = (c, id = 'web01') => V.model.keyReaches(c, id);
  assert.deepEqual([reach(here), reach(here, 'web02'), reach({ ...here, keyComputer: { id: '', name: '' } }, ''), reach({ keyDeliveryRestricted: true }), reach({}), reach({ source: 'csr' })], [true, false, false, false, true, false]);
});

test('the review says what is ordered, where it goes, how it is checked and what is production', () => {
  const lab = facts();
  assert.match(lab, /fw\.example\.test New, issued by Lab CA Lab/);
  assert.match(lab, /Goes to Branch firewall fw\.example\.test:8443 Administrative HTTPS listener/);
  assert.match(lab, /VERNIMP connects to fw\.example\.test:8443 and checks that the new certificate is served/);
  assert.match(lab, /Nothing here is marked as production/);
  const production = { production: [{ type: 'certificate', name: 'Shop' }] };
  assert.match(facts(production), /Renewal By itself.* Production Production the certificate Shop/);
  assert.match(facts({ ...production, unattended: false }), /Each renewal waits for an approval/);
  const other = facts({ missingNames: ['vpn.example.test'], ownerTeam: 'Engineering', beyondTeam: ['the name fw.example.test'], places: [{ kind: 'user/portal', params: {}, options: { 'Restart the service': 'yes' }, endpoints: [], check: 'none' }] });
  assert.match(other, /No longer in the certificate: vpn\.example\.test \. People who use this name get a warning/);
  assert.match(other, /Belongs to Engineering This goes beyond what Engineering may do: the name fw\.example\.test/);
  assert.match(other, /Sign-in portal Restart the service: yes/);
  assert.match(other, /It has no address to check the result/);
});

test('the review of the mail services says who gets the new certificate and who can change by itself', () => {
  const { V, inside } = flow({ scripts: ['parts', 'views-hosts'] });
  const [frontID, sendID] = ['1', '2'].map((n) => `0000000${n}-1111-4222-8333-444444444444`);
  const used = (kind, name, ports, named = false, id = name) => ({ id, kind, name, ports, named });
  const before = { name: 'mail.example.test', issuer: 'Example CA', notAfter: at(20), names: ['mail.example.test', 'old.example.test'], moreNames: true,
    usedBy: [used('mail', 'IMAP', []), used('front', 'Default Frontend EX1', [25])], canChange: [used('hub', 'Relay', [2600])] };
  const place = { kind: 'exchange', params: {}, options: {}, endpoints: [{ host: 'ex1.example.test', port: 25 }], check: 'wire', replaces: null };
  const said = (fields, more = {}) => words(V.views['secure-setup'].render({ setup: inside(setup({ state: 'draft', review: { newName: null, ...more, missingNames: ['old.example.test'], places: [{ ...place, before: { ...before, ...fields } }] } })), cert: null, session: { user: { source: 'local' } }, kinds: new Map([[ 'exchange', mailKind ]]) }));
  const text = said();
  assert.match(text, /No longer in the certificate: old\.example\.test/);
  assert.match(text, /has more names than the computer reported/);
  assert.match(text, /Gets the new certificate IMAP Default Frontend EX1 \(port 25\) By the settings of Exchange they use “mail\.example\.test” from Example CA now, valid until/);
  assert.match(text, /Exchange can change these too: Relay \(port 2600, between servers\) \. It does not use the old certificate/);
  assert.doesNotMatch(text, /issuer and subject|TlsCertificateName|cannot check/);
  assert.doesNotMatch(said({ canChange: [], moreNames: false }), /Exchange can change|more names than/);
  // VERNIMP does not write to connectors: the review says before the start what stops the delivery, with the commands.
  const certificate = { id: '', name: 'Mail', names: ['*.example.test', 'mail.example.test'], environment: 'lab', issuer: 'Example CA', issuerEnvironment: 'staging', acme: false };
  const usedBy = [used('front', 'Default Frontend EX1', [25], true, frontID), used('send', 'Outbound', [], true, sendID)];
  const named = said({ usedBy }, { certificate });
  assert.match(named, /2 connectors name their certificate by issuer and subject: Default Frontend EX1 \(port 25\) and send connector Outbound\. VERNIMP does not change connectors\. .* the agent refuses it and changes nothing\./);
  assert.ok(named.replaceAll('&#39;', "'").includes(`Set-ReceiveConnector -Identity '${frontID}' -TlsCertificateName $null`), named);
  assert.ok(named.replaceAll('&#39;', "'").includes(`Set-SendConnector -Identity '${sendID}' -Fqdn 'mail.example.test' -TlsCertificateName $null`), named);
  assert.match(named, /VERNIMP cannot check send connector Outbound, because no port shows its certificate/);
  assert.doesNotMatch(named, /at any renewal|The new one has/);
  const one = said({ usedBy: usedBy.slice(0, 1) }, { certificate: { ...certificate, names: ['*.example.test'], acme: true }, newName: { issuer: 'CN=Example CA 2', subject: '' } });
  assert.match(one, /A connector names its certificate/);
  assert.match(one, /The new one has the subject empty and the issuer CN=Example CA 2 \./);
  assert.match(one, /Example CA can change its issuer at any renewal\. VERNIMP cannot renew this server by itself while a connector names an issuer\./);
  assert.doesNotMatch(one, /SendConnector/);
  assert.match(named, /Format-List Name,Guid,Fqdn,TlsCertificateName Copy/);
  // Which of several names belongs to the connector is not known, and nothing but a plain name or Guid goes into a command.
  const command = /-Identity '([^']*)' -Fqdn '([^']*)' -TlsCertificateName \$null/;
  const sent = (names, id = sendID) => command.exec(said({ usedBy: [used('send', 'Outbound', [], true, id)] }, { certificate: { ...certificate, names } })
    .replaceAll('&#39;', "'").replaceAll('&lt;', '<').replaceAll('&gt;', '>')).slice(1);
  for (const names of [['*.example.test'], [], ['mail.example.test', 'smtp.example.test'], ["mail'; whoami; '.example.test"], ['mail\u2019.example.test'], ['$(whoami).example.test'], ['mail example.test'], ['mail'], ['mail.example.test\nwhoami']])
    assert.deepEqual(sent(names), [sendID, '<name in the certificate>'], names.join());
  assert.deepEqual(sent(['*.example.test', 'mail.example.test'], "x'; whoami; '"), ['<Guid>', 'mail.example.test']);
});

test('the place page says before anything is saved that a connector names its certificate', () => {
  const { V, logic } = flow({ scripts: ['parts', 'views-hosts'] });
  const mail = logic.hostPlaces({ host: mailServer(), adapter: mailAgent }).find((p) => p.kind === 'exchange');
  const check = { existing: [{ id: 'crt', name: 'Mail', names: ['mail.example.test'], issuer: 'Public CA', acme: true }], cas: [{ id: 'own', name: 'Own CA', source: 'vernimp' }, { id: 'acme', name: 'Public CA', source: 'acme' }], caProfileId: 'own' };
  const said = (more = {}) => words(V.secure.mailMarkup({ places: [mail], chosen: new Set([mail.key]), names: [{ name: 'relay.example.test', on: true }], check, ...more }));
  assert.doesNotMatch(said(), /issuer and subject/);
  logic.replaceAt(mail, relayLeaf);
  // A name goes into the command after the check of the server, and only if it is the only exact one.
  const status = { 'relay.example.test': { ok: true }, 'smtp.example.test': { ok: false } }, names = ['relay.example.test', 'smtp.example.test'].map((name) => ({ name, on: true }));
  assert.match(said({ status }), /A connector names its certificate by issuer and subject: send connector Outbound\..*-Fqdn \S*relay\.example\.test.*Exchange looks for the exact name/);
  for (const more of [{}, { status: { 'relay.example.test': { ok: false } } }, { status, names }]) assert.match(said(more), /-Fqdn \S*(?:&lt;|<)name in the certificate(?:&gt;|>)/);
  assert.doesNotMatch(said(), /at any renewal/);
  for (const more of [{ caProfileId: 'acme' }, { certificateId: 'crt' }]) assert.match(said(more), /Public CA can change its issuer at any renewal/);
});

test('a row that is selected by its ID goes by the name the system gave it', async () => {
  const ids = ['1', '2', '3', '4'].map((n) => `0000000${n}-1111-4222-8333-444444444444`);
  const zone = { kind: 'captive_portal', description: 'Captive Portal zone HTTPS certificate', params: ['uuid'] };
  const { V, inside } = flow();
  const at = (id) => ({ binding: 'captive_portal?uuid=' + id });
  const places = V.secureModel.connectionPlaces({ adapter: inside({ ...adapter, binding_kinds: [zone] }), connection,
    answer: inside({ inventory: { places: [{ ...at(ids[0]), name: 'Guest network' }, { ...at(ids[1]), name: 'Twin' }, { ...at(ids[2]), name: 'Twin' }, { ...at(ids[3]), name: ids[3] }] } }) });
  const names = V.secureModel.rowNames(places);
  const text = (id, known) => V.secureModel.placeText(new Map([[zone.kind, zone]]), inside({ kind: zone.kind, params: { uuid: id } }), known);
  assert.match(text(ids[0], names), /: Guest network$/);
  for (const id of ids.slice(1)) assert.ok(text(id, names).endsWith(id), 'no name, or one that two rows have');
  assert.ok(text(ids[0]).endsWith(ids[0]), 'in a window that did not read the system');
});

test('the review names everything that selects a place, and no stored credential', () => {
  const secret = { kind: 'tls_secret', description: 'TLS secret in a namespace', params: ['namespace', 'secret_name'] };
  const p12 = { kind: 'linux_pfx', description: 'Linux PKCS#12 file', params: ['pkcs12_path', 'password_secret_id'] };
  const { V, inside } = flow();
  const text = (kind, params) => V.secureModel.placeText(new Map([[kind.kind, kind]]), inside({ kind: kind.kind, params }));
  assert.match(text(secret, { namespace: 'prod', secret_name: 'payments-gateway' }), /namespace prod, secret name payments-gateway$/);
  const iis = { kind: 'iis', description: 'IIS HTTPS site binding (Windows Server 2019, build 17763, or later)', params: ['site', 'ip', 'port', 'hostname'] };
  assert.equal(text(iis, { ip: '*', port: '9443', site: 'Default Web Site', hostname: '', 'option.iis_ssl_mode': 'auto' }), 'IIS website: Default Web Site, port 9443');
  assert.equal(text(iis, { ip: '192.0.2.7', port: '443', site: 'Shop', hostname: 'shop.example.test' }), 'IIS website: Shop, shop.example.test, 192.0.2.7, port 443');
  assert.match(text(p12, { pkcs12_path: '/etc/app/tls.p12', password_secret_id: 'sec_1' }), /pkcs12 path \/etc\/app\/tls\.p12$/);
});

test('one of several ways to name a place is a choice with one field', () => {
  const { logic, inside } = flow();
  const kind = { kind: 'cloud', description: 'Cloud certificate', params: ['arn', 'slot'], endpoint_optional: true,
    one_of: [{ param: 'slot', label: 'Import a new certificate', field: 'Name for it' }, { param: 'arn', label: 'Replace an imported certificate', field: 'ARN' }] };
  const kinds = logic.fillInKinds(inside({ adapter: { ...adapter, binding_kinds: [kind, profile] } }));
  assert.deepEqual(plain(kinds.map((k) => [k.id, k.params, k.choice?.field ?? null])), [['cloud slot', ['slot'], 'Name for it'], ['cloud arn', ['arn'], 'ARN'], ['profile/tls', ['entry'], null]]);
  const p = logic.typedPlace(kinds[0], { slot: 'shop' }, { connection });
  assert.deepEqual([p.key, p.detail, p.typed], ['cloud?slot=shop', 'shop', true]);
});

test('what is decided about a place does not say which place it is, and only a described place is asked what the list answers', () => {
  const { logic } = flow();
  const kind = { kind: 'store', description: 'Keystore', params: ['path', 'password_secret_id'], options: [{ name: 'option.missing', label: 'This file', default: 'stop', values: ['stop', 'create'], unlisted: true }] };
  const typed = logic.typedPlace(kind, { path: '/etc/a.p12' }, { connection });
  assert.deepEqual([typed.key, typed.secret, typed.options.length, plain(typed.params)], [logic.placeKey('store', { path: '/etc/a.p12', password_secret_id: 'sec', 'option.missing': 'create' }), 'password_secret_id', 1, { 'option.missing': 'stop', path: '/etc/a.p12' }]);
  const listed = logic.connectionPlaces({ answer: { inventory: { objects: [], bindings: {}, places: [{ binding: 'store?path=%2Fetc%2Fa.p12', name: 'a.p12', managed: true, subject: 'CN=a.example.test,O=Example' },
    { binding: 'store?path=%2Fetc%2Fb.p12', name: 'b.p12', managed: false, cause: { code: 'x', summary: 'Somebody else renews it.' } }] } }, adapter: { ...adapter, binding_kinds: [kind] }, connection });
  assert.deepEqual(plain(listed.map((p) => [p.detail, p.options.length, p.certificate?.names ?? null, p.reason])), [['a.p12', 0, ['a.example.test'], ''], ['b.p12', 0, null, 'Somebody else renews it.']]);
  // A new read keeps what was decided.
  const draft = logic.draftOf(undefined, undefined, {});
  draft.places = [{ ...typed, params: { ...typed.params, 'option.missing': 'create', password_secret_id: 'sec' } }];
  logic.takeRead(draft, [logic.typedPlace(kind, { path: '/etc/a.p12' }, { connection })]);
  assert.deepEqual(plain(draft.places[0].params), { path: '/etc/a.p12', 'option.missing': 'create', password_secret_id: 'sec' });
});

test('the name of a known service fills in its port, its protocol and what else it needs', () => {
  const { logic } = flow();
  const kind = { kind: 'generic_unit', description: 'Service', params: ['unit', 'fullchain_path', 'key_path', 'key_uid'], optional_params: ['key_uid'], options: [{ name: 'option.probe_protocol', default: 'tls', values: [] }],
    pem_templates: [{ unit: 'mail.service', port: 25, key_owner: 'root', probe_protocol: 'smtp_starttls' }, { unit: 'proxy.service', port: 443, key_owner: 'service' }] };
  const paths = { fullchain_path: '/etc/a.pem', key_path: '/etc/a.key' };
  const mail = logic.typedPlace(kind, { unit: 'mail.service', ...paths }, { connection });
  assert.deepEqual([mail.endpoint.port, mail.params['option.probe_protocol'], mail.options.length], [25, 'smtp_starttls', 0]);
  assert.deepEqual(plain(logic.missingOf(kind, { unit: 'mail.service', ...paths })), []);
  assert.deepEqual(plain(logic.missingOf(kind, { unit: 'proxy.service', ...paths })), ['key_uid']);
});

test('the first delivery is a line of its own above the button, and the choice about renewal stands with the list', () => {
  const production = [{ type: 'certificate', name: 'Shop' }];
  const draft = (r) => page(setup({ state: 'draft', steps: [], review: { production, ...r } }), null);
  const both = draft({ approvals: [{ action: 'standing', place: -1 }], standing: { actions: ['deliver', 'renew'], expiresAt: null, places: [{ system: 'Branch firewall', kind: 'global/admin', params: {} }], others: 0 } });
  assert.match(both, /Renew and install by itself<\/span><\/label>\s*<h3[^>]*>With this you approve/);
  const lines = [...both.matchAll(/<li>(.*?)<\/li>/gs)].map((m) => m[1].replace(/<[^>]+>/g, '')).filter((l) => /private key on|without asking/.test(l));
  assert.equal(lines.length, 2);
  assert.match(lines[0], /^Put .* and its private key on Branch firewall, .*, now$/);
  // An approval that names this delivery is that line already.
  assert.doesNotMatch(draft({ approvals: [{ action: 'pair', place: 0 }] }), /, now</);
});

test('a certificate the target can never take leads to another one, not to the same delivery again', () => {
  const { V, inside } = flow();
  Object.assign(V.causes.CODES, { example_key_type: { otherCertificate: true, text: () => 'It needs another key.' } });
  const next = V.model.nextStep(inside({ id: 'b', kind: 'site', params: {}, endpoints: [], versions: [{ number: 1 }], deployment: { id: 'd', jobId: 'j', state: 'needs_attention', mode: 'deploy', versionNumber: 1, bindings: [],
    failure: { code: 'example_key_type', summary: 'It needs another key.', evidence: {} } } }), null);
  assert.deepEqual([next.kind, next.label], ['switch', 'Use another certificate…']);
});

test('the review names the Windows agents an approval covers and the ones that are added', () => {
  const agents = [{ id: 'a', name: 'ca1.example.test' }, { id: 'b', name: 'ca2.example.test' }];
  const production = { production: [{ type: 'certificate', name: 'Shop' }], agents, standing: { actions: ['deliver', 'renew'], expiresAt: null, places: [{ system: 'Branch firewall', kind: 'global/admin', params: {} }], others: 0 } };
  const first = facts(production);
  assert.match(first, /Requests sent by ca1\.example\.test ca2\.example\.test An agent added later needs a new approval\./);
  const replaced = facts({ ...production, previous: { actions: ['deliver', 'renew'], places: 1, addedAgents: [agents[1]], approverDisabled: false } });
  assert.match(replaced, /It then also covers requests sent by ca2\.example\.test\./);
  assert.doesNotMatch(facts(), /Requests sent by/);
});

test('a link chooses the system, the place and the names in advance', () => {
  const { V } = flow();
  assert.equal(V.secure.href('con/1'), '#secure/system/con%2F1');
  const href = V.secure.href('con', { place: V.secureModel.placeKey('iis', { site: 'A & B' }), names: ['a.example.test', 'b.example.test'], certificate: 'crt' });
  const query = new URLSearchParams(href.split('?').slice(1).join('?'));
  assert.deepEqual(plain(V.secureModel.parseKey(query.get('place'))), { kind: 'iis', params: { site: 'A & B' } });
  assert.deepEqual([query.getAll('name'), query.get('certificate')], [['a.example.test', 'b.example.test'], 'crt']);
});

test('an installation without the agent channel starts with its connections instead of an error', async () => {
  const answers = { systemSetups: { systemSetups: [] }, adapters: { adapters: [adapter] }, connectionProfiles: { connectionProfiles: [connection] } };
  const failure = (status) => (name) => { if (name === 'hosts') throw Object.assign(new Error('not found'), { status }); return answers[name]; };
  const without = flow({ answer: failure(404) });
  assert.match(without.V.views.secure.render(await without.V.views.secure.load()).text, /Branch firewall/);
  // Every other failure stays a failure.
  await assert.rejects(flow({ answer: failure(503) }).V.views.secure.load());
});

test('the review of a new place names the window that the certificate already has there', () => {
  const place = { kind: 'global/admin', params: {}, options: {}, endpoints: [{ host: 'fw.example.test', port: 8443 }], check: 'wire' };
  const shown = (window) => words({ text: page(setup({ state: 'draft', version: 'v1', review: { places: [{ ...place, ...(window && { window }) }] } })) });
  assert.match(shown({ system: false, days: 'daily', startUtc: '22:00', endUtc: '04:00', timeZone: 'Europe/Vienna' }), /Maintenance window: its own, every day, 22:00 to 04:00 Europe\/Vienna, ends the next day\. The certificate already has it on this system\./);
  assert.match(shown({ system: false, days: 'off', startUtc: '', endUtc: '' }), /Maintenance window: its own, any time\./);
  assert.doesNotMatch(shown(), /Maintenance window/);
});
