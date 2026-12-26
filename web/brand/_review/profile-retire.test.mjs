import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

function setup(answer) {
  const actions = {}, toasts = [], dialogs = [], calls = [];
  let nodes = {};
  const answers = Array.isArray(answer) ? [...answer] : null;
  const V = {
    app: { session: { user: { role: 'admin' } }, reload() {} }, views: {},
    forms: { explain: (e) => e.message }, caReissue: { href: (id) => `#settings/ca/reissue/${id}` },
    pieces: { confirmAction: (spec) => { V.confirm = spec; } },
    api: { isSample: () => false, call: async (name, opts) => {
      V.called = [name, opts.params.id];
      calls.push([name, opts.body]);
      const next = answers ? answers.shift() : answer;
      if (next instanceof Error) throw next;
      return next;
    } },
  };
  const context = vm.createContext({ window: { Vernimp: V }, location: {}, URL, URLSearchParams, Intl });
  const run = (name) => vm.runInContext(readFileSync(new URL(`../../static/${name}.js`, import.meta.url), 'utf8'), context);
  run('ui'); run('tables');
  V.actions = { register: (name, fn) => { actions[name] = fn; } };
  V.ui.toast = (...args) => toasts.push(args);
  V.ui.closeModal = () => { V.closed = true; };
  V.ui.openModal = (body) => { nodes = {}; dialogs.push(body.text); return { querySelector: (s) => body.text.includes(`id="${s.slice(1)}"`) ? (nodes[s] ??= { isConnected: true, focus() { V.focused = s; } }) : null }; };
  run('profile-retire');
  const element = (kind = 'ca', type = '') => ({ dataset: { id: 'one', name: 'Lab CA', kind, type }, textContent: 'Retire profile…' });
  return { V, actions, toasts, dialogs, calls, element, node: (s) => nodes[s] };
}

test('what still needs a profile is named, and the way out is the main button', async () => {
  const cert = { id: 'crt_1', name: 'web.example.test' };
  for (const [kind, found, label, href] of [
    ['ca', { need: 'certificates', certificates: [cert] }, 'Replace certificates…', '#settings/ca/reissue/one'],
    ['ca', { need: 'reissue' }, 'Open the replacement', '#settings/ca/reissue/one'],
    ['ca', { need: 'revocation', certificates: [cert, { ...cert, id: 'crt_2', validUntil: '2027-03-01T00:00:00Z' }] }, 'Open web.example.test', '#certificates/crt_1'],
    ['dns', { need: 'certificates', certificates: [cert], replacements: { providers: [], kept: [{ ...cert, need: 'order', reason: 'An order runs.' }] } }, 'Open web.example.test', '#certificates/crt_1'],
    ['dns', { need: 'certificates', certificates: [cert], replacements: { providers: [], kept: [{ ...cert, need: 'team', reason: 'Not assigned.' }] } }, 'Open teams', '#settings/teams'],
    ['dns', { need: 'certificates', certificates: [cert], replacements: { providers: [], kept: [{ ...cert, need: 'order', reason: 'An order runs.' }, { ...cert, need: 'provider', reason: 'No other fits.' }] } }, 'Add a DNS provider', '#settings/dns/new?for=retire&profile=one'],
    ['dns', { need: 'dns_record', jobId: 'job_1' }, 'Open the job', '#jobs/job_1'],
    ['ca', { need: 'work', jobId: 'job_2' }, 'Open the job', '#jobs/job_2'],
    ['ca', { need: 'enrollment' }, 'Open SCEP and EST', '#settings/scep'],
    ['dns', { need: 'team' }, 'Open teams', '#settings/teams'],
  ]) {
    const t = setup({ name: 'Lab CA', ready: false, reason: 'The reason.', certificates: [], ...found });
    await t.actions['retire-profile'](t.element(kind));
    assert.deepEqual([...t.V.called], [`${kind}ProfileRetirement`, 'one']);
    // Without another provider the dialog says what the way out leads to, not the general reason.
    const kept = found.replacements?.kept;
    assert.match(t.dialogs[0], !kept ? /Lab CA is still needed[\s\S]*The reason\./
      : kept.some((c) => c.need === 'provider') ? /web\.example\.test proves its names through Lab CA\. No other DNS provider fits\./ : /through Lab CA\. What is in the way of a move:/);
    for (const c of kept || []) assert.ok(t.dialogs[0].includes(c.reason));
    const way = t.dialogs[0].match(/<a class="button primary[^>]*href="([^"]*)">([^<]*)</);
    assert.deepEqual([way[2], way[1].replaceAll('&amp;', '&')], [label, href]);
    assert.equal(t.V.confirm, undefined);
  }
  const plain = setup({ name: 'Lab CA', ready: false, need: 'work', reason: 'Review active approvals first.', certificates: [] });
  await plain.actions['retire-profile'](plain.element());
  assert.doesNotMatch(plain.dialogs[0], /button primary/);
});

test('a long list of certificates stays short', async () => {
  const certificates = Array.from({ length: 30 }, (_, i) => ({ id: `crt_${i}`, name: `host-${i}.example.test` }));
  const t = setup({ name: 'Lab CA', ready: false, need: 'certificates', reason: 'x', certificates });
  await t.actions['retire-profile'](t.element());
  const [shown, rest] = t.dialogs[0].split('<details');
  assert.equal(shown.match(/<li>/g).length, 8);
  assert.match(rest, /<summary>Show 22 more<\/summary>/);
  assert.equal(rest.match(/<li>/g).length, 22);
});

test('the consequence is said before, and the request names the profile', async () => {
  for (const [kind, type, words] of [['ca', '', /key of its account/], ['ca', 'adcs', /no longer orders certificates/], ['dns', '', /stored credential for good/]]) {
    const t = setup({ name: 'Lab CA', ready: true, certificates: [] });
    await t.actions['retire-profile'](t.element(kind, type));
    assert.equal(t.dialogs.length, 0);
    assert.equal(t.V.confirm.heading, 'Retire Lab CA');
    assert.match(t.V.confirm.body.text, words);
    assert.match(t.V.confirm.body.text, /cannot be undone/);
    assert.deepEqual(JSON.parse(JSON.stringify(t.V.confirm.request())), [kind === 'ca' ? 'retireCaProfile' : 'retireDnsProfile', { params: { id: 'one' }, body: { confirmName: 'Lab CA' } }]);
  }
  const failed = setup(new Error('no answer'));
  const element = failed.element();
  await failed.actions['retire-profile'](element);
  assert.deepEqual([failed.toasts[0][0], failed.V.confirm, element.disabled, element.textContent], ['no answer', undefined, false, 'Retire profile…']);
});

test('retired profiles are listed apart, and nothing is shown without one', () => {
  const { V } = setup({});
  assert.ok(!V.profileRetire.section([], String) && !V.profileRetire.section(undefined, String));
  const text = V.profileRetire.section([{ id: 'one', name: 'Old <CA>', environment: 'lab', type: 'acme', scope: ['https://ca.example.test/dir'], retiredAt: '2026-12-01T00:00:00Z' }], () => 'ACME').text;
  assert.match(text, /Retired \(1\)/);
  assert.match(text, /Old &lt;CA&gt;/);
  assert.match(text, /https:\/\/ca\.example\.test\/dir/);
  assert.doesNotMatch(text, /<button[^>]*data-action/);
});

const many = (n) => Array.from({ length: n }, (_, i) => ({ id: `crt_${i}`, name: `host-${i}.example.test` }));
const moves = (all, ends = 0) => all.map((c, i) => ({ ...c, approvalEnds: i >= all.length - ends }));
const offer = (over) => ({ id: 'dns_2', name: 'Next <DNS>', environment: 'lab', certificates: moves(many(37)), kept: [], reviewed: 'seen-1', ...over });
const needed = (providers, certificates = many(37)) => ({ name: 'Old DNS', ready: false, need: 'certificates', reason: 'x', certificates, replacements: { providers, kept: [] } });

test('all certificates move in one step, and the retirement follows', async () => {
  const t = setup([needed([offer({ certificates: moves(many(37), 2) }), offer({ id: 'dns_3', name: 'Small DNS', certificates: moves(many(5).slice(4)), kept: [{ id: 'crt_1', name: 'host-1.example.test', need: 'team', reason: 'Not assigned.' }] })]),
    { moved: 37 }, { name: 'Old DNS', ready: true, certificates: [] }]);
  await t.actions['retire-profile'](t.element('dns'));
  assert.match(t.dialogs[0], /37 certificates prove their names through Old DNS\.[\s\S]*<h3>37 certificates move<\/h3>/);
  assert.match(t.dialogs[0], /<option value="dns_2" selected>Next &lt;DNS&gt;<\/option>\s*<option value="dns_3" >Small DNS \(1 of 37\)/);
  assert.match(t.dialogs[0], /ends for 2 of them[\s\S]*Approve each again/);
  assert.deepEqual([...t.dialogs[0].matchAll(/>(host-\d+)\.example\.test<\/a><small>Its approval ends</g)].map((m) => m[1]), ['host-35', 'host-36'], 'the certificates that lose their approval are marked');
  assert.ok(t.dialogs[0].indexOf('host-35.') < t.dialogs[0].indexOf('host-0.'), 'and come first');
  assert.match(t.dialogs[0], /id="retire-move">Move 37 certificates</);
  // Another choice shows what it means before anything is sent.
  t.node('#retire-target').value = 'dns_3';
  t.node('#retire-target').onchange();
  assert.match(t.dialogs[1], /1 certificate cannot move[\s\S]*Not assigned\.[\s\S]*Move 1 certificate</);
  t.node('#retire-target').value = 'dns_2';
  t.node('#retire-target').onchange();
  assert.equal(t.calls.length, 1);
  await t.node('#retire-move').onclick();
  assert.deepEqual(JSON.parse(JSON.stringify(t.calls[1])), ['moveDnsCertificates', { dnsProfileId: 'dns_2', reviewed: 'seen-1' }]);
  assert.equal(t.V.confirm.heading, 'Retire Old DNS');
  assert.match(t.V.confirm.body.text, /37 certificates now use Next &lt;DNS&gt;\./);
});

test('those that stay are shown with their reason, and a refused move changes nothing', async () => {
  const kept = [{ id: 'crt_1', name: 'host-1.example.test', need: 'order', reason: 'An order for it has not ended.' }];
  const t = setup([needed([offer({ certificates: moves(many(1)), kept })], many(2)), new Error('The credential was refused.'), { moved: 1 },
    { ...needed([], many(2).slice(1)), replacements: { providers: [], kept } }]);
  await t.actions['retire-profile'](t.element('dns'));
  await t.node('#retire-move').onclick();
  assert.equal(t.node('#retire-error').textContent, 'The credential was refused.');
  assert.deepEqual([t.node('#retire-move').disabled, t.node('#retire-move').textContent], [false, 'Move 1 certificate']);
  await t.node('#retire-move').onclick();
  assert.match(t.dialogs.at(-1), /Old DNS is still needed<\/h2>\s*<p[^>]*role=\"status\"><strong>1 certificate now uses Next &lt;DNS&gt;\.[\s\S]*An order for it has not ended\.[\s\S]*Open host-1\.example\.test/);
  assert.equal(t.V.confirm, undefined);
});

test('what changed in the meantime is shown before anything moves', async () => {
  const other = offer({ id: 'dns_3', name: 'Small DNS', certificates: moves(many(1)) });
  const changed = Object.assign(new Error('Nothing was moved, because an approval changed.'), { status: 409 });
  const t = setup([needed([offer(), other], many(37)), changed, needed([other, offer({ certificates: moves(many(37), 1), reviewed: 'seen-2' })]), { moved: 37 }, { name: 'Old DNS', ready: true, certificates: [] }]);
  await t.actions['retire-profile'](t.element('dns'));
  assert.match(t.dialogs[0], /<summary>Show the 37 certificates that move</);
  await t.node('#retire-move').onclick();
  assert.match(t.dialogs[1], /role="status"><strong>Nothing was moved[\s\S]*"dns_2" selected[\s\S]*ends for 1 of them[\s\S]*host-36\.example\.test<\/a><small>Its approval ends/);
  assert.equal(t.V.confirm, undefined);
  await t.node('#retire-move').onclick();
  assert.equal(t.calls[3][1].reviewed, 'seen-2');
});

test('records that VERNIMP cannot remove are confirmed one by one, also with the same name', async () => {
  const records = [{ name: '_acme-challenge.a.example.test', value: 'value-1' }, { name: '_acme-challenge.a.example.test', value: 'value-2' }];
  const t = setup({ name: 'Old DNS', ready: false, need: 'dns_record', reason: "The credential can't be opened.", certificates: [], records });
  await t.V.profileRetire.resume('one');
  assert.match(t.V.confirm.body.text, /can(?:'|&#39;)t be opened[\s\S]*_acme-challenge\.a\.example\.test[\s\S]*value-1[\s\S]*_acme-challenge\.a\.example\.test[\s\S]*value-2/);
  assert.match(t.V.confirm.acknowledge, /I removed these records/);
  assert.deepEqual(JSON.parse(JSON.stringify(t.V.confirm.request()[1].body)), { confirmName: 'Old DNS', removedRecords: records });
  assert.equal(t.V.confirm.recover({ status: 409, message: 'It changed.' }).action.label, 'Review again');
});

test('a VERNIMP CA names everything that holds it, with a link and what to do', async () => {
  const holds = [['certificates', 'crt_1', 'Intranet'], ['scep', 'scp_1', 'Phones <1>'], ['setup', 'set_1', ''], ['reissue', '', 'a selection of certificates'], ['reissue', 'ca_2', 'Next CA'],
    ['renewal'], ['job', 'job_1', 'Mail'], ['job', 'job_2', ''], ['request', 'req_1', 'Shop'], ['rule', '', 'kiosk.example.test'], ['work', '', 'A restore waits.'], ['approval', 'apr_1', 'ca_template_logon']].map(([need, id, name]) => ({ need, id, name }));
  const t = setup({ name: 'Lab CA', ready: false, need: 'certificates', reason: 'x', certificates: [], issuing: { kind: 'root', validUntil: '2031-01-01T00:00:00Z', production: false, restored: false, unsignedRequests: [], unpublished: [], holds, withoutRenewal: { count: 0, certificates: [] } } });
  t.V.approvals = { ACTION_WORDS: { ca_template_logon: 'Allow logon' }, perform: () => assert.fail('asked although it is in use') };
  await t.actions['retire-profile'](t.element('ca', 'vernimp'));
  const text = t.dialogs[0];
  assert.deepEqual([...text.matchAll(/<a class="break" href="([^"]*)">([^<]*)</g)].map((m) => [m[1], m[2]]), [['#certificates/crt_1', 'Intranet'], ['#settings/scep/scp_1', 'Phones &lt;1&gt;'],
    ['#secure/set_1', 'A system'], ['#certificates/replace', 'a selection of certificates'], ['#settings/ca/reissue/ca_2', 'Next CA'], ['#jobs/job_1', 'Mail'], ['#jobs/job_2', 'A job'], ['#requests?request=req_1', 'Shop'], ['#approvals', 'Allow logon']]);
  assert.match(text, /Discard renewal…[\s\S]*Mail[\s\S]*Unfinished job[\s\S]*Show 4 more[\s\S]*Certificate request\. Open the request to check its progress\. Have another reviewer decide any request you submitted\.[\s\S]*<strong>kiosk\.example\.test<\/strong>[\s\S]*Rule in the configuration[\s\S]*A restore waits\./);
  assert.doesNotMatch(text, /button primary/, 'one certificate has its own link');
});

test('nothing on devices: the question says only what stays', async () => {
  const t = setup({ name: 'Lab CA', ready: true, certificates: [], issuing: { kind: 'root', validUntil: '2031-01-01T00:00:00Z', production: false, restored: false, unsignedRequests: [], unpublished: [], holds: [], withoutRenewal: { count: 0, certificates: [] } } });
  let asked;
  t.V.approvals = { perform: (spec) => { asked = spec; } };
  await t.actions['retire-profile'](t.element('ca', 'vernimp'));
  assert.match(asked.body.text, /can’t be made active again[\s\S]*until 1 Jan 2031/);
  assert.doesNotMatch(asked.body.text, /Certificates/);
  assert.deepEqual(JSON.parse(JSON.stringify([asked.question, asked.request()])), [{ action: 'ca_retire', caProfileId: 'one' }, ['retireCaProfile', { params: { id: 'one' }, body: { confirmName: 'Lab CA' } }]]);
});

test('after a restore the question gives no last date, and it names what the CA leaves behind', async () => {
  const issuing = { kind: 'root', validUntil: '2031-01-01T00:00:00Z', production: false, restored: true, holds: [], unsignedRequests: [{ id: 'crt_9', name: 'box.example.test' }],
    unpublished: [{ generation: 1, serialNumber: 'ab', notAfter: '2030-01-01T00:00:00Z', issuerUrl: 'http://pki.example.test/ca.crt', crlUrl: 'http://pki.example.test/ca.crl' }],
    withoutRenewal: { count: 2, certificates: [{ id: 'crt_1', name: 'door', validUntil: '2028-05-05T00:00:00Z' }, { id: 'crt_2', name: 'gate', validUntil: '2028-04-04T00:00:00Z' }] } };
  const ask = async (more) => {
    const t = setup({ name: 'Lab CA', ready: true, certificates: [], issuing: { ...issuing, ...more } });
    let asked;
    t.V.approvals = { perform: (spec) => { asked = spec; } };
    t.V.issuingCA = { RESTORED: 'Some may be missing.', unpublished: (all) => all.map((g) => `generation ${g.generation} at ${g.crlUrl}`) };
    await t.actions['retire-profile'](t.element('ca', 'vernimp'));
    return asked.body.text;
  };
  const restored = await ask({});
  assert.match(restored, /2 on devices stay valid\. Some may be missing\.[\s\S]*1 request waits for a signature[\s\S]*#certificates\/sign-csr\/crt_9[\s\S]*Not published[\s\S]*generation 1 at http:\/\/pki\.example\.test\/ca\.crl/);
  assert.doesNotMatch(restored, /knows of ends on/);
  assert.match(await ask({ restored: false }), /The last one VERNIMP knows of ends on 5 May 2028/);
  assert.match(await ask({ withoutRenewal: { count: 0, certificates: [] } }), /Some may be missing\./);
});
