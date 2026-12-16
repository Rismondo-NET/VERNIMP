import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

async function preview(uses, role = 'admin') {
  const binding = { id: 'existing', kind: 'listener', certificateId: 'site', certificateName: 'Site', versions: [{ number: 2 }] };
  const manifest = { type: 'device', capabilities: {}, binding_kinds: [
    { kind: 'listener', description: 'Listener' },
    { kind: 'table/service', description: 'Service <profile>', params: ['entry'] },
    { kind: 'portal', description: 'Shared portal' },
  ] };
  const consumer = { id: 'device', connectionProfileId: 'original', adapterType: manifest.type, manifest, bindings: [binding] };
  const result = {};
  const note = 'Unrecognized <entry>';
  const calls = [];
  const V = {
    app: { session: { user: { role } } }, views: {}, current: { data: consumer, hash: '#consumers/device?binding=existing' },
    connections: { identitySummary: () => '' },
    api: { call: async name => {
      calls.push(name);
      return { objectName: 'next', notes: [note, 'Independent note'], changes: [], approval: { required: 'none' },
        coverage: { objects: [{ object: 'old', replaced: true, report: 'incomplete', uses, other: [note] }] } };
    } },
  };
  const context = vm.createContext({ window: { Vernimp: V }, URLSearchParams, Intl });
  for (const script of ['ui', 'model', 'pieces', 'views-certs']) {
    vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), context);
    if (script === 'ui') V.ui.openModal = () => ({ querySelector: id => id === '#preview-result' ? result : {} });
  }
  await V.actions.run('preview', { dataset: { consumer: consumer.id, binding: binding.id } });
  assert.deepEqual(calls, ['preview']);
  const fields = href => {
    const route = Object.fromEntries(new URLSearchParams(href.replaceAll('&amp;', '&').split('?')[1]));
    let form;
    V.forms = { mount: (_, spec) => { form = spec; } };
    const data = { consumer, adapters: [manifest], certificates: [{ id: 'other' }, { id: 'site' }] };
    const moved = { ...data, consumer: { ...consumer, connectionProfileId: 'different' } };
    const stale = V.views['binding-new'].render(moved, route).text;
    assert.match(stale, /Connection changed/);
    assert.doesNotMatch(stale, /form-host/);
    V.views['binding-new'].bind({ querySelector: id => id === '#form-host' ? {} : null }, data, route);
    return Object.fromEntries(form.fields({}).map(f => [f.name, f.value]));
  };
  return { html: result.innerHTML, fields };
}

test('Preview opens exact existing bindings and prefills only unpaired services in the regular editor', async () => {
  const { html, fields } = await preview([
    { key: 'listener', state: 'replaced', consumerId: 'device', bindingId: 'existing' },
    { key: 'table/service?entry=A%2BB+C', state: 'unpaired', multiple: true },
    { key: 'table/service?entry=branch', state: 'paired', consumerId: 'other', bindingId: 'owned' },
    { key: 'table/service?entry=shared', state: 'paired', consumerId: 'device', bindingId: 'other-cert' },
    { key: 'table/service?entry=list', state: 'retained', consumerId: 'device', bindingId: 'list' },
    { key: 'portal', state: 'unpaired' },
  ]);
  assert.match(html, /Replaced by this delivery.*#consumers\/device\?binding=existing" data-action="cancel-editor"/s);
  assert.match(html, /Needs a separate binding.*Service &lt;profile&gt; · entry = A\+B C.*Review the full list/s);
  assert.match(html, /Bound on another consumer.*#consumers\/other\?binding=owned/s);
  assert.match(html, /Bound to another certificate.*#consumers\/device\?binding=other-cert/s);
  assert.match(html, /this entry stays.*#consumers\/device\?binding=list/s);
  assert.match(html, /usage report was incomplete.*Independent note/s);
  assert.equal(html.match(/Unrecognized &lt;entry&gt;/g).length, 1);
  assert.doesNotMatch(html, /<entry>|<profile>|No other uses/);
  const drafts = [...html.matchAll(/href="(#consumers\/device\/bind\?[^"]+)"/g)].map(m => fields(m[1]));
  assert.deepEqual(drafts, [
    { certificateId: 'site', kind: 'table/service', 'param.entry': 'A+B C', endpoints: undefined, firstDelivery: 'automatic' },
    { certificateId: 'site', kind: 'portal', endpoints: undefined, firstDelivery: 'automatic' },
  ]);
});

test('Ambiguous, missing and unsupported selections never propose a binding', async () => {
  const { html } = await preview([
    { key: 'portal', state: 'uncertain' },
    { key: 'table/service?entry=one&entry=two', state: 'unpaired' },
    { key: 'table/service', state: 'unpaired' },
    { key: 'unknown?<unsafe>', state: 'unpaired' },
    { key: 'portal?extra=wrong', state: 'unpaired' },
  ]);
  assert.match(html, /Selection or binding uncertain.*preview again/s);
  assert.doesNotMatch(html, /<unsafe>|href=|Review new binding|Needs a separate binding|No other uses/);
});

test('A restricted preview keeps ordinary notes and renders no device-wide actions', async () => {
  for (const role of ['operator', 'scoped']) {
    const { html } = await preview([{ key: 'table/service?entry=private', state: 'unpaired' }], role);
    assert.match(html, /Unrecognized &lt;entry&gt;.*Independent note/s);
    assert.doesNotMatch(html, /What may still|private|href=/);
  }
});
