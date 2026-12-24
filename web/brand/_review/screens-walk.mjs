// Review tool: the parts "samples" and "screens" of check.mjs. Sample data and its shapes against the real server, and
// every screen of the real server in both themes: nothing scrolls sideways, contrast, spacing and geometry. "screens"
// looks at 1280 px, "screens-narrow" at 390 px.
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import vm from 'node:vm';
import { sleep } from './browser.mjs';
import { geometryWalk, SPACING } from './geometry-walk.mjs';
import { placeAction } from './system-page.mjs';

const sampleDir = new URL('./samples/', import.meta.url);
const sampleAreas = await Promise.all(readdirSync(sampleDir, { withFileTypes: true })
  .filter((entry) => entry.isFile() && entry.name.endsWith('.mjs'))
  .map((entry) => entry.name).sort()
  .map((name) => import(new URL(name, sampleDir))));

// ---- shape of the console's sample data against the real server ------------------------------
const DYNAMIC = new Set(['previousBinding', 'params', 'detail', 'evidence', 'objectLabels']); // maps with data-dependent keys (evidence: per cause code, objectLabels: per object id)
const OPTIONAL = new Set(['error', 'cause', 'rollbackJobId', 'statusDetail', 'reason', 'internalCaFingerprint', 'confirmationRules', 'recentConfirmation', 'reissueDelivery', 'servedIssuer', 'keyFingerprint', 'hasHistory', 'clockOffset', 'hint', 'placeholder', 'one_of']); // omitempty
const OPTIONAL_AT = { // omitempty in one view only
  'alerts.alerts[].cause': new Set(['nextStep', 'page', 'pageName']),
  'incidents.incidents[].cause': new Set(['nextStep', 'page', 'pageName']),
  'certificate.places[]': new Set(['servedFingerprint']),
  'systems.systems[]': new Set(['seen', 'address', 'incident', 'place', 'reason', 'agent', 'hostId', 'connectionId']),
  'adapters.adapters[].binding_kinds[]': new Set(['keeps_key']),
  'adapters.adapters[].binding_kinds[].options[]': new Set(['words']),
  'finishedJobs.jobs[]': new Set(['subjectName']),
  'alerts.alerts[]': new Set(['certificateId', 'certificateName', 'clearToken', 'cleared']),
  'connectionProfiles.connectionProfiles[]': new Set(['availableTeamIds', 'inUse', 'environmentLocked']),
  'dnsProviders.providers[]': new Set(['help', 'tested', 'singleZone', 'common', 'journaledOnly', 'challenge', 'problem']),
};
function compareShape(sample, real, path, out) {
  if (sample === null || real === null || sample === undefined || real === undefined) return;
  if (Array.isArray(sample) !== Array.isArray(real)) return out.push(`${path}: array against non-array`);
  if (Array.isArray(real)) {
    // Items that name their type (the adapters) are compared with the sample item of the same type; the other lists by their first item.
    if (real.length && real.every((r) => typeof r?.type === 'string' && r.type)) {
      for (const r of real) {
        const match = sample.find((x) => x?.type === r.type);
        if (match) compareShape(match, r, path + '[]', out);
        else if (r.type === real[0].type && sample.length) compareShape(sample[0], r, path + '[]', out);
      }
      return;
    }
    if (sample.length && real.length) compareShape(sample[0], real[0], path + '[]', out);
    return;
  }
  if (typeof real !== 'object' || typeof sample !== 'object') {
    if (typeof real !== typeof sample) out.push(`${path}: ${typeof sample} against ${typeof real}`);
    return;
  }
  const last = path.split('.').pop();
  if (DYNAMIC.has(last)) return;
  for (const key of Object.keys(real)) if (!(key in sample) && !OPTIONAL.has(key) && !OPTIONAL_AT[path]?.has(key)) out.push(`${path}.${key}: the server sends it, the sample lacks it`);
  for (const key of Object.keys(sample)) if (!(key in real) && !OPTIONAL.has(key) && !OPTIONAL_AT[path]?.has(key)) out.push(`${path}.${key}: the sample has it, the server does not send it`);
  for (const key of Object.keys(sample)) if (key in real) compareShape(sample[key], real[key], `${path}.${key}`, out);
}

/** What the areas ask of the server for their shapes and routes. */
async function fixturesOf({ get, certificateId, consumerId, connectionId, production }) {
  return { certificateId, consumerId, connectionId, production, get, deploymentsNow: (await get('/api/v1/deployments')).deployments, jobsNow: (await get('/api/v1/jobs')).jobs };
}

/** @param {object} c everything check.mjs hands over (see walkContext there), with one delivered certificate (lab-seed.mjs) */
export async function samplesWalk(c) {
  const { browser, server, api, get, check, hash, problemsOf, root, production } = c;
  // =========================================================================================
  // 11. Sample data only on request, and always labelled.
  // =========================================================================================
  console.log('\n-- sample data --');
  const demo = await browser.newPage();
  await demo.goto(server.url + '/?sample');
  await demo.wait(`!document.querySelector('#shell').hidden`, 'the sample shell');
  check('sample: labelled in the header and in a banner, with the way out', !(await demo.eval(`document.querySelector('#mode-chip').hidden`)) && /Sample data/.test(await demo.text('#banners')) && /Leave sample mode/.test(await demo.text('#banners')));
  for (const route of sampleAreas.flatMap((area) => area.sampleRoutes || [])) {
    await hash(demo, route);
    const h1 = await demo.text('#main h1');
    check(`sample: ${route} renders (${h1})`, !!h1 && !/could not|Not found|not available/i.test(h1), h1);
  }
  await hash(demo, 'settings/mcp');
  check('sample: MCP shows example token metadata', (await demo.text('#main table')).includes('Certificate inventory'));
  await hash(demo, 'reports/inventory');
  for (const width of [1280, 390]) {
    await demo.size(width, width === 390 ? 844 : 900);
    for (const theme of ['dark', 'light']) {
      await demo.scheme(theme);
      const valid = await demo.eval(`(() => {
        return !!document.querySelector('.report-agenda .state') &&
          !document.querySelector('#main a[download]') &&
          !document.querySelector('.report-month') &&
          !!document.querySelector('[aria-labelledby=report-timeline] svg') &&
          document.documentElement.scrollWidth <= innerWidth;
      })()`);
      check(`reports: weekly agenda and responsive timeline at ${width} px in ${theme}`, valid);
      await demo.shot(`reports-sample-${theme}-${width}`);
    }
  }
  await hash(demo, 'consumers/cns_vpn');
  await placeAction(demo, 'rollback');
  await demo.wait(`document.querySelector('#modal').open`, 'the dialog');
  check('sample: an action says it sends nothing', /Sample data: confirming sends nothing/.test(await demo.text('#modal')));
  await demo.click('#action-submit');
  await sleep(500);
  check('sample: confirming it sends nothing and changes nothing', /nothing was sent/i.test(await demo.text('#action-error')) && !demo.requests.some((r) => r.url.includes('/api/')), JSON.stringify(demo.requests.filter((r) => r.url.includes('/api/')).map((r) => r.url)));
  check('sample: no script error', problemsOf(demo).length === 0, problemsOf(demo).join(' | '));
  await demo.close();

  // The sample set is held to the real shapes.
  const sandbox = { window: { Vernimp: { api: { ApiError: class extends Error {} } } } };
  vm.runInNewContext(readFileSync(join(root, 'web', 'static', 'sample.js'), 'utf8'), sandbox);
  const sample = sandbox.window.Vernimp.sample(Date.now());
  const sampleFixtures = await fixturesOf(c);
  const pairs = sampleAreas.flatMap((area) => area.shapes?.(sampleFixtures) || []);
  for (const [name, params, path] of pairs) {
    const differences = [];
    compareShape(sample.handler(name, params), await get(path), name, differences);
    check(`sample shape: ${name} matches what the server sends`, differences.length === 0, differences.join('; '));
  }
  const preview = await api.call('POST', '/api/v1/approvals/preview', { action: 'issue', certificateId: production.prodCertId });
  const differences = [];
  compareShape(sample.handler('approvalPreview', { action: 'issue' }), preview.body, 'approvalPreview', differences);
  check('sample shape: approvalPreview matches what the server sends', preview.status === 200 && differences.length === 0, differences.join('; '));
}

/** Every screen at one width, in both themes. */
export async function screensWalk(c, width) {
  const { browser, server, check, hash, OVERFLOW, CONTRAST, fixture, consumerId } = c;
  const sampleFixtures = await fixturesOf(c);
  // A connection that signs in with a certificate has parts of its own.
  await fixture('entra-expiring');
  await fixture('host-active');
  console.log('\n-- every screen --');
  const routes = (await Promise.all(sampleAreas.map((area) => area.liveRoutes?.(sampleFixtures) || []))).flat();
  const sweep = await browser.newPage({ width: 1280, height: 900 });
  await sweep.goto(server.url + '/');
  await sweep.wait(`!document.querySelector('#shell').hidden`, 'the shell for the sweep');
  const contrast = [];
  const tight = new Set();
  const held = new Set();
  const settingsHeads = [];
  const tabbed = new Set();
  const expectedTabs = new Set();
  await sweep.size(width, width === 390 ? 844 : 900);
  sweep.state.width = width;
  const sideways = [];
  for (const [name, route] of routes) {
    await hash(sweep, route);
    const h1 = await sweep.text('#main h1');
    if (!h1 || /could not|Not found|not available/i.test(h1)) check(`screen ${name} at ${width}`, false, h1);
    const o = await sweep.eval(OVERFLOW);
    const spacing = await sweep.eval(SPACING);
    spacing.tight.forEach((t) => tight.add(`${name} at ${width}: ${t}`));
    spacing.held.forEach((h) => held.add(`${name}: ${h}`));
    const head = await sweep.eval(`(() => {
      const nav = document.querySelector('#main .section-tabs[aria-label="Settings sections"]');
      if (!nav) return null;
      const h = document.querySelector('#main h1');
      return {
        title: h.textContent.trim(),
        tabs: [...nav.querySelectorAll('a')].map((link) => link.textContent.trim()),
        tab: nav.querySelector('[aria-current=page]')?.textContent.trim(),
        below: nav.getBoundingClientRect().top >= h.getBoundingClientRect().bottom,
      };
    })()`);
    if (head) {
      head.tabs.forEach((tab) => expectedTabs.add(tab));
      tabbed.add(head.tab);
      if (head.title !== head.tab || !head.below) settingsHeads.push(`${name} at ${width}: ${JSON.stringify(head)}`);
    }
    if (o.scroll > 0) sideways.push(`${name} +${o.scroll} ${o.over.join(',')}`);
    for (const scheme of ['dark', 'light']) {
      await sweep.scheme(scheme);
      await sweep.shot(`${name}-${scheme}-${width}`);
      if (width === 1280) {
        const c = await sweep.eval(CONTRAST);
        if (c.bad.length) contrast.push(`${name}/${scheme}: ${c.bad.join('; ')}`);
      }
    }
    await sweep.scheme('dark');
  }
  check(`no screen scrolls sideways at ${width} px`, sideways.length === 0, sideways.join(' | '));
  if (width === 1280) check('contrast: every judged text meets WCAG AA on every screen in both themes', contrast.length === 0, contrast.join(' | '));
  console.log(`     button rows the spacing rule holds apart: ${[...held].join(' | ')}`);
  check('no button row touches the box, list or heading above it', tight.size === 0 && held.size > 0, [...tight].join(' | ') || 'the measure found no row at all');
  const missingTabs = [...expectedTabs].filter((tab) => !tabbed.has(tab));
  check('settings: on every tab the tabs stand above a title that names the tab', expectedTabs.size > 0 && missingTabs.length === 0 && settingsHeads.length === 0, [...missingTabs, ...settingsHeads].join(' | '));
  if (width > 390) return sweep.close();
  await sweep.click('#nav-toggle');
  check('390: the menu opens, and lists the console\'s sections without Platform', (await sweep.eval(`getComputedStyle(document.querySelector('#main-navigation')).display!=='none'`)) && !/Platform|Updates|Agents|Backup/.test(await sweep.text('#main-navigation')), await sweep.text('#main-navigation'));
  await sweep.shot('menu-open-dark-390');

  // One geometry in both themes, with the layout's measured values.
  console.log('\n-- geometry --');
  await geometryWalk({
    page: sweep, check, hash, shots: true,
    routes: [['overview', 'overview'], ['certificates', 'certificates'], ['consumer', `consumers/${consumerId}`], ['settings-updates', 'settings/updates'], ['settings-ca', 'settings/ca']],
  });
  await sweep.close();
}
