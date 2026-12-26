import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

function consoleViews() {
  const actions = new Map();
  const V = {
    api: { isSample: () => false }, views: {}, serverSettings: { allowed: () => false }, actions: { register: (name, fn) => actions.set(name, fn), run: (name, el) => actions.get(name)(el) }, app: { session: { user: { role: 'admin' } } },
    settingsTitle() {},
  };
  const ctx = vm.createContext({ window: { Vernimp: V } });
  for (const script of ['ui', 'causes', 'causes/agent_update', 'causes/updates', 'tables', 'model', 'parts', 'views-overview', 'views-hosts', 'views-systems', 'views-updates', 'views-backup', 'views-address']) {
    vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), ctx);
  }
  return V;
}

test('the overview alert for a halted agent release opens update settings', () => {
  const V = consoleViews();
  const link = V.alertList([{
    state: 'open', condition: 'agent_update_release_halted', objectType: 'agent_release', objectId: 'fixture',
    page: 'settings/updates', pageName: 'platform updates',
  }]).text;
  assert.match(link, /href="#settings\/updates">Open platform updates/);
});

test('release verification alerts open platform updates', () => {
  const V = consoleViews();
  const markup = V.alertList([{
    state: 'open', condition: 'update_signature_invalid', objectType: 'release', objectId: 'fixture',
    page: 'settings/updates', pageName: 'platform updates',
  }]).text;
  assert.match(markup, /href="#settings\/updates">Open platform updates/);
});

test('a prepared update explains outstanding work before asking for a password', () => {
  const V = consoleViews();
  const render = (installBlocked) => V.views['settings-updates'].render({
    status: {
      state: 'Ready to install', installedVersion: '1.0.0', repository: 'example/repo',
      candidate: { version: '2.0.0', releaseId: 7, size: 1024, digest: 'c'.repeat(64), commit: 'e'.repeat(40) },
      actions: installBlocked ? ['cancel'] : ['install', 'cancel'], installBlocked,
    }, alerts: [],
  }).text;
  const blocked = render({ reason: 'Check the host.', jobId: 'job_123' });
    assert.match(blocked, /Waiting to install/);
  assert.match(blocked, /Check the host\./);
  assert.match(blocked, /href="#jobs\/job_123"/);
  assert.match(blocked, /Refresh status/);
  assert.doesNotMatch(blocked, /Review installation|Ready for your approval|Release source needs a new check/);
  assert.doesNotMatch(render({ reason: 'A notification is being sent.' }), /Open the blocking job/);
  assert.match(render(), /Review installation/);
});

test('technical details show how the offered platform release was verified', () => {
  const V = consoleViews();
  const fingerprint = 'a'.repeat(64);
  const render = (releaseVerification, state = 'Update available') => V.views['settings-updates'].render({
    status: {
      state, actions: [],
      candidate: { version: '2.0.0', releaseId: 7, size: 1024, digest: 'c'.repeat(64), commit: 'e'.repeat(40) },
      releaseVerification,
    },
    alerts: [],
  }).text;
  // Before Download & verify nothing has been compared yet, so the page must not say it was checked.
  assert.match(render({}), /Not signed: no signing keys are configured on this server\. Download & verify checks GitHub's digest and the tag commit\./);
  assert.doesNotMatch(render({}), /Checked against GitHub/);
  for (const state of ['Ready to install', 'Installing', 'Update complete']) {
    assert.match(render({}, state), /Not signed: no signing keys are configured on this server\. Checked against GitHub's digest and the tag commit\./);
  }
  assert.match(render({ publisherFingerprint: fingerprint }), new RegExp(`Signed by publisher <code>${fingerprint}</code>`));
  assert.doesNotMatch(render(undefined), /Not signed|Signed by publisher/);
});

test('update settings identify development trust', () => {
  const V = consoleViews();
  const render = (developmentTrust) => V.views['settings-updates'].render({
    status: { state: 'Up to date', actions: [], developmentTrust }, alerts: [],
  }).text;
  assert.match(render(true), /This server trusts development builds\./);
  assert.doesNotMatch(render(false), /trusts development builds/);
});

test('development trust explains the managed update block as information', () => {
  const V = consoleViews();
  const markup = V.views['settings-updates'].render({
    status: { state: 'Ready to check', repository: 'example/repo', actions: ['check'], developmentTrust: true, checkCauseCode: 'update_development_trust' },
    alerts: [],
  }).text;
  assert.match(markup, /Managed updates unavailable/);
  assert.match(markup, /cause is-info[^>]*data-cause="update_development_trust"/);
  assert.match(markup, /This server trusts development builds\. Install the release publisher pins/);
  assert.doesNotMatch(markup, /Could not check for updates|possible compromise/i);
});

function maintenancePanel(V, change = {}, days = 7, review) {
  const checkedAt = '2026-12-15T12:00:00Z';
  const status = {
    manualBackup: { state: 'ready', revision: 'r' },
    lastBackup: { name: 'local.vbackup', createdAt: '2026-12-08T12:00:00Z', authenticated: true, sizeBytes: 123, chainHead: { seq: 2, hash: 'a'.repeat(64) } },
    ageSeconds: 7 * 86400,
    maintenance: { checkedAt, queued: 0, running: 0, inProcess: 0, quarantined: false },
    ...change,
  };
  const page = V.views['settings-backup'].render({ status, policy: { backupMaxAgeDays: days }, review }).text;
  return page.split('aria-labelledby="panel-planned-maintenance"')[1]?.split('</section>')[0] || '';
}

test('maintenance is advisory, administrator only and makes no additional requests', async () => {
  const V = consoleViews();
  const calls = [];
  V.api.call = async (name) => {
    calls.push(name);
    return { backupStatus: {}, policy: { backupMaxAgeDays: 7 }, alerts: { alerts: [] } }[name];
  };
  const view = V.views['settings-backup'];
  const page = view.render(await view.load()).text;
  assert.match(page, /Work status unknown/);
  const panel = maintenancePanel(V);
  assert.match(panel, /Complete the manual checks before handover/);
  assert.match(panel, /Work checked <time datetime="2026-12-15T12:00:00Z"/);
  assert.match(panel, /Authenticated archive recorded within the age limit/);
  assert.match(panel, /does not pause work[^]*copy on another computer[^]*separate key[^]*restore rehearsal/);
  assert.match(panel, /no automatic failover[^]*Isolate the original writer/);
  assert.doesNotMatch(panel, /data-action|<button|safe to stop|ready for failover/i);
  for (const role of ['operator', 'viewer', 'scoped']) {
    V.app.session.user.role = role;
    assert.equal(maintenancePanel(V), '');
  }
  V.app.session.user.role = 'admin';
  V.api.isSample = () => true;
  assert.equal(maintenancePanel(V), '');
  assert.deepEqual(calls, ['backupStatus', 'policy', 'alerts']);
});

test('maintenance distinguishes missing, stale, unauthenticated and uncertain backup evidence', () => {
  const V = consoleViews();
  for (const [change, days, reason] of [
    [{ lastBackup: null }, 7, /No archive recorded/],
    [{ lastBackup: { authenticated: false, chainHead: {} } }, 7, /Archive not authenticated/],
    [{ ageSeconds: 7 * 86400 + 1 }, 7, /older than policy/],
    [{ ageSeconds: null }, 7, /age or policy unknown/],
    [{ ageSeconds: 0, lastBackup: { authenticated: true, createdAt: '2026-12-16T12:00:00Z', chainHead: {} } }, 7, /ahead of the work check/],
    [{}, 0, /Age warning off/],
    [{ manualBackup: { state: 'ready', lastResult: { outcome: 'unconfirmed' } } }, 7, /Check Manual backup/],
    [{ manualBackup: { state: 'running' } }, 7, /Check Manual backup/],
    [{ manualBackup: { state: 'update' } }, 7, /Check Manual backup/],
  ]) {
    const panel = maintenancePanel(V, change, days);
    assert.match(panel, /Postpone the handover/);
    assert.match(panel, reason);
  }
});

test('maintenance blocks on work, restore indicators and incomplete observations', () => {
  const V = consoleViews();
  const idle = { checkedAt: '2026-12-15T12:00:00Z', queued: 0, running: 0, inProcess: 0, quarantined: false };
  for (const field of ['queued', 'running', 'inProcess']) {
    const panel = maintenancePanel(V, { maintenance: { ...idle, [field]: 2 } });
    assert.match(panel, /Postpone the handover/);
    assert.match(panel, /href="#jobs">Review jobs/);
  }
  for (const maintenance of [undefined, { ...idle, running: null }, { ...idle, checkedAt: 'bad' }]) {
    const panel = maintenancePanel(V, { maintenance });
    assert.match(panel, /Postpone the handover[^]*Work status unknown/);
    assert.doesNotMatch(panel, /0 running|reports no blocking/);
  }
  const blocker = { reason: 'Unknown <operation>', jobId: 'job_123' };
  const panel = maintenancePanel(V, { maintenance: { ...idle, blocker } });
  assert.match(panel, /Postpone the handover[^]*Unknown &lt;operation&gt;[^]*href="#jobs\/job_123"/);
  assert.doesNotMatch(panel, /<operation>/);
  assert.match(maintenancePanel(V, { maintenance: { ...idle, quarantined: true } }), /Postpone the handover[^]*Finish the restore review/);
  assert.match(maintenancePanel(V, { revocationReconciliationRequired: true }), /Postpone the handover[^]*Reconcile missing revocations/);
  const review = { open: true, certs: [], systems: [], jobs: [], hosts: [], connectionProfiles: [] };
  assert.match(maintenancePanel(V, {}, 7, review), /Postpone the handover[^]*Finish the restore review/);
});

test('the backup page offers the hook only when the server has it', () => {
  const V = consoleViews();
  const render = (hookAvailable) => V.views['settings-backup'].render({ status: { hookAvailable } }).text;
  assert.match(render(false), /The backup hook is unavailable on this server\./);
  assert.doesNotMatch(render(false), /\/bin\/sh.*backup-hook\.sh/);
  assert.match(render(true), /\/bin\/sh.*backup-hook\.sh/);
});

test('only an administrator with a current backup revision can start an archive', () => {
  const V = consoleViews();
  const render = (state, revision) => V.views['settings-backup'].render({ status: { manualBackup: { state, revision } } }).text;
  assert.match(render('ready', 'revision'), /data-action="create-backup">Back up now/);
  assert.doesNotMatch(render('ready'), /data-action="create-backup"/);
  for (const state of ['running', 'recent', 'unconfirmed', 'update', 'restore', 'audit', 'storage', 'unavailable']) {
    const markup = render(state, 'revision');
    assert.doesNotMatch(markup, /data-action="create-backup"/);
    assert.match(markup, /Refresh status/);
  }
  assert.match(render('update'), /href="#settings\/updates"/);
  assert.match(render('restore'), /Finish the restore review/);
  V.app.session.user.role = 'operator';
  assert.doesNotMatch(render('ready', 'revision'), /data-action="create-backup"/);
  V.app.session.user.role = 'admin';
  V.api.isSample = () => true;
  assert.doesNotMatch(render('ready', 'revision'), /data-action="create-backup"/);
});

test('a fresh backup view keeps unconfirmed manual attempts separate from recorded history', async () => {
  const recordedAt = '2026-12-14T12:00:00Z';
  const lastResult = { outcome: 'unconfirmed', recordedAt, name: 'manual-<unsafe>.vbackup' };
  const scheduled = { name: 'scheduled.vbackup', createdAt: recordedAt, authenticated: true, sizeBytes: 1024, chainHead: { seq: 10, hash: 'a'.repeat(64) } };
  for (const state of ['unconfirmed', 'ready', 'audit']) {
    for (const lastBackup of [null, scheduled]) {
      const V = consoleViews();
      const view = V.views['settings-backup'];
      const status = { lastBackup, manualBackup: { state, lastResult, revision: state === 'ready' ? 'r2' : undefined } };
      V.api.call = async (name) => {
        assert.ok(['backupStatus', 'policy', 'alerts'].includes(name));
        return { backupStatus: status, policy: { backupMaxAgeDays: 7 }, alerts: { alerts: [] } }[name];
      };
      const page = view.render(await view.load()).text;
      const [controls, history] = page.split('aria-labelledby="panel-backup-history"');
      assert.match(controls, /Last manual backup unconfirmed[^]*2026-12-14T12:00:00Z/);
      assert.match(controls, /manual-&lt;unsafe&gt;\.vbackup[^]*href="#history"/);
      assert.doesNotMatch(controls, /scheduled\.vbackup|<unsafe>|last verified backup|created and verified/i);
      assert.equal(controls.includes('data-action="create-backup"'), state === 'ready');
      assert.match(history, lastBackup ? /Last verified backup[^]*scheduled\.vbackup/ : /No verified backup has been recorded/);
      assert.doesNotMatch(history, /manual-/);
      V.app.session.user.role = 'operator';
      assert.doesNotMatch(view.render({ status }).text, /manual-|Last manual backup unconfirmed/);
    }
  }
});

test('manual outcomes distinguish missing names, failures and recorded successes', () => {
  const V = consoleViews();
  const render = (outcome, name) => V.views['settings-backup'].render({
    status: { manualBackup: { state: 'ready', revision: 'r2', lastResult: { outcome, name, recordedAt: '2026-12-14T12:00:00Z' } } },
  }).text;
  assert.match(render('unconfirmed'), /No archive name was recorded/);
  assert.match(render('failed'), /Last manual backup failed/);
  assert.match(render('created', 'manual.vbackup'), /Last manual backup recorded[^]*manual\.vbackup/);
  assert.doesNotMatch(render('created', 'manual.vbackup'), /unconfirmed|check the last verified backup below/i);
});

test('Back up now sends one scoped request and never repeats an uncertain result', async () => {
  for (const outcome of ['verified', 'lost', 'refused', 'unverified', 'unconfirmed']) {
    const V = consoleViews();
    const result = { setAttribute(key, value) { this[key] = value; } };
    const button = {};
    const events = [];
    V.current = { token: 1, data: { status: { manualBackup: { state: 'ready', revision: 'r1' } } } };
    V.ui.$ = () => result;
    V.ui.toast = () => events.push('toast');
    V.app.reload = () => events.push('reload');
    V.api.call = async (name, options) => {
      events.push([name, JSON.stringify(options)]);
      if (outcome === 'lost') throw new Error('unreachable');
      if (outcome === 'refused') throw Object.assign(new Error('conflict: backup status changed. Refresh it'), { status: 409 });
      if (outcome === 'unconfirmed') throw Object.assign(new Error('conflict: the audit log does not confirm the backup. Check manual.vbackup'), { status: 409 });
      return { authenticated: outcome === 'verified', name: 'local.vbackup' };
    };
    const pending = V.actions.run('create-backup', button);
    assert.equal(button.disabled, true);
    assert.match(result.textContent, /Creating and checking/);
    await V.actions.run('create-backup', button);
    await pending;
    assert.deepEqual(events.shift(), ['createBackup', '{"body":{"revision":"r1"}}']);
    if (outcome === 'verified') {
      assert.deepEqual(events, ['toast', 'reload']);
      assert.match(result.textContent, /created and verified/);
    } else {
      assert.deepEqual(events, []);
      assert.equal(result.role, 'alert');
      assert.match(result.textContent, outcome === 'refused' ? /Backup status changed/ : outcome === 'unconfirmed' ? /The audit log does not confirm[^]*manual\.vbackup/ : /did not confirm/);
    }
  }
});

test('release source setup and recovery stay local and offer no root action', () => {
  const V = consoleViews();
  const render = (state, repository) => V.views['settings-updates'].render({ status: { state, repository, actions: [], installedVersion: '1.2.3' }, alerts: [] }).text;
  assert.match(render('Ready to check', ''), /vernimp-installer reconfigure/);
  assert.match(render('Up to date', 'owner/repo'), /Change the release source/);
  const recovery = render('Recovery required', 'owner/repo');
  assert.match(recovery, /\/opt\/vernimp\/vernimp-updater recover status/);
  assert.doesNotMatch(recovery, /vernimp-installer reconfigure|data-action="update-install"/);
});

test('host setup guidance keeps consent and directory, unit and release grants on the computer', () => {
  const V = consoleViews();
  const host = { id: 'wrk_host', hostname: 'server.test', state: 'active', mode: 'inspect', fingerprint: 'f'.repeat(64),
    agent_version: '1.2.3', agent_update_supported: true, agent_update_policy: 'manual',
    agent_updates: { available_version: '1.2.4', available_sha256: 'a'.repeat(64) } };
  const render = () => V.views.host.render({ host, alerts: [], connectionProfiles: [], consumers: [] }).text;
  assert.match(render(), /First LDAPS setup on this domain controller/);
  host.linux = { paths: [], units: [], arch: 'amd64' };
  const linux = render();
  for (const word of ['allow --path DIRECTORY', 'allow --unit UNIT', '--update-sha256 HEX', 'sudo vernimp-agent status']) assert.ok(linux.includes(word), word);
  assert.doesNotMatch(linux, /First LDAPS setup/);
});

test('the host panel gives the current wait reason without promising automatic updates', () => {
  const V = consoleViews();
  const data = {
    host: {
      id: 'wrk_host', hostname: 'host.test', state: 'active', mode: 'inspect', environment: 'production',
      fingerprint: 'a'.repeat(64), agent_version: '1.2.2', agent_update_supported: true,
      agent_update_policy: 'automatic', agent_update_policy_source: 'default',
      agent_updates: {
        available_version: '1.2.3', available_sha256: 'b'.repeat(64), waiting_for_slot: true,
        policy_cause: { sentence: 'Waiting for a production update slot.' },
      },
    },
    alerts: [], connectionProfiles: [], consumers: [],
  };
  assert.match(V.views.host.render(data).text, /Waiting for a production update slot/);
  assert.match(V.views.host.render(data).text, /Update the agent to 1[.]2[.]3…/);
  assert.match(V.views.host.render(data).text, /How the agent is updated…/);
  // A past attempt for the current release may suppress an offer without a
  // separate policy cause. The default alone cannot promise an update.
  delete data.host.agent_updates.policy_cause;
  assert.doesNotMatch(V.views.host.render(data).text, /This computer updates automatically/);
  data.host.agent_update_policy = 'off';
  data.host.agent_updates.update_available = true;
  const off = V.views.host.render(data).text;
  assert.match(off, /Updates are off on this computer/);
  assert.equal(off.match(/Updates are off on this computer/g).length, 1);
  assert.match(off, /A newer release is available/);
  data.host.agent_update_policy = 'automatic';
  data.host.agent_updates.policy_cause = {
    code: 'agent_update_retries_exhausted', sentence: 'Automatic offers have ended.',
  };
  const exhausted = V.views.host.render(data).text;
  assert.match(exhausted, /Set this computer to Manual and approve the update/);
  assert.match(exhausted, /Set to Manual…/);
  assert.doesNotMatch(exhausted, />Update the agent to [^<]+…</);
});

test('update settings show the occupied slots, lowered limit, and restore source', () => {
  const V = consoleViews();
  const since = '2026-01-01T10:00:00Z';
  const content = V.views['settings-updates'].render({
    status: { state: 'Up to date', actions: [] }, alerts: [],
    agentRollout: {
      default: 'manual', parallel_limit: 1, last_change: { source: 'restore', at: since },
      halted: [{ host_id: 'wrk_old', version: '1.2.1', sha256: 'a'.repeat(64), halted_at: since, backfilled: true }],
      slots: [
        { host_id: 'wrk_first', hostname: 'first.test', update_id: 'wau_first', version: '1.2.2', state: 'unknown', since },
        { host_id: 'wrk_second', hostname: 'second.test', update_id: 'wau_second', version: '1.2.3', state: 'leased', since },
      ],
    },
  }).text;
  for (const label of ['2 in flight, above the limit', 'Backup restore', 'first.test', '>1.2.2</code>', 'Outcome unknown', 'Release slot…', 'From an earlier rollback']) {
    assert.ok(content.includes(label), `missing ${label}`);
  }
  assert.doesNotMatch(content, />wau_(first|second)</);
  const stalled = V.causes.block({ code: 'agent_update_slot_stalled', summary: 'Agent trial is unresolved.', severity: 'warning' }).text;
  assert.match(stalled, /Check the computer, then release the slot with a reason/);
});
test('host inspection distinguishes service candidates, local results and server verification', () => {
  const V = consoleViews();
  const discovery = {
    coverage: { ldaps: 'partial', exchange: 'partial', adfs: 'partial', tomcat: 'read' },
    uses: [
      { provider: 'ldaps', place: 'NTDS candidate', fingerprint: 'b'.repeat(64) },
      { provider: 'ldaps', place: 'Local TLS dc.example.test:636', fingerprint: 'a'.repeat(64) },
      { provider: 'tomcat', place: 'Tomcat port 8443 candidate test', fingerprint: '' },
    ],
  };
  const page = V.views.host.render({
    host: { id: 'wrk_host', hostname: 'dc.example.test', state: 'active', mode: 'inspect', fingerprint: 'f'.repeat(64),
      observations: { inventory: { result: { certificates: [], discovery } }, bindings: [] } },
    alerts: [], connectionProfiles: [], consumers: [],
  }).text;
  for (const phrase of ['NTDS candidate', 'Local TLS dc.example.test:636', 'Tomcat port 8443', 'No leaf identified',
    'Incomplete inspection', 'SMTP connector matches there are candidates', 'token signing and decryption', 'separate server probe']) {
    assert.ok(page.includes(phrase), `missing ${phrase}`);
  }
});

test('the page Agents names the version of this release', () => {
  const V = consoleViews();
  const content = V.views.agents.render({
    hosts: [], updates: { available_version: '1.2.3', automatic_updates: false }, alerts: [], connectionProfiles: [],
  }).text;
  assert.match(content, /This server ships version 1\.2\.3/);
});

test('a failed update check points to the visible retry time', () => {
  const V = consoleViews();
  for (const daily of [true, false]) {
    const status = { state: 'Ready to check', repository: 'sample/releases', actions: [], daily,
      lastCheck: '2026-03-01T10:00:00Z', nextCheck: '2026-03-01T11:00:00Z', checkCauseCode: 'failed' };
    const text = V.views['settings-updates'].render({ status, alerts: [] }).text;
    const label = daily ? 'Next check' : 'Manual retry available';
    assert.ok(text.includes(`See ${label} in Technical details and update policy.`));
    assert.ok(text.includes(`<dt>${label}</dt>`));
  }
});
