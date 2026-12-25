// Settings → Device addresses: one list of every address and network a device, delivery check or agent
// may use, and the dialogs that add, move, remove and release entries. The server reads what was typed,
// offers corrections and names what a change affects; this file only shows its answer.
(() => {
  'use strict';
  const V = (window.Vernimp = window.Vernimp || {});
  const { html, put, chip, empty, panel, table, fit, environment, button, openModal, closeModal, ENVIRONMENTS, $ } = V.ui;
  const { api } = V;

  const MOST = 32;
  const ORDER = ['production', 'staging', 'lab'];
  const plural = (n, one, many = one + 's') => `${n} ${n === 1 ? one : many}`;
  const code = (value) => html`<code class="break">${value}</code>`;
  const administrator = () => V.ui.may('manage') && !api.isSample();

  // ---- what uses an entry ---------------------------------------------------------------------
  const useName = (use) => html`<span class="break">${use.name}</span> <span class="muted">${use.kind}</span>`;
  function usedBy(uses) {
    if (!uses.length) return html`<span class="muted">Nothing saved</span>`;
    if (uses.length <= 2) return uses.map((use) => html`<div>${useName(use)}</div>`);
    return html`<details><summary>${uses.length} connections, checks and agents</summary>
      <ul class="plain">${uses.map((use) => html`<li>${useName(use)} <span class="break muted">${use.host}</span></li>`)}</ul></details>`;
  }
  const useList = (uses, withEnvironment = false) => html`<ul class="plain">${uses.map((use) =>
    html`<li class="break">${use.name} · ${use.kind} · ${use.host}${withEnvironment && html` · ${ENVIRONMENTS[use.environment] || 'Not assigned'}`}</li>`)}</ul>`;

  // ---- the page -------------------------------------------------------------------------------
  function addressCell(entry) {
    if (!administrator() || entry.source !== 'console' || entry.state !== 'allowed') return code(entry.address);
    return html`<label class="check"><input type="checkbox" data-device-pick value="${entry.address}" data-environment="${entry.environment}"
      aria-label="Select ${entry.address} in ${ENVIRONMENTS[entry.environment]}">${code(entry.address)}</label>`;
  }
  function rowActions(entry) {
    if (!administrator() || entry.source !== 'console') return '';
    const data = { address: entry.address, environment: entry.environment };
    const where = `${entry.address} in ${ENVIRONMENTS[entry.environment]}`;
    const act = (label, change, words) =>
      html`<button type="button" data-device-change="${change}" data-address="${data.address}" data-environment="${data.environment}" aria-label="${words} ${where}">${label}</button>`;
    return V.ui.rowActions(`device-actions-${`${entry.environment}-${entry.address}`.replace(/[^a-zA-Z0-9-]/g, '-')}`, where, entry.state !== 'allowed' && act('Allow again…', 'allow', 'Allow again'), [
      ['allowed', 'removed'].includes(entry.state) && act('Move…', 'move', 'Move'),
      entry.state === 'removed' ? act('Release…', 'release', 'Release') : act('Remove…', 'remove', 'Remove'),
    ]);
  }
  const source = (entry) => entry.source === 'installation' ? 'Installation'
    : entry.source === 'assigned' ? html`Assigned${entry.agentsOnly && html`<small>Agents only</small>`}`
    : entry.state === 'held' ? html`Console ${chip('warning', 'Paused')}` : 'Console';

  V.views['settings-devices'] = {
    section: 'settings', title: 'Device addresses',
    holdRefresh: () => !!$('[data-device-pick]:checked'),
    load: () => api.call('deviceAddresses'),
    render(view) {
      const listed = view.entries.filter((entry) => entry.state !== 'removed');
      const reserved = view.entries.filter((entry) => entry.state === 'removed');
      const held = listed.filter((entry) => entry.state === 'held').length;
      const add = (tone) => administrator() && button('Add addresses…', { data: { 'add-devices': '' }, tone });
      return html`${V.settingsTitle('devices', 'Device connections, delivery checks and agents can use only the addresses and networks listed here. Each address belongs to one environment.', listed.length > 0 && add('primary'))}
        ${held > 0 && html`<p class="notice">${plural(held, 'entry is', 'entries are')} paused after a restore or a change to the installation settings. Allow ${held === 1 ? 'it' : 'them'} again or remove ${held === 1 ? 'it' : 'them'}.</p>`}
        ${panel('Allowed addresses', listed.length ? html`
          <div class="row-actions device-selection" data-device-selection hidden>
            <strong role="status" data-selected-count></strong>
            <button type="button" data-selected-all></button>
            <button type="button" data-selected-change="move">Move selected…</button>
            <button type="button" data-selected-change="remove">Remove selected…</button>
            <button type="button" data-selected-clear>Clear selection</button>
          </div>
          ${table(['Address or network', fit('Environment'), fit('Source'), 'Used by', ''],
            listed.map((entry) => [addressCell(entry), environment(entry.environment), source(entry), usedBy(entry.uses), rowActions(entry)]),
            'Allowed device addresses and networks')}
          <p class="panel-note">${listed.some((entry) => entry.source === 'assigned')
          ? 'The platform administrator assigns the private networks of this tenant and changes them. VERNIMP doesn’t connect to devices in networks for agents only.'
          : html`Installation entries are changed under ${V.ui.settingLink('#settings/server/devices', 'Server settings')}.`} The console can hold ${view.limit} entries for each environment. A network counts as one.</p>`
          : empty('No device addresses', 'Add the networks or addresses of the devices, services and agents that VERNIMP manages.', add('primary')), { count: listed.length })}
        ${view.other.length > 0 && panel('Not reachable', html`
          <p>VERNIMP doesn’t connect to these until the reason is resolved.</p>
          ${table(['Name', fit('Environment'), 'Why'], view.other.map((use) => [useName(use), use.environment ? environment(use.environment) : 'Not assigned',
            use.problem === 'no_address' ? html`No address found for <span class="break">${use.host}</span>. Check the name and the DNS server.`
              : use.problem === 'loopback' ? html`<span class="break">${use.host}</span> leads to ${code(use.address)}, this server itself. Correct the address, or allow a loopback address in the connection if it is a lab device on this server.`
              : use.problem === 'agents_only' ? html`${code(use.address)} is in a network for agents only. The platform administrator can assign it for devices.`
              : use.address === use.host ? html`${code(use.address)} is not listed` : html`<span class="break">${use.host}</span> leads to ${code(use.address)}, which is not listed`]),
            'Connections, checks and agents without a listed address')}`, { count: view.other.length })}
        ${reserved.length > 0 && panel('Reserved addresses', html`
          <p>A removed address has no access. It stays reserved for its environment, so that no other environment takes it over by accident. Release it to make it available to all environments.</p>
          ${table(['Address or network', fit('Environment'), ''], reserved.map((entry) => [code(entry.address), environment(entry.environment), rowActions(entry)]), 'Reserved device addresses')}`, { count: reserved.length })}`;
    },
    bind(main, view) {
      for (const b of main.querySelectorAll('[data-add-devices]')) b.onclick = () => addAddresses();
      for (const b of main.querySelectorAll('[data-device-change]'))
        b.onclick = () => change(b.dataset.deviceChange, b.dataset.environment, [b.dataset.address]);
      const picks = [...main.querySelectorAll('[data-device-pick]')];
      const bar = $('[data-device-selection]', main);
      if (!bar) return;
      const chosen = () => picks.filter((p) => p.checked);
      // One change names one environment. The first choice decides which.
      const same = () => picks.filter((p) => p.dataset.environment === chosen()[0]?.dataset.environment);
      function show() {
        const selected = chosen();
        const env = selected[0]?.dataset.environment;
        bar.hidden = !selected.length;
        const full = selected.length >= MOST;
        for (const p of picks) p.disabled = !p.checked && (full || (!!env && p.dataset.environment !== env));
        for (const b of main.querySelectorAll('[data-device-change]')) b.disabled = selected.length > 0;
        if (!env) return;
        $('[data-selected-count]', bar).textContent = `${selected.length} selected in ${ENVIRONMENTS[env]}${full ? ' (maximum)' : ''}`;
        const all = $('[data-selected-all]', bar);
        all.textContent = same().length > MOST ? `Select the first ${MOST}` : `Select all in ${ENVIRONMENTS[env]}`;
        all.hidden = full || selected.length === same().length;
      }
      for (const p of picks) p.onchange = show;
      $('[data-selected-all]', bar).onclick = () => {
        same().slice(0, MOST).forEach((p) => { p.checked = true; });
        for (const p of chosen().slice(MOST)) p.checked = false;
        show();
        $('[data-selected-clear]', bar).focus();
      };
      $('[data-selected-clear]', bar).onclick = () => {
        const first = chosen()[0];
        for (const p of picks) p.checked = false;
        show();
        first?.focus();
      };
      for (const b of bar.querySelectorAll('[data-selected-change]'))
        b.onclick = () => change(b.dataset.selectedChange, chosen()[0].dataset.environment, chosen().map((p) => p.value));
      show();
    },
  };

  // ---- the review of one change ---------------------------------------------------------------
  function size(network) {
    const [address, bits] = network.split('/');
    return address.includes(':') ? `a /${bits} network` : `${(2 ** (32 - bits)).toLocaleString('en')} addresses`;
  }

  /** The server's answer in words: exactly what is confirmed, then who it reaches. */
  function effect(result, action, env, from, typed = []) {
    const label = ENVIRONMENTS[env];
    const many = result.addresses.length > 1;
    const them = many ? 'these entries' : 'this entry';
    // A paused entry has no access that its removal could end.
    const ends = action === 'remove' && result.entries.some((entry) => entry.environment === env && entry.state === 'allowed' && result.addresses.includes(entry.address));
    const unknown = result.names.length;
    const converted = result.lines.filter((line) => typed[line.line - 1] && line.addresses.join() !== typed[line.line - 1]);
    const words = {
      allow: `Connections, delivery checks and agents in ${label} can then use ${them}. This approves no delivery and issues no certificate.`,
      remove: `${ends ? `${label} loses access to ${them} at once. A connection that is already open can finish.` : `${label} has no access to ${them} now, because ${many ? 'they are' : 'it is'} paused.`} The addresses stay reserved for ${label} until you move or release them.`,
      move: `Only ${label} can use ${them} afterwards. Connections, credentials and approvals stay in ${ENVIRONMENTS[from]}.`,
      release: `Every environment can list ${many ? 'these addresses' : 'this address'} afterwards. Access does not change now.`,
    };
    return html`<ul class="plain device-entries">${result.addresses.map((address) => html`<li>${code(address)}</li>`)}</ul>
      ${converted.length > 0 && html`<p class="hint">${converted.map((line) => html`<span class="break">${typed[line.line - 1]}</span> is entered as ${plural(line.addresses.length, 'entry', 'entries')}. `)}</p>`}
      <p>${words[action]}</p>
      ${result.wide.length > 0 && html`<div class="notice" data-device-wide>
        <strong>${result.wide.length === 1 ? 'This is a large network' : 'These are large networks'}</strong>
        <p>${result.wide.map((network) => html`${code(network)} is ${size(network)}. `)}Any computer in ${result.wide.length === 1 ? 'it' : 'them'} counts as a ${label} device, and an agent that asks to join from ${result.wide.length === 1 ? 'it' : 'them'} is assigned to ${label}. List only the networks your devices are in where you can.</p></div>`}
      ${result.replaces.length > 0 && html`<p data-device-replaces>The new network replaces ${result.replaces.map((r, i) => html`${i > 0 && ', '}${code(r.address)}${r.state === 'removed' ? ' (removed earlier, allowed again)' : r.state === 'held' ? ' (paused, allowed again)' : ''}`)}.</p>`}
      ${result.remaining.length > 0 && html`<p class="notice" data-device-remaining>${result.remaining.map((r, i) => html`${i > 0 && ', '}${code(r)}`)} still ${result.remaining.length === 1 ? 'allows' : 'allow'} a part of this in ${label}.</p>`}
      ${result.affected.length > 0 ? html`<div data-device-affected><strong>${ends || action === 'move' ? 'These lose access' : 'Already saved with an address in here'} (${result.affected.length})</strong>${useList(result.affected, true)}</div>`
        : action !== 'release' && html`<p class="hint">${unknown ? 'Apart from the names below, no' : 'No'} saved connection, check or agent ${ends || action === 'move' ? 'loses access' : 'uses one of these addresses'}.</p>`}
      ${unknown > 0 && html`<div data-device-names><strong>${ends || action === 'move' ? 'Unknown whether these lose access' : 'Unknown whether these use the addresses'} (${unknown})</strong>
        <p class="hint">VERNIMP found no address for these names now. Check whether one of them leads to an address in this change.</p>
        ${unknown > 5 ? html`<details><summary>Show the names</summary>${useList(result.names, true)}</details>` : useList(result.names, true)}</div>`}`;
  }

  const VERBS = {
    allow: (env) => [`Add to ${ENVIRONMENTS[env]}`, `Add to ${ENVIRONMENTS[env]}`],
    again: (env) => [`Allow again in ${ENVIRONMENTS[env]}`, 'Allow again'],
    remove: (env) => [`Remove from ${ENVIRONMENTS[env]}`, 'Remove'],
    move: (env, from) => [`Move from ${ENVIRONMENTS[from]} to ${ENVIRONMENTS[env]}`, `Move to ${ENVIRONMENTS[env]}`],
    release: (env) => [`Release from ${ENVIRONMENTS[env]}`, 'Release'],
  };

  const finish = () => {
    closeModal();
    return V.app.reload();
  };

  /** The confirmation of a reviewed change inside root. */
  function confirmChange(root, result, { action, env, from = '', again = false, typed, back }) {
    const [heading, verb] = VERBS[again ? 'again' : action](env, from);
    put(root, html`<h2 id="modal-title" tabindex="-1">${heading}</h2><div data-devices="${env}"></div>`);
    V.connections.confirmAddresses($('[data-devices]', root), result, env, action, result.addresses, finish, undefined, from, closeModal,
      { body: effect(result, action, env, from, typed), verb, back });
    $('#modal-title', root).focus();
  }

  const blockedLines = (result, values) => html`<ul class="plain" data-device-lines>${result.lines.filter((line) => line.status !== 'ready').map((line) =>
    html`<li>${code(values[line.line - 1])}<p class="error-text">${line.reason}</p></li>`)}</ul>`;

  /** Move, remove, release or allow again: entries of the list, so nothing is typed. */
  async function change(action, env, addresses) {
    if (!administrator()) return;
    const one = addresses.length === 1 ? addresses[0] : `${addresses.length} entries`;
    if (action === 'move') return moveTo(env, addresses, one);
    const [heading] = VERBS[action === 'allow' ? 'again' : action](env);
    const root = openModal(html`<h2 id="modal-title">${heading}</h2><p role="status">Reading what this changes…</p>`);
    const opening = root.firstElementChild;
    const current = () => opening.isConnected;
    try {
      const result = await api.call('reviewDeviceAddresses', { body: { environment: env, action, addresses } });
      if (!current()) return;
      if (result.addresses.length) return confirmChange(root, result, { action, env, again: action === 'allow' });
      put(root, html`<h2 id="modal-title" tabindex="-1">${heading}</h2>${blockedLines(result, addresses)}${closing()}`);
    } catch (error) {
      if (!current()) return;
      put(root, html`<h2 id="modal-title" tabindex="-1">${heading}</h2><p class="error-text" role="alert">${V.forms.explain(error, { write: false })}</p>${closing()}`);
    }
    $('[data-close]', root).onclick = closeModal;
    $('#modal-title', root).focus();
  }
  const closing = () => html`<div class="dialog-footer"><button type="button" data-close>Close</button></div>`;

  function moveTo(from, addresses, one) {
    const root = openModal(html`<h2 id="modal-title">Move ${one}</h2>
      ${addresses.length > 1 && html`<ul class="plain device-entries">${addresses.map((address) => html`<li>${code(address)}</li>`)}</ul>`}
      <div id="device-move"></div><div data-device-lines-host></div>`);
    V.forms.mount($('#device-move', root), {
      id: 'device-move-form', labelledBy: 'modal-title', submit: 'Review', previewOnly: true, onCancel: closeModal,
      fields: [{ name: 'environment', label: `Move from ${ENVIRONMENTS[from]} to`, type: 'select', required: true, flag: false,
        requiredText: 'Choose an environment.', placeholder: 'Choose an environment…',
        options: ORDER.filter((env) => env !== from).map((value) => ({ value, label: ENVIRONMENTS[value] })) }],
      onSubmit: ({ environment: env }) => api.call('reviewDeviceAddresses', { body: { environment: env, fromEnvironment: from, action: 'move', addresses } }),
      onChange: () => put($('[data-device-lines-host]', root), ''),
      onSuccess(result, { environment: env }) {
        if (!$('#device-move-form', root)) return;
        if (result.addresses.length) return confirmChange(root, result, { action: 'move', env, from, back: () => moveTo(from, addresses, one) });
        put($('[data-device-lines-host]', root), html`<div role="alert" tabindex="-1"><strong>${result.lines.some((line) => line.status === 'ready') ? 'Nothing moves until every entry can move' : 'This cannot move yet'}</strong>${blockedLines(result, addresses)}</div>`);
        $('[data-device-lines-host] [role=alert]', root).focus();
      },
    });
    footer(root);
    $('select', root).focus();
  }

  // The same footer as the review that follows (alerts.md › Buttons).
  const footer = (host) => $('.form-actions', host).classList.add('dialog-footer');

  // ---- adding ---------------------------------------------------------------------------------
  function choiceLabel(choice, env) {
    const list = choice.addresses.length > 3 ? `${choice.addresses.length} networks` : choice.addresses.join(', ');
    return { network: `Use the network ${list}`, address: `Use the address ${list}`,
      without: `Use the rest: ${list}`,
      move: `Move it from ${ENVIRONMENTS[choice.fromEnvironment]} to ${ENVIRONMENTS[env]}…` }[choice.kind];
  }

  function addAddresses(draft = { environment: '', addresses: [] }) {
    if (!administrator()) return;
    const root = openModal(html`<h2 id="modal-title">Add addresses</h2><div id="device-add"></div>`);
    const host = $('#device-add', root);
    const form = V.forms.mount(host, {
      id: 'device-add-form', labelledBy: 'modal-title', submit: 'Review', previewOnly: true, onCancel: closeModal,
      fields: [
        { name: 'environment', label: 'Environment', type: 'select', required: true, flag: false, value: draft.environment,
          requiredText: 'Choose an environment.', placeholder: 'Choose an environment…',
          options: ORDER.map((value) => ({ value, label: ENVIRONMENTS[value] })),
          hint: 'Production is for live systems, Staging for trial runs and Lab for isolated tests.' },
        { name: 'addresses', label: 'Addresses and networks', type: 'list', rows: 6, required: true, flag: false, value: draft.addresses,
          requiredText: 'Enter at least one address or network.', placeholder: '10.20.0.0/16',
          hint: `One per line, up to ${MOST}. Enter a private address, a network such as 10.20.0.0/16 or fd12:3456::/48, or a range such as 10.20.0.10-40.`,
          validate: (entries) => entries.length > MOST ? `Enter up to ${MOST} lines at once.` : '' },
      ],
      onChange: (_values, name) => { if (name === 'environment') $('[data-device-lines]', host)?.remove(); },
      onSubmit: ({ environment: env, addresses }) => api.call('reviewDeviceAddresses', { body: { environment: env, action: 'allow', addresses } }),
      onSuccess(result, { environment: env, addresses }) {
        if (!$('#device-add-form', root)) return;
        const back = () => addAddresses({ environment: env, addresses });
        if (result.addresses.length) return confirmChange(root, result, { action: 'allow', env, typed: addresses, back });
        showLines(result, env, addresses);
      },
    });

    footer(host);

    // Each correction is the administrator's own choice. It edits the line; it never submits it.
    function showLines(result, env, addresses) {
      form.redraw({ addresses });
      footer(host);
      const input = $('[data-field=addresses] textarea', host);
      input.value = addresses.join('\n');
      const open = result.lines.filter((line) => line.status !== 'ready');
      const box = document.createElement('div');
      box.dataset.deviceLines = '';
      box.className = 'device-lines';
      put(box, html`<p role="alert" tabindex="-1"><strong>${plural(open.length, 'line needs', 'lines need')} attention</strong></p>
        <ul class="plain">${open.map((line) => html`<li data-device-line="${line.line}">
          <span>Line ${line.line} ${code(addresses[line.line - 1])}</span>
          <p class="${line.status === 'blocked' ? 'error-text' : ''}">${line.reason}</p>
          ${line.choices.length > 0 && html`<div class="row-actions">${line.choices.map((choice, i) =>
            html`<button type="button" data-device-choice="${i}">${choiceLabel(choice, env)}</button>`)}</div>`}
        </li>`)}</ul>`);
      $('[data-field=addresses]', host).append(box);
      // Typing makes the answers stale, because lines can shift.
      input.addEventListener('input', () => box.remove(), { once: true });
      for (const row of box.querySelectorAll('[data-device-line]')) {
        const line = open.find((item) => item.line === Number(row.dataset.deviceLine));
        for (const b of row.querySelectorAll('[data-device-choice]')) b.onclick = () => {
          const choice = line.choices[b.dataset.deviceChoice];
          if (choice.kind === 'move') return moveInstead(result, line, choice, env, addresses);
          line.status = 'ready';
          addresses[line.line - 1] = choice.addresses.join('\n');
          input.value = addresses.join('\n');
          row.remove();
          const left = box.querySelectorAll('[data-device-line]').length;
          if (left) $('strong', box).textContent = `${plural(left, 'line needs', 'lines need')} attention`;
          else box.remove();
          ($('[data-device-choice]', box) || $('#device-add-form-submit', host)).focus();
        };
      }
      $('[role=alert]', box).focus();
    }

    async function moveInstead(answer, line, choice, env, addresses) {
      for (const b of host.querySelectorAll('button')) b.disabled = true;
      try {
        const result = await api.call('reviewDeviceAddresses', { body: { environment: env, fromEnvironment: choice.fromEnvironment, action: 'move', addresses: choice.addresses } });
        if (!host.isConnected) return;
        if (result.addresses.length) return confirmChange(root, result, { action: 'move', env, from: choice.fromEnvironment, back: () => addAddresses({ environment: env, addresses }) });
        // Something changed since the first answer. Say what, on the same line.
        line.reason = result.lines[0].reason;
        line.choices = line.choices.filter((other) => other !== choice);
        showLines(answer, env, addresses);
      } catch (error) {
        if (!host.isConnected) return;
        for (const b of host.querySelectorAll('button')) b.disabled = false;
        form.setError(V.forms.explain(error, { write: false }));
      }
    }
    ($(draft.environment ? 'textarea' : 'select', host)).focus();
  }

  V.devices = { effect };
})();
