// Server identity and agent links use the same approved origins. Only a
// server identity change needs the daemon to re-open its listeners.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { api, ui } = V;
  const { html, $, panel, button, openModal, closeModal, toast, may } = ui;
  const admin = () => may('manage') && !api.isSample();
  const address = value => value ? html`<code class="break">${value}</code>` : 'Not set';
  const serviceSettings = (settings) => settings && admin() && panel('Server settings', html`<dl class="definition">
    <div><dt>Console listener</dt><dd>${address(settings.consoleListen)}
      <small>${settings.publicAllowed ? 'The server permits a public listen address.' : 'Restricted to private or loopback addresses.'}</small></dd></div>
    <div><dt>Allowed host names</dt><dd>${settings.allowedHosts.map(name => html`<div>${address(name)}</div>`)}</dd></div>
    <div><dt>Agent listener</dt><dd>${settings.agentListen ? address(settings.agentListen) : 'Off'}
      <small>${settings.agentListen ? 'Agents use the internal CA. Confirm that each computer can reach this address.' : 'Enable a private listener on the server before enrolling a host.'}</small></dd></div>
    <div><dt>Fallback certificate</dt><dd>${settings.fileTLS ? 'Certificate file on the server' : 'Internal CA'}</dd></div>
    <div><dt>Scheduler interval</dt><dd>${settings.tickSeconds === 1 ? '1 second' : `${settings.tickSeconds} seconds`}</dd></div>
  </dl>
  <details class="destination"><summary>Change host names or enable the agent listener</summary>
    <p>These are the settings loaded at startup. Changing the link address above leaves both listeners in place.</p>
    <p>On a managed server, ask the host administrator to run <code class="break">/opt/vernimp/current/vernimp-installer reconfigure</code> as root for host names or the default address. Keep the listen IP first and review the changes before the restart. The console listener and data directory are fixed at installation.</p>
    <p>For agents, set <code>worker_listen</code> to a separate private address and port in the server configuration. Use an allowed DNS name that resolves to it. Restart the service, check its health and return to <a href="#hosts">Hosts</a> to download the agent.</p>
  </details>
  <details class="destination"><summary>Check the service on the server</summary>
    <p>From a trusted administrator terminal, check the installed version and service state with <code class="break">/opt/vernimp/current/vernimp-installer status</code>. Review recent errors with <code class="break">journalctl -u vernimpd.service -n 50 --no-pager</code>.</p>
    <p>The host administrator maintains the service account, scheduler interval and application files. Keep the service account restricted and check for <a href="#settings/updates">updates in progress</a> before maintenance.</p>
  </details>`);
  // One explanation for both panels when no address can be chosen: the fix is the console
  // certificate panel at the top of this page, so the notice leads there.
  const noEligible = () => html`<p class="notice" id="no-eligible-address">No address can be chosen yet. An address needs an allowed host name
    covered by a valid console certificate. Set this up under Console certificate.</p>
    <div class="actions">${button('Go to Console certificate', { action: 'show-console-certificate' })}</div>`;

  V.views['settings-address'] = {
    section: 'settings', title: 'Console address',
    load: () => V.consoleTLS.load(),
    busy: ({ rows }) => rows.some(({ binding, order }) => V.model.isActive(binding.deployment) || ['queued', 'running'].includes(order?.latestIssueJob?.state)),
    render(data) {
      const { publicUrl, options, selectedUrl, agentUrl, serverUrl, defaultUrl } = data;
      const stale = selectedUrl && !options.includes(selectedUrl);
      const canChoose = !publicUrl && options.length > 0;
      // Shown once: in the agent panel while it has no address, otherwise in the server panel.
      const blockedIn = options.length ? '' : publicUrl ? 'server' : 'agent';
      return html`${V.settingsTitle('address', 'Manage HTTPS for the console, API and MCP, and choose where links open.')}
        ${V.consoleTLS.panel(data)}
        ${panel('Windows agent links', html`<p>${agentUrl ? html`<strong>Active address</strong> ${address(agentUrl)}` : html`<strong>Links are off.</strong> The tray cannot open the console or start a certificate request.`}</p>
          ${publicUrl ? html`<p>Agents use the server address below.${selectedUrl && html` The saved preference ${address(selectedUrl)} is inactive.`}</p>`
            : html`${stale && html`<p class="notice">The saved address ${address(selectedUrl)} is no longer covered by an allowed name and a valid console certificate.</p>`}
              ${blockedIn === 'agent' ? noEligible()
                : html`<p>Choose an HTTPS address that Windows hosts can reach and trust. Changes take effect on the next successful agent check-in without restarting the server.</p>`}`}`,
          { actions: admin() && (canChoose || selectedUrl) && button(canChoose ? 'Choose agent address…' : 'Clear saved preference…',
            { action: 'choose-agent-url', tone: canChoose ? 'primary' : '' }) })}
        ${panel('Server address', html`<p>${address(publicUrl)}</p>
          <p>Use the HTTPS address people open on your LAN. This setting (<code>public_url</code>) controls
          <a href="#settings/signin">Microsoft sign-in</a>, <a href="#settings/notifications">notification links</a> and Windows agent links.
          It does not expose the console to the internet.</p>
          ${serverUrl && serverUrl === publicUrl && !options.includes(serverUrl) && html`<p class="notice" role="alert">This address is still active, but the console cannot confirm TLS coverage. Check the console certificate before using its links.</p>`}
          ${serverUrl && serverUrl !== publicUrl && html`<p class="notice">Saved address ${address(serverUrl)} is not active. Review the current installation defaults and eligible names.</p>`}
          <p class="hint">${defaultUrl ? html`Installation default ${address(defaultUrl)}. ` : 'No installation default. '}Saving an address change briefly reloads VERNIMP.</p>
          ${blockedIn === 'server' && !serverUrl && noEligible()}`,
          { actions: admin() && (options.some(value => value !== defaultUrl) || serverUrl) && button(publicUrl ? 'Change server address…' : 'Set server address…', { action: 'edit-server-url' }) })}
        ${serviceSettings(data.hostSettings)}`;
    },
  };

  V.actions.register('show-console-certificate', () => {
    const heading = $('#panel-console-certificate');
    if (!heading) return;
    heading.tabIndex = -1;
    heading.scrollIntoView({ block: 'start' });
    heading.focus({ preventScroll: true });
  });

  V.actions.register('choose-agent-url', () => {
    if (!admin()) return;
    const { selectedUrl, publicUrl, options, revision } = V.current.data;
    const choices = publicUrl ? [] : options;
    const root = openModal(html`<h2 id="modal-title">Windows agent links</h2>
      <p>${publicUrl ? 'Clearing the saved preference leaves the server address active.' :
        'Open console and Request certificate will use this address. Microsoft sign-in and notification links stay unchanged.'}</p>
      <div id="agent-link-editor"></div>`);
    const editor = $('#agent-link-editor', root);
    V.forms.mount(editor, {
      labelledBy: 'modal-title',
      id: 'agent-link', submit: choices.length ? 'Save agent address' : 'Clear preference', onCancel: closeModal,
      fields: [{ name: 'selectedUrl', type: 'select', label: 'Agent address', noPlaceholder: true, flag: false,
        value: choices.includes(selectedUrl) ? selectedUrl : '',
        options: [{ value: '', label: publicUrl ? 'Use the server address' : 'Turn off agent links' },
          ...choices.map(value => ({ value, label: value }))],
        validateEmpty: true, validate: value => value === selectedUrl ? 'Choose a different address or cancel.' : '' }],
      async onSubmit({ selectedUrl }) {
        try {
          const saved = await api.call('setConsoleAddress', { body: { selectedUrl, revision } });
          if (saved?.selectedUrl !== selectedUrl || saved?.agentUrl !== (publicUrl || selectedUrl))
            throw new api.ApiError('The server did not confirm the requested address. Refresh and check it before trying again.');
          return saved;
        } catch (error) {
          if (error.unreachable) throw new api.ApiError('Save status unknown. Cancel and refresh to check the active address.');
          if (error.status === 409 && !/quarantine|hold/i.test(error.message))
            throw new api.ApiError('The available addresses or preference changed. Cancel and refresh before choosing again.');
          throw error;
        }
      },
      onSuccess(saved) {
        if (!editor.isConnected) return;
        closeModal();
        toast(publicUrl ? 'Preference cleared. The server address stays active.' :
          saved.agentUrl ? 'Saved. Agents receive the address on their next check-in.' : 'Saved. Agent links turn off on the next check-in.');
        return V.app.reload();
      },
    });
    $('select', root).focus();
  });

  // Compare equivalent IPv6 spellings and single-host prefixes without widening a network.
  function network(value) {
    const [address, bits] = value.split('/');
    const v6 = address.includes(':');
    const width = v6 ? 128 : 32;
    const ip = v6 ? new URL(`https://[${address}]/`).hostname.slice(1, -1) : address;
    if (bits === undefined || +bits === width) return ip;
    let parts;
    if (v6) {
      const [left, right] = ip.split('::').map(part => part ? part.split(':') : []);
      parts = right ? [...left, ...Array(8 - left.length - right.length).fill('0'), ...right] : left;
    } else parts = ip.split('.');
    const size = v6 ? 16 : 8;
    if (parts.some((part, i) => parseInt(part, v6 ? 16 : 10) % 2 ** Math.min(size, Math.max(0, (i + 1) * size - bits)))) return '';
    return `${ip}/${bits}`;
  }

  function rangeProblem(entries) {
    if (entries.length > 128) return 'Use up to 128 private networks or individual hosts.';
    const seen = new Set();
    for (const [index, entry] of entries.entries()) {
      const [ip, bits] = entry.split('/');
      const v6 = ip.includes(':');
      if (V.forms.validatePrivateAddresses([entry]) || (v6 && !/^f[cd]/i.test(ip)))
        return `Enter a private IPv4 address or IPv6 unique local address on line ${index + 1}.`;
      if (bits !== undefined && +bits < (v6 ? 48 : 16))
        return `Use a smaller network on line ${index + 1}. The largest allowed is ${v6 ? '/48' : '/16'}.`;
      const canonical = network(entry);
      if (!canonical) return `Enter the network address on line ${index + 1}, or remove the prefix to allow just one host.`;
      if (seen.has(canonical)) return `The entry on line ${index + 1} is already listed.`;
      seen.add(canonical);
    }
    return '';
  }

  const sameRanges = (a, b) => Array.isArray(a) && Array.isArray(b) &&
    JSON.stringify(a.map(network).sort()) === JSON.stringify(b.map(network).sort());
  const rangeList = entries => entries.length ? entries.join(', ') : 'No approved ranges';

  // Do not guess whether a write completed. Refresh the effective setting
  // before reporting success, including after a lost response during reload.
  function review({ title, before, after, impact, label, save, verify, back, success, reload = false }) {
    const root = openModal(html`<h2 id="modal-title">${title}</h2>
      <dl class="facts"><div><dt>Current</dt><dd class="break">${before}</dd></div>
        <div><dt>Proposed</dt><dd class="break">${after}</dd></div></dl>
      <p class="notice">${impact}</p>
      <p role="status" id="settings-status" tabindex="-1"></p>
      <div class="dialog-footer"><button type="button" data-back>Back</button>
        <button type="button" data-close>Cancel</button><button type="button" class="primary" data-save>${label}</button></div>`);
    const status = $('#settings-status', root);
    const send = $('[data-save]', root);
    const previous = $('[data-back]', root);
    const close = $('[data-close]', root);
    close.onclick = closeModal;
    previous.onclick = back;
    const view = V.current.token;
    const onView = () => view === V.current.token && admin();
    let attempted = false;
    send.onclick = async () => {
      send.disabled = previous.disabled = true;
      close.textContent = 'Close';
      status.textContent = attempted ? 'Checking the server…' : 'Saving…';
      if (!attempted) {
        attempted = true;
        try {
          await save();
        } catch (error) {
          if (!error.unreachable) {
            status.textContent = error.status === 409 && !/quarantine|hold/i.test(error.message)
              ? 'The settings changed. Close and refresh before editing again.' : V.forms.explain(error);
            if (!status.isConnected && onView()) return V.app.reload();
            previous.disabled = error.status === 409;
            close.textContent = 'Close';
            status.focus();
            return;
          }
        }
      }
      close.textContent = 'Close';
      status.textContent = reload ? 'Waiting for VERNIMP to return and confirm its address…' : 'Checking the saved ranges…';
      for (let attempt = 0; attempt < (reload ? 12 : 1) && onView(); attempt++) {
        if (attempt) await new Promise(resolve => setTimeout(resolve, 1000));
        if (!onView()) return;
        let saved;
        try {
          saved = await verify();
        } catch (error) {
          if (!error.unreachable && error.status !== 503) break;
        }
        if (saved && onView()) {
          if (status.isConnected) closeModal();
          toast(success);
          await V.app.reload();
          return;
        }
      }
      if (!status.isConnected) {
        if (onView()) await V.app.reload();
        return;
      }
      status.textContent = 'Could not confirm the change. Check the active setting before making another change.';
      send.textContent = 'Check again';
      send.disabled = false;
      status.focus();
    };
    previous.focus();
  }

  function editNetworks(data, draft = data.scanAllowlist) {
    if (!admin() || !data.networkRevision) return;
    const { networkDefaults, networkOverride, networkRevision, scanAllowlist } = data;
    const root = openModal(html`<h2 id="modal-title">Discovery network ranges</h2>
      <p>Allow certificate inventory only on networks you administer. Device access and delivery permissions stay unchanged.</p>
      ${networkDefaults.length > 0 && html`<p class="hint break">Installation limits <strong>${rangeList(networkDefaults)}</strong>. Choose addresses within these networks.</p>`}
      <div id="network-editor"></div>
      ${networkOverride && html`<button type="button" data-reset>Restore installation defaults…</button>`}`);
    const preview = (entries, reset = false) => review({
      title: 'Review network ranges', before: rangeList(scanAllowlist), after: rangeList(entries),
      impact: html`${entries.length ? 'This replaces the entire list for subsequent inventory checks. Existing schedules may start or stop reaching endpoints.'
        : 'No new Discovery checks can connect until you allow a network.'} Active scans stop after checks already underway. Review interrupted jobs before running them again.`,
      label: reset ? 'Restore defaults' : entries.length ? 'Save ranges' : 'Block all ranges',
      save: () => api.call('setDiscoveryNetworks', { body: { networkRevision, ...(reset ? { useDefault: true } : { scanAllowlist: entries }) } }),
      async verify() {
        const saved = await api.call('discoverySources');
        return saved?.networkOverride === !reset && !saved.networkPolicyChanged && sameRanges(saved.scanAllowlist, entries);
      },
      back: () => editNetworks(data, reset ? draft : entries),
      success: 'Verified the active Discovery network ranges.',
    });
    V.forms.mount($('#network-editor', root), {
      id: 'server-change', labelledBy: 'modal-title', submit: 'Review changes', onCancel: closeModal,
      fields: [{ name: 'proposal', value: draft, label: 'Allowed networks and hosts', type: 'list', rows: 5, flag: false,
        hint: 'One private IP or network per line. Use /16 or narrower for IPv4 and /48 or narrower for IPv6. Clear the list to block all checks.',
        validate: rangeProblem }],
      async onSubmit({ proposal }) {
        if (!data.networkPolicyChanged && sameRanges(scanAllowlist, proposal))
          throw new api.ApiError('No changes to review. Edit the list or cancel.');
        return proposal;
      },
      onSuccess: entries => preview(entries),
    });
    if (networkOverride) $('[data-reset]', root).onclick = () => preview(networkDefaults, true);
    $('#server-change-proposal', root).focus();
  }

  function editOrigin(data, draft) {
    if (!admin()) return;
    const { publicUrl, options, revision, defaultUrl, serverUrl, selectedUrl } = data;
    const choices = options.filter(value => value !== defaultUrl);
    const root = openModal(html`<h2 id="modal-title">Server address</h2>
      <p>Choose an allowed address covered by the console certificate. Make sure users and agents can open it on your network.</p>
      <div id="origin-editor"></div>`);
    V.forms.mount($('#origin-editor', root), {
      id: 'server-change', labelledBy: 'modal-title', submit: 'Review changes', onCancel: closeModal,
      fields: [{ name: 'proposal', type: 'select', label: 'Console HTTPS address', noPlaceholder: true, flag: false,
        value: draft ?? (choices.includes(serverUrl) ? serverUrl : ''),
        options: [{ value: '', label: defaultUrl ? `Installation default (${defaultUrl})` : 'No server address' },
          ...choices.map(value => ({ value, label: value + (value === location.origin ? ' (current browser)' : '') }))] }],
      async onSubmit({ proposal }) {
        if (proposal === serverUrl && (proposal || defaultUrl) === publicUrl)
          throw new api.ApiError('Choose a different address or cancel.');
        return proposal;
      },
      onSuccess(proposal) {
        const effective = proposal || defaultUrl;
        const reload = effective !== publicUrl;
        const link = options.includes(selectedUrl) ? `Agents will use ${selectedUrl}.` : 'Agent links will turn off.';
        review({
          title: 'Review server address', before: address(publicUrl), after: address(effective),
          impact: html`${reload ? html`<strong>VERNIMP will briefly pause and reload.</strong>
            ${effective ? 'Agent and notification links, ACME directory addresses and default CA publication URLs will change.'
              : `Removing the address disables inbound ACME enrollment and full notification links. ${link}`}
            ${effective ? html`For Microsoft sign-in, register <code class="break">${effective}/api/v1/auth/entra/callback</code> before switching. Keep the old redirect until sign-in works.`
              : 'Check the fallback redirect in Sign-in settings and keep a local administrator sign-in available.'}`
            : 'This removes an inactive preference. The current address stays active.'}`,
          label: reload ? 'Save and reload' : 'Clear preference', reload,
          save: () => api.call('setConsoleAddress', { body: { revision, serverUrl: proposal } }),
          async verify() {
            const saved = await api.call('consoleAddress');
            return saved?.serverUrl === proposal && saved.publicUrl === effective;
          },
          back: () => editOrigin(data, proposal), success: 'Server address saved and active.',
        });
      },
    });
    $('select', root).focus();
  }

  V.actions.register('edit-network-ranges', () => editNetworks(V.current.data));
  V.actions.register('edit-server-url', () => editOrigin(V.current.data));
})();
