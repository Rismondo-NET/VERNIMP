// Team policy and owner assignment dialogs.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { api, ui } = V;
  const { html, put, button, panel, table, empty, openModal, closeModal, may, $, toast } = ui;
  const options = (items) => items.map(({ id, name }) => ({ value: id, label: name }));
  const choices = (name, label, items, value) => ({ name, label, type: 'choices', options: options(items), value });

  V.teamAccess = () => may('manage') || api.isSample() ? Promise.resolve({ teams: [] }) : api.call('teamAccess');
  V.teamCanManage = (teams, ownerTeamId) => teams.some((team) => team.id === ownerTeamId && team.access === 'manage');

  // A scoped response names a connection only if granted. Global readers
  // always see its address, so check the team's explicit grant by ID.
  V.teamCanManageConsumer = (teams, consumer) => {
    if (!consumer?.connection || !consumer.ownerTeamId) return false;
    const team = teams.find((t) => t.id === consumer.ownerTeamId && t.access === 'manage');
    return !!team && (ui.role() === 'scoped' ||
      !!team.connections?.some((c) => c.id === consumer.connectionProfileId));
  };

  V.openTeamCertificate = (teams) => {
    const available = teams.filter((team) => team.canCreateCertificate);
    if (!available.length) return;
    const root = openModal(html`<h2 id="modal-title">New certificate</h2><div id="team-certificate-form"></div>`);
    const selectedTeam = (values) => available.find((team) => team.id === values.ownerTeamId) || (available.length === 1 ? available[0] : null);
    V.forms.mount($('#team-certificate-form', root), {
      id: 'team-certificate',
      labelledBy: 'modal-title',
      submit: 'Create certificate',
      onCancel: closeModal,
      redrawOn: ['ownerTeamId', 'caProfileId'],
      fields: (values) => {
        const team = selectedTeam(values);
        const dnsProfiles = team?.dnsProfiles || [];
        const caProfiles = team?.caProfiles || [];
        const authority = caProfiles.find((profile) => profile.id === values.caProfileId) || (caProfiles.length === 1 ? caProfiles[0] : null);
        const allowedDNS = new Set(dnsProfiles.map((profile) => profile.id));
        return [
          { name: 'ownerTeamId', label: 'Owner team', type: 'select', required: true, options: options(available), value: team?.id },
          { name: 'name', label: 'Certificate label', required: true },
          { name: 'names', label: 'DNS names', type: 'list', required: true, hint: 'Enter one DNS name per line.' },
          { name: 'caProfileId', label: 'Certificate authority', type: 'select', required: true, options: options(caProfiles),
            value: authority?.id || '', derivedValue: true },
          { ...choices('dnsProfileIds', 'DNS profiles', dnsProfiles, (values.dnsProfileIds || []).filter((id) => allowedDNS.has(id))),
            showWhen: () => authority?.source === 'acme' },
        ];
      },
      onSubmit(body, { keyFor }) {
        return api.call('createCertificate', { body, idempotencyKey: keyFor(body) });
      },
      onSuccess(result) {
        closeModal();
        toast('Certificate created.');
        location.hash = '#certificates/' + encodeURIComponent(result.id);
      },
    });
  };

  V.actions.register('team-certificate-new', () => V.openTeamCertificate(V.current.data.teams));

  V.views['team-hosts'] = {
    section: 'hosts',
    title: 'Computers',
    load: () => api.call('hosts'),
    render({ hosts }, { host } = {}) {
      const heading = ui.title('Computers', 'Computers with an agent that your teams may use.');
      const columns = ['Computer', 'Environment', 'State'];
      const row = h => [h.hostname, ui.environment(h.environment), h.state];
      // A team grant exposes a summary, never a global host detail page.
      if (host) {
        const selected = hosts.find(h => h.id === host);
        return html`${heading}<p><a href="#hosts">Show all computers</a></p>
          ${selected ? table(columns, [row(selected)], 'Selected computer') : html`<p role="status">This computer is unavailable.</p>`}`;
      }
      return html`${heading}${hosts.length ? V.tables.list('host', hosts, {
        caption: 'Computers available to your teams', noun: 'computers', placeholder: 'Search computer name', sort: 'name',
        search: (h) => [h.hostname, h.state, h.environment],
        filters: [{ id: 'state', label: 'Filter by state', all: 'All states', value: (h) => h.state }, V.tables.environmentFilter],
        columns: [
          { id: 'name', label: 'Computer', locked: true, value: (h) => h.hostname, cell: (h) => h.hostname },
          V.tables.environmentColumn({ fit: false }),
          { id: 'state', label: 'State', value: (h) => h.state, cell: (h) => h.state },
        ],
      }) : html`<p>No computers are available to your teams.</p>`}`;
    },
  };

  V.views['settings-teams'] = {
    section: 'settings',
    title: 'Teams',
    async load() {
      if (!may('manage')) return null;
      const [teams, users, cas, dns, connections] = await Promise.all(
        ['teams', 'users', 'caProfiles', 'dnsProfiles', 'connectionProfiles'].map((name) => api.call(name)));
      return { teams: teams.teams, users: users.users.filter((u) => !u.source || u.source === 'local'),
        cas: cas.caProfiles, dns: dns.dnsProfiles, connections: connections.connectionProfiles };
    },
    render(data) {
      const named = (items, ids) => (ids || []).map((id) => items.find((item) => item.id === id)?.name).filter(Boolean).join(', ');
      const heading = V.settingsTitle('teams', 'Manage team membership and access to certificates and systems.',
        data && button('New team', { action: 'edit-team', tone: 'primary' }));
      if (!data) return html`${heading}<p>Only administrators can manage teams.</p>`;
      return html`${heading}${panel('Owner teams', data.teams.length
        ? V.tables.list('team', data.teams, {
          caption: 'Owner teams', noun: 'teams', placeholder: 'Search team or profile', sort: 'name',
          search: (team) => [team.name, named(data.cas, team.caProfileIds), named(data.dns, team.dnsProfileIds)],
          columns: [
            { id: 'name', label: 'Team', locked: true, value: (team) => team.name, cell: (team) => team.name },
            ...[['members', 'Member sources', 'memberSources'], ['cas', 'CA profiles', 'caProfileIds'], ['dns', 'DNS profiles', 'dnsProfileIds']].map(([id, label, field]) =>
              ({ id, label, type: 'number', value: (team) => team[field].length, cell: (team) => team[field].length })),
            { id: 'names', label: 'Allowed names', value: (team) => team.allowedNamePatterns.join(', '), cell: (team) => html`<span class="break">${team.allowedNamePatterns.join(', ') || 'None. It gets no certificates.'}</span>` },
            V.tables.plain('ca-names', 'CA profile names', (team) => named(data.cas, team.caProfileIds)),
            V.tables.plain('dns-names', 'DNS profile names', (team) => named(data.dns, team.dnsProfileIds)),
            { id: 'actions', label: 'Actions', locked: true, cell: (team) => html`<div class="row-actions">
              <button type="button" data-action="edit-team" data-id="${team.id}" aria-label="Edit ${team.name}">Edit…</button>
              ${button('Assign ownership…', { action: 'assign-owner-team', data: { id: team.id } })}
            </div>` },
          ],
        })
        : empty('No teams yet', 'Choose New team to let people request certificates. A team owns systems, and its members can ask for certificates within the CA and DNS profiles you assign.'))}
        ${data.connections.length > 0 && panel('Target connection access', V.tables.list('connection-access', data.connections, {
          caption: 'Target connection access', noun: 'connections', placeholder: 'Search connection or team', sort: 'name', prefix: 'access', quiet: true,
          search: (connection) => [connection.name, named(data.teams, connection.availableTeamIds)],
          columns: [
            { id: 'name', label: 'Target connection', locked: true, value: (connection) => connection.name, cell: (connection) => connection.name },
            { id: 'teams', label: 'Available to teams', value: (connection) => named(data.teams, connection.availableTeamIds), cell: (connection) => named(data.teams, connection.availableTeamIds) || 'None' },
            { id: 'actions', label: 'Actions', locked: true, cell: (connection) => html`<button type="button" data-action="edit-connection-teams" data-id="${connection.id}" aria-label="Edit access for ${connection.name}">Edit access…</button>` },
          ],
        }))}`;
    },
  };

  function memberRow(member, users) {
    const source = member.source || 'local';
    const local = source === 'local';
    const principalLabel = source === 'ldap' ? 'LDAP group DN' : 'Entra group object ID';
    return html`<fieldset class="field" data-team-member>
      <legend>Member source</legend>
      <label>Source
        <select data-member-source>
          ${[['local', 'Local user'], ['entra', 'Entra group'], ['ldap', 'LDAP group']].map(([value, name]) =>
            html`<option value="${value}" ${value === source && html`selected`}>${name}</option>`)}
        </select>
      </label>
      ${local
        ? html`<label>Local user<select data-member-principal required>
            <option value="">Select a user</option>
            ${users.map((u) => html`<option value="${u.id}" ${member.principal === u.id && html`selected`}>${u.name}</option>`)}
          </select></label>`
        : html`<label>${principalLabel}<input data-member-principal value="${member.principal || ''}" spellcheck="false" required /></label>`}
      <label>Access<select data-member-access>
        <option value="read">Read</option>
        <option value="manage" ${member.access === 'manage' && html`selected`}>Manage</option>
      </select></label>
      <button type="button" data-remove-member>Remove member source</button>
    </fieldset>`;
  }

  const readMember = (row) => ({
    source: $('[data-member-source]', row).value,
    principal: $('[data-member-principal]', row).value.trim(),
    access: $('[data-member-access]', row).value,
  });

  V.actions.register('edit-team', (el) => {
    const data = V.current.data;
    const team = data.teams.find((item) => item.id === el.dataset.id);
    const root = openModal(html`<h2 id="modal-title">${team ? 'Edit team' : 'New team'}</h2><div id="team-form"></div>`);
    const host = $('#team-form', root);
    const profileNames = (items, ids) => ids.map((id) => items.find((item) => item.id === id)?.name || id);
    const save = V.forms.editRevision(team, async () => (await api.call('teams')).teams.find((t) => t.id === team.id), [
      { name: 'name', label: 'Team name' }, { name: 'allowedNamePatterns', label: 'Allowed names' },
      { label: 'Certificate authorities', show: (t) => profileNames(data.cas, t.caProfileIds) },
      { label: 'DNS profiles', show: (t) => profileNames(data.dns, t.dnsProfileIds) },
      { label: 'Target connections', show: (t) => profileNames(data.connections, t.connectionProfileIds) },
      { label: 'Members', show: (t) => t.memberSources.map((m) => {
        const who = m.source === 'local' && data.users.find((u) => u.id === m.principal);
        return `${m.source} · ${who?.name || m.principal} · ${m.access}`;
      }) },
    ]);
    V.forms.mount(host, {
      id: 'team-policy',
      labelledBy: 'modal-title',
      submit: team ? 'Save team' : 'Create team',
      onCancel: closeModal,
      fields: [
        { name: 'name', label: 'Team name', required: true, value: team?.name },
        choices('caProfileIds', 'Available certificate authorities', data.cas, team?.caProfileIds),
        choices('dnsProfileIds', 'Available DNS profiles', data.dns, team?.dnsProfileIds),
        { name: 'allowedNamePatterns', label: 'Which names may this team use?', type: 'list', required: true, value: team?.allowedNamePatterns, showWhen: (v) => !v.noNames,
          requiredText: 'Which names may this team use? Enter at least one, or tick that it gets no certificates.',
          hint: 'One name per line. *.example.com allows every name directly below example.com.', help: html`<div class="actions" id="team-zones"></div>` },
        { name: 'noNames', label: 'This team gets no certificates', type: 'checkbox', value: !!team && !team.allowedNamePatterns.length },
        choices('connectionProfileIds', 'Available target connections', data.connections, team?.connectionProfileIds),
      ],
      async onSubmit({ noNames, ...values }) {
        if (noNames) values.allowedNamePatterns = [];
        const rows = [...host.querySelectorAll('[data-team-member]')];
        const incomplete = rows.map((row) => $('[data-member-principal]', row)).find((input) => !input.value.trim());
        if (incomplete) {
          incomplete.focus();
          throw new Error('Enter an identifier or select a local user for each member source.');
        }
        const body = { ...values, memberSources: rows.map(readMember) };
        return save((revision) => api.call(team ? 'saveTeam' : 'createTeam', { body: { ...body, revision }, params: { id: team?.id } }));
      },
      onSuccess() {
        closeModal();
        toast(team ? 'Team saved.' : 'Team created.');
        return V.app.reload();
      },
    });
    const sources = document.createElement('section');
    sources.className = 'field';
    put(sources, html`<h3>Member sources</h3>${(team?.memberSources || []).map((member) => memberRow(member, data.users))}
      <button type="button" data-add-member>Add member source</button>`);
    host.querySelector('[data-field=caProfileIds]').before(sources);
    // The zones of the chosen DNS profiles are what this team can get certificates for.
    const names = $('#team-policy-allowedNamePatterns', root);
    const entered = () => names.value.split(/\s+/).filter(Boolean);
    const offerZones = () => put($('#team-zones', root), [...new Set(data.dns.filter((p) => host.querySelector(`[name=dnsProfileIds][value="${CSS.escape(p.id)}"]`)?.checked).flatMap((p) => p.zones || []))]
      .filter((zone) => !entered().includes('*.' + zone)).map((zone) => html`<button type="button" data-zone="${zone}">Allow ${zone} and *.${zone}</button>`));
    offerZones();
    host.addEventListener('change', offerZones);
    host.addEventListener('click', (event) => {
      const { zone } = event.target.dataset;
      if (!zone) return;
      names.value = [...new Set([...entered(), zone, '*.' + zone])].join('\n');
      names.dispatchEvent(new Event('input', { bubbles: true }));
      offerZones();
      names.focus();
    });
    sources.addEventListener('change', (event) => {
      if (!event.target.matches('[data-member-source]')) return;
      const row = event.target.closest('[data-team-member]');
      const member = { ...readMember(row), principal: '' };
      const holder = document.createElement('div');
      put(holder, memberRow(member, data.users));
      const replacement = holder.firstElementChild;
      row.replaceWith(replacement);
      $('[data-member-principal]', replacement).focus();
    });
    sources.addEventListener('click', (event) => {
      const trigger = event.target.closest('button');
      if (trigger?.matches('[data-add-member]')) {
        const holder = document.createElement('div');
        put(holder, memberRow({}, data.users));
        const row = holder.firstElementChild;
        trigger.before(row);
        $('[data-member-source]', row).focus();
      } else if (trigger?.matches('[data-remove-member]')) {
        const row = trigger.closest('[data-team-member]');
        const next = row.nextElementSibling;
        row.remove();
        ($('[data-member-source]', next) || next).focus();
      }
    });
    $('#team-policy-name', root).focus();
  });

  V.actions.register('assign-owner-team', async (el) => {
    const teams = V.current.data.teams;
    const team = teams.find((item) => item.id === el.dataset.id);
    if (!team) return;
    const [certificates, consumers] = await Promise.all(['certificates', 'consumers'].map((name) => api.call(name)));
    const owners = new Map();
    const root = openModal(html`<h2 id="modal-title">Assign ownership</h2><div id="owner-team-form"></div>`);
    V.forms.mount($('#owner-team-form', root), {
      id: 'owner-team',
      labelledBy: 'modal-title',
      submit: 'Assign team',
      onCancel: closeModal,
      fields: [
        { name: 'certificate', label: 'Certificate', type: 'select', options: options(certificates.certificates) },
        { name: 'consumer', label: 'System', type: 'select', options: options(consumers.consumers),
          hint: 'Select one certificate or system.' },
        { name: 'teamId', label: 'Owner team', type: 'select', noPlaceholder: true, value: team.id,
          options: [{ value: '', label: 'No owner team' }, ...options(teams)] },
      ],
      onSubmit({ certificate, consumer, teamId }) {
        if (!!certificate === !!consumer) throw new Error('Select one certificate or system.');
        const id = certificate || consumer;
        const list = certificate ? 'certificates' : 'consumers';
        const selected = (data) => data[list].find((item) => item.id === id);
        const item = selected(certificate ? certificates : consumers);
        if (!owners.has(id)) owners.set(id, V.forms.editRevision(item, async () => selected(await api.call(list)), [
          { label: `Owner of ${item.name}`, show: (row) => row.ownerTeamName || row.ownerTeamId || 'No owner team' },
        ], 'ownerRevision'));
        return owners.get(id)((revision) => api.call(certificate ? 'setCertificateOwnerTeam' : 'setConsumerOwnerTeam', {
          params: { id }, body: { teamId, revision },
        }));
      },
      onSuccess() {
        closeModal();
        toast('Ownership saved.');
        return V.app.reload();
      },
    });
  });

  V.actions.register('edit-connection-teams', (el) => {
    const { teams, connections } = V.current.data;
    const connection = connections.find((item) => item.id === el.dataset.id);
    if (!connection) return;
    const root = openModal(html`<h2 id="modal-title">Target connection access</h2><p>${connection.name}</p><div id="connection-team-form"></div>`);
    V.forms.mount($('#connection-team-form', root), {
      id: 'connection-teams',
      labelledBy: 'modal-title',
      submit: 'Save access',
      onCancel: closeModal,
      fields: [choices('teamIds', 'Available to teams', teams, connection.availableTeamIds)],
      onSubmit(body) {
        return api.call('setConnectionTeams', { params: { id: connection.id }, body });
      },
      onSuccess() {
        closeModal();
        toast('Target connection access saved.');
        return V.app.reload();
      },
    });
  });
})();
