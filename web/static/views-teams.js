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

  const canAddConsumer = (team) => team.access === 'manage' && team.connections.length > 0;
  V.views['team-consumer-new'] = {
    base: '#consumers',
    title: 'Add consumer',
    description: 'Choose an owner team and a connection available to it.',
    allowed: ({ teams = [] }) => teams.some(canAddConsumer),
    refusal: 'Manage access to a team with an available connection is required.',
    destination: (result) => '#consumers/' + encodeURIComponent(result.id),
    load: (_, { teams }) => teams.filter(canAddConsumer),
    bind(_root, teams, _route, { host, labelledBy, onSaved, onCancel }) {
      const selectedTeam = (values) => teams.find((team) => team.id === values.ownerTeamId) || (teams.length === 1 ? teams[0] : null);
      V.forms.mount(host, {
        id: 'team-consumer',
        labelledBy,
        submit: 'Add consumer',
        onCancel,
        redrawOn: ['ownerTeamId'],
        fields: (values) => {
          const team = selectedTeam(values);
          const connections = (team?.connections || []).map((item) => ({
            value: item.id, label: `${item.name} (${ui.ENVIRONMENTS[item.environment] || item.environment})`,
          }));
          return [
            { name: 'ownerTeamId', label: 'Owner team', type: 'select', required: true, options: options(teams), value: team?.id },
            { name: 'name', label: 'Consumer name', required: true },
            { name: 'connectionProfileId', label: 'Target connection', type: 'select', required: true, options: connections,
              value: connections.some(({ value }) => value === values.connectionProfileId) ? values.connectionProfileId : (connections.length === 1 ? connections[0].value : ''),
              derivedValue: true },
          ];
        },
        onSubmit(values, { keyFor }) {
          const connection = selectedTeam(values)?.connections.find((item) => item.id === values.connectionProfileId);
          if (!connection) throw new Error('Select a target connection available to the owner team.');
          const body = { ...values, adapter: connection.kind };
          return api.call('createConsumer', { body, idempotencyKey: keyFor(body) });
        },
        onSuccess(result) {
          V.forms.created(result, 'Consumer added. The next step is to bind a certificate to it.');
          return onSaved(result);
        },
      });
    },
  };

  V.actions.register('team-binding-new', async (trigger) => {
    const form = V.views['binding-new'];
    const data = await form.load({ id: trigger.dataset.id });
    if (data.local) {
      const root = openModal(html`<h2 id="modal-title">Console certificate</h2><p>${data.local.reason}</p><button type="button" data-close-modal>Close</button>`);
      $('[data-close-modal]', root).onclick = closeModal;
      return;
    }
    data.certificates = data.certificates.filter((certificate) => certificate.ownerTeamId === data.consumer.ownerTeamId);
    const root = openModal(html`<h2 id="modal-title">Add a binding</h2>${data.certificates.length
      ? html`<div id="form-host"></div>`
      : html`<p>Create a certificate for this team before adding a binding.</p><div class="actions"><button type="button" data-close-modal>Close</button></div>`}`);
    $('[data-close-modal]', root)?.addEventListener('click', closeModal);
    form.bind(root, data, { place: '', kind: '' }, { onCancel: closeModal, onSaved: () => { closeModal(); return V.app.reload(); } });
  });

  V.views['team-hosts'] = {
    section: 'hosts',
    title: 'Hosts',
    load: () => api.call('hosts'),
    render({ hosts }, { host } = {}) {
      const heading = ui.title('Hosts', 'Hosts connected to target connections available to your teams.');
      const columns = ['Host', 'Environment', 'State'];
      const row = h => [h.hostname, ui.environment(h.environment), h.state];
      // A team grant exposes a summary, never a global host detail page.
      if (host) {
        const selected = hosts.find(h => h.id === host);
        return html`${heading}<p><a href="#hosts">Show all team hosts</a></p>
          ${selected ? table(columns, [row(selected)], 'Selected team host') : html`<p role="status">This host is unavailable.</p>`}`;
      }
      return html`${heading}${hosts.length ? V.tables.list('host', hosts, {
        caption: 'Hosts available to your teams', noun: 'hosts', placeholder: 'Search host name', sort: 'name',
        search: (h) => [h.hostname, h.state, h.environment],
        filters: [{ id: 'state', label: 'Filter by state', all: 'All states', value: (h) => h.state }, V.tables.environmentFilter],
        columns: [
          { id: 'name', label: 'Host', locked: true, value: (h) => h.hostname, cell: (h) => h.hostname },
          V.tables.environmentColumn({ fit: false }),
          { id: 'state', label: 'State', value: (h) => h.state, cell: (h) => h.state },
        ],
      }) : html`<p>No hosts are available to your teams.</p>`}`;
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
      const heading = V.settingsTitle('teams', 'Manage team membership and access to certificates and consumers.',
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
            V.tables.plain('ca-names', 'CA profile names', (team) => named(data.cas, team.caProfileIds)),
            V.tables.plain('dns-names', 'DNS profile names', (team) => named(data.dns, team.dnsProfileIds)),
            { id: 'actions', label: 'Actions', locked: true, cell: (team) => html`<div class="row-actions">
              <button type="button" data-action="edit-team" data-id="${team.id}" aria-label="Edit ${team.name}">Edit…</button>
              ${button('Assign ownership…', { action: 'assign-owner-team', data: { id: team.id } })}
            </div>` },
          ],
        })
        : empty('No teams yet', 'Choose New team to let people request certificates. A team owns consumers, and its members can ask for certificates within the CA and DNS profiles you assign.'))}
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
    V.forms.mount(host, {
      id: 'team-policy',
      labelledBy: 'modal-title',
      submit: team ? 'Save team' : 'Create team',
      onCancel: closeModal,
      fields: [
        { name: 'name', label: 'Team name', required: true, value: team?.name },
        { name: 'allowedNamePatterns', label: 'Allowed certificate names', type: 'list',
          value: team?.allowedNamePatterns, hint: 'Enter one DNS name or wildcard pattern per line. An empty list prevents this team from creating certificates.' },
        choices('caProfileIds', 'Available certificate authorities', data.cas, team?.caProfileIds),
        choices('dnsProfileIds', 'Available DNS profiles', data.dns, team?.dnsProfileIds),
        choices('connectionProfileIds', 'Available target connections', data.connections, team?.connectionProfileIds),
      ],
      async onSubmit(values) {
        const rows = [...host.querySelectorAll('[data-team-member]')];
        const incomplete = rows.map((row) => $('[data-member-principal]', row)).find((input) => !input.value.trim());
        if (incomplete) {
          incomplete.focus();
          throw new Error('Enter an identifier or select a local user for each member source.');
        }
        const body = { ...values, memberSources: rows.map(readMember) };
        return api.call(team ? 'saveTeam' : 'createTeam', { body, params: { id: team?.id } });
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
    host.querySelector('[data-field=allowedNamePatterns]').before(sources);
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
    const root = openModal(html`<h2 id="modal-title">Assign ownership</h2><div id="owner-team-form"></div>`);
    V.forms.mount($('#owner-team-form', root), {
      id: 'owner-team',
      labelledBy: 'modal-title',
      submit: 'Assign team',
      onCancel: closeModal,
      fields: [
        { name: 'certificate', label: 'Certificate', type: 'select', options: options(certificates.certificates) },
        { name: 'consumer', label: 'Consumer', type: 'select', options: options(consumers.consumers),
          hint: 'Select one certificate or consumer.' },
        { name: 'teamId', label: 'Owner team', type: 'select', noPlaceholder: true, value: team.id,
          options: [{ value: '', label: 'No owner team' }, ...options(teams)] },
      ],
      onSubmit({ certificate, consumer, teamId }) {
        if (!!certificate === !!consumer) throw new Error('Select one certificate or consumer.');
        return api.call(certificate ? 'setCertificateOwnerTeam' : 'setConsumerOwnerTeam', {
          params: { id: certificate || consumer }, body: { teamId },
        });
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
