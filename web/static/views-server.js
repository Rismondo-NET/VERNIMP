// Settings → Server settings: every setting of the running server that is not the business of one tenant.
// The server names the groups, says where a value comes from and what a change affects. This file words the
// settings, collects a change, shows the server's review and waits until the server runs with the change.
(() => {
  'use strict';
  const V = (window.Vernimp = window.Vernimp || {});
  const { api, ui } = V;
  const { html, put, panel, button, linkButton, chip, when, title, toast, fingerprint, openModal, closeModal, ENVIRONMENTS, $ } = ui;

  const VIEW = 'settings-server';
  const PUBLIC_REPOSITORY = 'Rismondo-NET/VERNIMP';
  const plural = (n, one, many = one + 's') => `${n} ${n === 1 ? one : many}`;
  const code = (value) => html`<code class="break">${value}</code>`;
  /** With tenants the platform administrators, otherwise the administrators. */
  const allowed = () => !api.isSample() && (ui.inTenant() ? ui.canManageTenants() : ui.may('manage'));

  // ---- how a value reads and how it is entered ------------------------------------------------
  const isList = (value) => Array.isArray(value) ? value : [];
  /** What a setting does and how it is entered. The form says it, the page does not repeat it. */
  const about = (d) => [d.help, d.hint].filter(Boolean).join(' ');
  const same = (a, b) => JSON.stringify(a ?? null) === JSON.stringify(b ?? null);
  const FOLD = 6;
  /** One entry per line. A long list shows its first entries and opens on demand. */
  const lines = (items) => {
    const each = (some) => some.map((item) => html`<div>${code(item)}</div>`);
    return items.length <= FOLD ? each(items)
      : html`${each(items.slice(0, FOLD - 1))}<details class="setting-more"><summary>${items.length - FOLD + 1} more</summary>${each(items.slice(FOLD - 1))}</details>`;
  };
  const text = (none) => ({
    show: (value) => value ? code(value) : none,
    fields: (key, d, value, start, view) => [{ name: key, label: d.label, value: value || '', hint: about(d), placeholder: d.example, required: d.required, flag: false, list: d.suggest?.(view) }],
    read: (key, values) => values[key],
  });
  /** The addresses of this server with a port, as the server found them. Any other can be typed. The address of the console
      comes first: the others may belong to a bridge that nobody outside reaches. */
  const own = (port, usable = () => true) => (view = V.current?.data) => (view?.serverAddresses || []).filter(usable)
    .sort((a, b) => (b === consoleIp(view)) - (a === consoleIp(view)))
    .map((ip) => `${ip.includes(':') ? `[${ip}]` : ip}:${typeof port === 'function' ? port() : port}`);
  const valueOf = (key) => V.current?.data?.settings?.find((s) => s.key === key)?.value;
  const consoleIp = (view) => String(view.settings?.find((s) => s.key === 'listen')?.value || '').replace(/:\d+$/, '').replace(/^\[|\]$/g, '');
  const consolePort = () => String(valueOf('listen') || '').split(':').pop() || '8443';
  const list = (none) => ({
    show: (value) => isList(value).length ? lines(value) : none,
    fields: (key, d, value) => [{ name: key, label: d.label, type: 'list', rows: Math.min(8, Math.max(3, isList(value).length + 1)), value: isList(value),
      hint: about(d), placeholder: d.example, required: d.required, flag: false }],
    read: (key, values) => values[key],
    items: isList,
  });
  const toggle = (on, off) => ({
    show: (value) => value === true ? on : off,
    fields: (key, d, value) => [{ name: key, label: d.checkbox, type: 'checkbox', value: value === true, hint: d.help }],
    read: (key, values) => values[key],
  });
  /** The file names what is refused. The console asks what is allowed. */
  const inverted = (on, off) => ({ show: (value) => value === true ? off : on,
    fields: (key, d, value) => [{ name: key, label: d.checkbox, type: 'checkbox', value: value !== true, hint: d.help }],
    read: (key, values) => !values[key] });

  /** Pairs of a name and what belongs to it, one row each. */
  const pairs = ({ name, value: label, nameExample, valueExample, add, none, many }) => {
    const entries = (value) => Object.entries(value || {}).sort(([a], [b]) => a.localeCompare(b));
    const line = ([key, value]) => `${key} → ${isList(value).length ? value.join(', ') : value}`;
    return {
      show: (value) => entries(value).length ? lines(entries(value).map(line)) : none,
      items: (value) => entries(value).map(line),
      fields: (key, d, value) => [{ name: key, label: d.label, type: 'custom', flag: false, hint: about(d), enhance: (wrap) => {
        const host = $('[data-custom]', wrap);
        const row = (left = '', right = '') => html`<div class="setting-pair" data-pair>
          <label>${name}<input data-pair-name value="${left}" placeholder="${nameExample}" autocomplete="off" autocapitalize="off" spellcheck="false" /></label>
          <label>${label}<input data-pair-value value="${right}" placeholder="${valueExample}" autocomplete="off" autocapitalize="off" spellcheck="false" /></label>
          <button type="button" data-pair-remove aria-label="Remove ${left || 'this row'}">Remove</button></div>`;
        const append = (left, right) => {
          const holder = document.createElement('div');
          put(holder, row(left, right));
          $('[data-pair-add]', host).before(holder.firstElementChild);
        };
        put(host, html`<button type="button" data-pair-add>${add}</button>`);
        for (const [left, right] of entries(value)) append(left, isList(right).length ? right.join(', ') : right);
        host.addEventListener('click', (event) => {
          const remove = event.target.closest('[data-pair-remove]');
          if (event.target.closest('[data-pair-add]')) {
            append();
            [...host.querySelectorAll('[data-pair-name]')].at(-1).focus();
          } else if (remove) {
            remove.closest('[data-pair]').remove();
            $('[data-pair-add]', host).focus();
          }
        });
        const read = () => [...host.querySelectorAll('[data-pair]')].map((pair) =>
          [$('[data-pair-name]', pair), $('[data-pair-value]', pair)]).filter((inputs) => inputs.some((input) => input.value.trim()));
        return {
          read: () => Object.fromEntries(read().map(([left, right]) => [left.value.trim(),
            many ? right.value.split(/[\s,]+/).filter(Boolean) : right.value.trim()])),
          problem() {
            const seen = new Set();
            for (const [left, right] of read()) {
              const empty = [left, right].find((input) => !input.value.trim());
              if (empty) return { input: empty, message: 'Fill in both fields of the row, or remove it.' };
              if (seen.has(left.value.trim().toLowerCase())) return { input: left, message: `${left.value.trim()} is listed twice.` };
              seen.add(left.value.trim().toLowerCase());
            }
            return '';
          },
        };
      } }],
      read: (key, values) => values[key],
    };
  };

  const ENVIRONMENT_ORDER = ['production', 'staging', 'lab'];
  /** One list for each environment, kept in one setting. */
  const byEnvironment = (none) => {
    const items = (value) => ENVIRONMENT_ORDER.flatMap((env) => isList(value?.[env]).map((item) => `${ENVIRONMENTS[env]}: ${item}`));
    return {
      show: (value) => items(value).length ? ENVIRONMENT_ORDER.filter((env) => isList(value?.[env]).length)
        .map((env) => html`<div class="setting-group"><span>${ENVIRONMENTS[env]}</span>${value[env].map((item) => fingerprint(item))}</div>`) : none,
      items,
      fields: (key, d, value) => ENVIRONMENT_ORDER.map((env) => ({ name: `${key}_${env}`, group: d.label, groupHint: about(d), label: ENVIRONMENTS[env],
        type: 'list', rows: 2, value: isList(value?.[env]), flag: false, placeholder: d.example })),
      read: (key, values) => Object.fromEntries(ENVIRONMENT_ORDER.map((env) => [env, values[`${key}_${env}`]]).filter(([, entries]) => entries.length)),
    };
  };

  const policy = (value) => ({ disabled: value?.disabled === true, preauthorized: isList(value?.preauthorized) });
  const ruleText = (rule) => `${rule.dns_name}, reviewed as ${rule.reviewer_id}`;
  const requests = {
    show: (value) => policy(value).disabled ? 'Off' : 'On',
    items: (value) => [`Certificate requests: ${policy(value).disabled ? 'off' : 'on'}`, ...policy(value).preauthorized.map(ruleText)],
    fields: (key, d, value) => [{ name: key, label: d.checkbox, type: 'checkbox', value: !policy(value).disabled, hint: d.help }],
    read: (key, values, value) => ({ ...policy(value), disabled: !values[key] }),
  };

  const SOURCES = (value, start) => [
    { value: '', label: 'Off' }, { value: PUBLIC_REPOSITORY, label: 'Public VERNIMP releases' },
    ...[...new Set([value, start])].filter((other) => other && other !== PUBLIC_REPOSITORY).map((other) => ({ value: other, label: other })),
  ];
  const updateSource = {
    show: (value) => !value ? 'Off' : value === PUBLIC_REPOSITORY ? 'Public VERNIMP releases' : code(value),
    fields: (key, d, value, start) => [{ name: key, label: d.label, type: 'select', noPlaceholder: true, flag: false, value: value || '', options: SOURCES(value, start), hint: about(d) }],
    read: (key, values) => values[key],
  };
  const seconds = {
    show: (value) => plural(value, 'second'),
    fields: (key, d, value) => [{ name: key, label: `${d.label} (seconds)`, type: 'number', required: true, flag: false, min: 1, max: 60, value, hint: about(d) }],
    read: (key, values) => values[key],
  };
  const plain = { show: (value) => value === '' || value === null || value === undefined ? 'Not set' : code(String(value)) };

  const LISTEN = 'Enter an IP address of this server and a free port.';
  const SERVERS = 'One server with its port per line.';
  /** What every setting is called, what it does, and how it is entered. */
  const SETTINGS = {
    listen: { label: 'Listen address', words: 'port ip bind interface https', ...text('Not set'), help: 'Where this server answers the console, the API and MCP.', hint: `${LISTEN} Other computers must be able to reach it.`, example: '10.0.0.5:8443', suggest: own(consolePort), required: true },
    allow_public_listen: { label: 'Public addresses', words: 'internet external public ip', ...toggle('Allowed', 'Not allowed'), help: 'Lets the console and EST listen on an address that can be reached from the internet.', checkbox: 'Allow public listen addresses' },
    allowed_hosts: { label: 'Allowed names', words: 'host name dns alias reverse proxy load balancer', ...list('None'), help: 'The console answers only when it is opened by one of these names or addresses.', hint: 'One DNS name or IP address per line, without a port.', example: 'vernimp.example.org', required: true },
    public_url: { label: 'Server address', words: 'url link domain port reverse proxy load balancer redirect', ...text('Not set'), help: 'Used in notification links, Microsoft sign-in, ACME directories, EST and agent links.', hint: 'The HTTPS address people open. Its name must be one of the allowed names. Leave the field empty for no address.', example: 'https://vernimp.example.org:8443',
      suggest: () => isList(valueOf('allowed_hosts')).map((name) => `https://${name.includes(':') ? `[${name}]` : name}${consolePort() === '443' ? '' : ':' + consolePort()}`) },

    worker_listen: { label: 'Agents', words: 'port windows linux host computer worker', ...text('Off'), help: 'Windows and Linux agents connect here. While it is off, enrolled agents have no contact and deliver nothing.', hint: 'Only a private address.', example: '10.0.0.5:8444', suggest: own(8444) },
    http_validation_listen: { label: 'HTTP-01 checks', words: 'port 80 acme http challenge validation reverse proxy', ...text('Off'), help: 'A CA checks a name over HTTP here. Port 80 of that name must lead to this address.', example: '10.0.0.5:80', suggest: own(80) },
    tls_validation_listen: { label: 'TLS-ALPN-01 checks', words: 'port 443 acme challenge validation reverse proxy', ...text('Off'), help: 'A CA checks a name over TLS here. Port 443 of that name must lead to this address.', example: '10.0.0.5:443', suggest: own(443) },
    est_listen: { label: 'EST', words: 'port device printer iot enrollment proxy', ...text('Off'), help: 'Devices enroll and renew here through EST. They must reach it directly, without a proxy that ends TLS.', example: '10.0.0.5:8446', suggest: own(8446) },

    disable_worker_adoption: { label: 'Enrollment without a code', words: 'agent adopt join register code', ...inverted('Allowed', 'Not allowed'), checkbox: 'Allow enrollment without a code', help: 'New computers may ask to join. An administrator still approves each one.' },
    disable_unassigned_worker_adoption: { label: 'Computers outside known networks', words: 'agent adopt unassigned unknown network', ...inverted('Allowed', 'Not allowed'), checkbox: 'Allow computers outside known networks', help: 'Applies to enrollment without a code from an address that is in none of the device networks.' },

    device_allow_cidrs: { label: 'Production', words: 'ip range subnet cidr firewall allow list device', ...list('None'), help: 'Devices, delivery checks and agents of production.', example: '10.20.0.0/16' },
    staging_device_networks: { label: 'Staging', words: 'ip range subnet cidr allow list device test', ...list('None'), help: 'Devices, delivery checks and agents of staging.', example: '10.30.0.0/24' },
    lab_networks: { label: 'Lab', words: 'ip range subnet cidr allow list device test', ...list('None'), help: 'Devices, delivery checks and agents of the lab.', example: '10.40.0.0/24' },
    scan_allow_cidrs: { label: 'Allowed scan networks', words: 'ip range subnet cidr discovery inventory', ...list('None'), help: 'A scan reads certificates and changes nothing.', hint: 'One private network or address per line.', example: '10.20.0.0/16' },

    staging_directories: { label: 'Test directories', words: "acme url let's encrypt staging test ca", ...list('None'), help: 'ACME directories that count as staging. Certificates from them need no production approval.', hint: 'One HTTPS directory address per line. An empty list means that no public directory is for tests.', example: 'https://acme-staging.example.org/directory' },
    private_acme_directories: { label: 'Private ACME directories', words: 'acme url internal ca step-ca', ...pairs({ name: 'Directory address', value: 'Private IP address', nameExample: 'https://ca.example.org/acme/directory', valueExample: '10.0.0.20', add: 'Add directory', none: 'None' }),
      help: 'ACME CAs in your own network. VERNIMP connects only to the address given for each one. They count as production.', hint: 'Orders through an existing CA profile stop when its directory is removed here.' },
    issuing_ca_trust_anchors: { label: 'Roots of internal CAs', words: 'root fingerprint spki sha-256 environment lab staging production trust', ...byEnvironment('None'), help: 'A CA that VERNIMP runs or reaches counts as lab or staging only if its root is listed. Every other one counts as production.', hint: 'One SHA-256 of a root public key per line. Each belongs to one environment. For AD CS, “Add CA” shows the value below the root certificate.', example: '64 hexadecimal digits' },

    dns_resolvers: { label: 'DNS servers', words: 'resolver nameserver name server lookup split dns', ...list('Those of the operating system'), help: 'Used to follow aliases and to find the name servers of a zone before a CA checks it.', hint: `${SERVERS} Leave the field empty to use the DNS servers of the operating system.`, example: '10.0.0.53:53' },
    acme_validation_resolvers: { label: 'DNS servers for enrollment', words: 'resolver nameserver acme private', ...list('None'), help: 'Used to check the names that ACME clients request from this server.', hint: `${SERVERS} Only private addresses. Without one, ACME clients cannot prove a name.`, example: '10.0.0.53:53' },
    dns_zone_servers: { label: 'Name servers of a zone', words: 'authoritative nameserver resolver split dns', ...pairs({ name: 'Zone', value: 'Name servers', nameExample: 'lab.example.org', valueExample: '10.0.0.53:53, 10.0.0.54:53', add: 'Add zone', none: 'Found through DNS', many: true }),
      help: 'For these zones VERNIMP asks exactly these servers, for example because the zone exists only in your network.', hint: 'Enter each server with its port. Separate several with commas.' },
    staging_zones: { label: 'Staging zones', words: 'domain test environment', ...list('None'), help: 'A DNS connection counts as staging if all its zones are listed here. Otherwise it counts as production.', hint: 'One DNS zone per line.', example: 'staging.example.org' },
    acme_grant_warning_days: { label: 'Reminder before a grant expires', words: 'warning expiry alert days', show: (value) => plural(value || 14, 'day'), help: 'How early VERNIMP warns that an ACME enrollment grant ends.' },

    request_policy: { label: 'Accept requests', words: 'portal approval automatic review rule', ...requests, checkbox: 'Accept certificate requests', help: 'While this is off, waiting requests can only be declined.' },
    update_repository: { label: 'Source of updates', words: 'github release version upgrade', ...updateSource, help: 'Where VERNIMP looks for new versions. You still choose when to install one.', hint: 'Another source can only be entered on the server, because updates run with full rights there.' },
    tick_seconds: { label: 'Check interval', words: 'scheduler timer poll seconds', ...seconds, help: 'How often the server looks for due renewals, deliveries and checks.', hint: 'A shorter interval starts work sooner and uses more processor time. 2 seconds suits most installations.' },

    tls_cert: { label: 'Certificate file', words: 'tls https pem' }, tls_key: { label: 'Private key file', words: 'tls https pem' }, database: { label: 'Database', words: 'sqlite file path' }, kek_file: { label: 'Encryption key', words: 'kek master key' },
    kek_source_file: { label: 'Encryption key on the server', words: 'kek master key' }, kek_version: { label: 'Encryption key version', words: 'kek' }, service_user: { label: 'Service account', words: 'systemd linux user' },
    bootstrap_token_file: { label: 'First administrator', words: 'token setup' }, preparing_tenants: { label: 'Preparation for tenants', words: 'installer conversion' }, static_dir: { label: 'Console files', words: 'path folder' }, brand_dir: { label: 'Logo files', words: 'path folder logo' },
  };
  const known = (key) => ({ label: key, ...plain, ...SETTINGS[key] });
  const names = (keys) => keys.map((key) => known(key).label).join(', ');

  // Name, introduction, what the button changes, and how to fill in the form.
  const GROUPS = [
    ['console', 'Console access', 'How people reach the console, the API and MCP. A change is tried first and goes back unless you confirm it within 5 minutes.', 'access'],
    ['listeners', 'Listeners', 'Further addresses of this server for agents, CAs and devices.', 'listeners', `${LISTEN} Leave a field empty to turn it off. Each address is opened as a test before it is saved.`],
    ['agents', 'Computer enrollment', 'How new computers may join without an enrollment code.', 'enrollment'],
    ['devices', 'Device networks', 'Where VERNIMP may reach devices, and which environment they belong to.', 'networks',
      'One network or single address per line. An address belongs to one environment only. Host names are not possible, because a name can lead anywhere.'],
    ['discovery', 'Discovery', 'Where certificate scans may connect.', 'scan networks'],
    ['cas', 'Certificate authorities', 'Which CAs count as lab, staging or production, and which private ones VERNIMP may reach.', 'CA trust'],
    ['dns', 'DNS', 'Which DNS servers VERNIMP asks, and which zones are for tests.', 'DNS settings'],
    ['requests', 'Certificate requests', 'Requests from the portal and from enrolled agents.', 'request acceptance'],
    ['updates', 'Updates', 'The releases that VERNIMP offers to install.', 'source'],
    ['background', 'Background work', 'Renewals, deliveries and checks that are due.', 'interval'],
    ['fixed', 'Set at installation', 'These values are needed before the console can start, or they belong to the installed version.'],
  ];
  const groupOf = (id) => GROUPS.some(([key]) => key === id) ? id : 'console';
  /** What belongs to a group but is edited on another page, and only there. */
  const ELSEWHERE = {
    console: [['HTTPS certificate', '#settings/address', 'Console address', 'tls ssl https pem renew'], ['Address in agent links', '#settings/address', 'Console address', 'windows tray link url']],
    agents: [['Pause enrollment', '#settings/users', 'Users', 'pause adoption requests']],
    devices: [['Single addresses', '#settings/devices', 'Device addresses', 'ip device allow list']],
    discovery: [['Networks of each scan', '#discovery/sources', 'Discovery sources', 'ip range subnet']],
    dns: [['DNS servers in use and their order', '#settings/acme', 'ACME enrollment', 'resolver nameserver']],
    requests: [['Pause requests', '#settings/users', 'Users', 'portal']],
    updates: [['Automatic updates and credential', '#settings/updates', 'Platform updates', 'github token version']],
  };
  const elsewhere = (group) => (ELSEWHERE[group] || []).filter(([, href]) => ui.hrefOpen(href));

  // ---- the page -------------------------------------------------------------------------------
  /** The start value beside a changed one. A list is counted here, the review names its entries. */
  function startValue(s) {
    const d = known(s.key), count = d.items?.(s.startValue).length;
    if (s.key === 'request_policy') return `${d.show(s.startValue)}, ${count > 1 ? plural(count - 1, 'rule') : 'no rules'}`;
    return count > 1 ? plural(count, 'entry', 'entries') : d.show(s.startValue);
  }
  const changed = (s) => !s.fixed && s.source !== 'file';
  /** Nothing is saved, and the server leaves out the value of its file so that the console stays reachable. */
  const leftOut = (s) => !!s.notApplied && !('savedValue' in s);
  /** One value: what it is, whether it differs from the start value, when a change applies, and what can be done. */
  function settingRow(s, quiet, searched) {
    const d = known(s.key), pending = 'pendingValue' in s, action = (label, name) => !quiet && button(label, { action: name, data: { key: s.key } });
    const more = pending ? html`<small>After the restart: ${d.show(s.pendingValue)}</small>`
      : s.restored ? html`<div class="notice"><strong>Waits for your decision</strong><p>${d.show(s.savedValue)}</p><p>${s.notApplied}</p>
          ${!quiet && html`<div class="actions">${action('Decide…', 'server-restored')}</div>`}</div>`
      : leftOut(s) ? html`<div class="notice"><strong>The start value is not used</strong><p>${d.show(s.startValue)}</p><p>${s.notApplied}</p></div>`
      : s.notApplied ? html`<div class="notice"><strong>The saved value is not used</strong><p>${d.show(s.savedValue)}</p><p>${s.notApplied}</p>
          ${!quiet && html`<div class="actions">${action('Use saved value…', 'server-setting-again')}${action('Back to start value…', 'server-setting-start')}</div>`}</div>`
      : s.source === 'console' && !s.fixed ? html`<small>Start value: ${startValue(s)}${s.savedBy && html` · Set by ${s.savedBy}, ${when(s.savedAt)}`}</small>${s.savedAt && action('Back to start value…', 'server-setting-start')}`
      : s.fixed && !s.page && html`<details class="setting-why"><summary>Why it cannot change here</summary><p>${s.fixed}</p></details>`;
    return html`<div class="setting-row" data-setting="${s.key}" ${searched && html`data-match`}>
      <dt>${d.label}</dt>
      <dd class="setting-value">${d.show(s.value)}
        ${!pending && (s.source === 'trial' ? chip('warning', 'On trial') : changed(s) && V.ui.label('Changed'))}</dd>
      <dd class="setting-applies">${pending ? chip('warning', 'Restart pending') : s.page ? ui.settingLink('#' + s.page, `Edit under ${PAGES[s.page]}`, '') : s.fixed ? '' : 'After a restart'}</dd>
      ${more && html`<dd class="setting-detail">${more}</dd>`}
    </div>`;
  }
  const PAGES = { 'settings/address': 'Console address', 'settings/acme': 'ACME enrollment' };
  /** What another page edits. It is named here so that nobody looks for it in vain. */
  const elsewhereRow = ([label, href, page]) => html`<div class="setting-row"><dt>${label}</dt>
      <dd class="setting-value"><a href="${href}">Edit under ${page}</a></dd><dd class="setting-applies">At once</dd></div>`;

  const commands = () => html`<h3>On the server</h3><p class="hint">For the server administrator, in a terminal of the server.</p>${V.snippets.markup([
      { title: 'Show version and state of the service', text: '/opt/vernimp/current/vernimp-installer status' },
      { title: 'Show the last messages of the service', text: 'journalctl -u vernimpd.service -n 50 --no-pager' },
      { title: 'Show these settings when the console cannot be reached', text: '/opt/vernimp/current/vernimpd settings show -config /etc/vernimp/vernimpd.json' }])}`;
  function rulesTable(s, lookups, quiet) {
    const rules = policy(s.value).preauthorized;
    const name = (kind, id) => lookups?.[kind]?.get(id) || id;
    const both = (first, second) => html`${first}<small>${second}</small>`;
    // A long DNS name continues on the next line after a dot, never inside a label.
    const dns = (value) => value.split('.').map((label, i) => html`${i > 0 && html`.<wbr>`}${label}`);
    const spec = {
      caption: 'Rules for automatic review', noun: 'rules', placeholder: 'Search name, person or CA', quiet: true, pageSize: 10,
      search: (r) => [r.dns_name, r.consumer, r.team, r.requester, r.ca, r.template, r.reviewer],
      columns: [
        { id: 'name', label: 'Name and system', locked: true, value: (r) => r.dns_name, cell: (r) => both(html`<strong class="dns-name">${dns(r.dns_name)}</strong>`, r.consumer) },
        { id: 'requester', label: 'Requester and team', value: (r) => r.requester, cell: (r) => both(r.requester, r.team) },
        { id: 'ca', label: 'CA and template', value: (r) => r.ca, cell: (r) => both(r.ca, r.template) },
        { id: 'reviewer', label: 'Reviewer', value: (r) => r.reviewer, cell: (r) => r.reviewer },
        { id: 'actions', label: '', fit: true, locked: true, cell: (r) => !quiet && button('Remove…', { action: 'server-rule-remove', data: { index: r.index } }) },
      ],
    };
    const rows = rules.map((rule, index) => ({ index, dns_name: rule.dns_name, consumer: name('consumers', rule.consumer_id), team: name('teams', rule.team_id), requester: name('users', rule.requester_id),
      ca: name('cas', rule.ca_profile_id), template: name('templates', rule.template_version_id), reviewer: name('users', rule.reviewer_id) }));
    return panel('Automatic review', html`
      <p class="hint">A request that matches a rule in every point is approved in the name of its reviewer. This never applies to production.${ui.inTenant() ? ' Names are shown for the open tenant. Another tenant’s rules show their IDs.' : ''}</p>
      ${rules.length ? V.tables.list('server-rule', rows, spec) : html`<p>No rules. A person reviews every request.</p>`}`,
      { id: 'server-rules', count: rules.length || undefined, actions: !quiet && button('Add rule…', { action: 'server-rule-add' }) });
  }

  /** The console was opened at the address that is on trial, or the address itself did not change. */
  const atNewAddress = (trial) => !trial.address || !trial.keys.includes('public_url') || trial.address === location.origin;
  /** The change this page answered when somebody else had already started another one. */
  let overtaken = null;
  function banners(view, group) {
    const { trial, reverted } = view;
    if (trial) return html`<section class="notice server-trial" role="status" aria-labelledby="server-trial-title">
      <h2 id="server-trial-title">Is the console reachable at the new address?</h2>
      ${overtaken !== null && overtaken !== trial.revision && html`<p data-overtaken><strong>Your answer was not used.</strong> It was for an earlier change. This one was started while your page was open. Read it, then answer.</p>`}
      <p>${trial.startedBy} changed: ${names(trial.keys)}. ${trial.endsAt ? html`Without a confirmation, the previous values return by themselves at ${when(trial.endsAt)}.` : 'The server is starting with it.'}</p>
      ${!atNewAddress(trial) && html`<p>Open ${code(trial.address)}, sign in there and confirm.</p>`}
      <div class="actions">${atNewAddress(trial) ? trial.endsAt && button('Keep this address', { action: 'server-trial-keep', tone: 'primary', data: { revision: trial.revision } })
        : html`<a class="button primary" href="${trial.address}/#settings/server" target="_blank" rel="noopener">Open the new address</a>`}
        ${trial.endsAt && button('Restore previous values', { action: 'server-trial-undo', data: { revision: trial.revision } })}</div></section>`;
    if (view.restarting) return html`<p class="notice" role="status"><strong>VERNIMP restarts with the new settings.</strong> ${waiting(view.workingJobs)}</p>`;
    // The group that is open says it at the value itself.
    const held = view.settings.filter((s) => s.notApplied && !s.restored && s.group !== group), restored = view.settings.filter((s) => s.restored);
    return html`${restored.length > 0 && html`<section class="notice" data-restored aria-labelledby="server-restored-title"><h2 id="server-restored-title">After the restore, ${plural(restored.length, 'setting')} ${restored.length === 1 ? 'waits' : 'wait'} for you</h2>
      <p>${names(restored.map((s) => s.key))}. The values come from the backup and allow more than the start values of this server. The start values apply until you decide.</p>
      <div class="actions">${button('Decide…', { action: 'server-restored', tone: 'primary' })}</div></section>`}${reverted && html`<div class="notice" role="status" data-reverted><strong>The previous values were restored</strong>
      <p>${names(reverted.keys)}, ${when(reverted.at)}. ${reverted.reason}</p></div>`}
      ${held.length > 0 && html`<div class="notice" role="status" data-held><div><strong>${held.length === 1 ? `${known(held[0].key).label}: the ${leftOut(held[0]) ? 'start' : 'saved'} value is not used` : `${held.length} values are not used`}</strong>
        <p>${held.length === 1 ? 'The setting says' : 'Each setting says'} why and what applies instead.</p></div>
        <div class="actions">${held.map((s) => linkButton(`Show ${known(s.key).label}`, place(s)))}</div></div>`}`;
  }
  const place = (s) => `#settings/server/${s.group}?setting=${s.key}`;
  /** Says once where the values come from. A changed value is marked in its row and its group. */
  function origins(view) {
    const open = view.settings.filter((s) => !s.fixed), count = open.filter(changed).length;
    return count ? `${count} of ${open.length} settings ${count === 1 ? 'differs' : 'differ'} from the start value of the installation.` : 'All settings have the start value of the installation.';
  }
  /** What a restart consists of, and where it is now. */
  const restartSteps = (now, jobs, elsewhere) => html`<ol class="restart-steps">${[
    'The change is saved', jobs > 0 ? `${plural(jobs, 'job')} ${jobs === 1 ? 'finishes its' : 'finish their'} current step` : 'Running jobs finish their current step',
    'VERNIMP starts with the new values', ...elsewhere ? ['You confirm at the new address'] : []].map((step, i) =>
    html`<li data-state="${i < now ? 'done' : i === now ? 'now' : 'next'}" ${i === now && html`aria-current="step"`}>${step}<span>${i < now ? 'Done' : i === now ? 'Now' : ''}</span></li>`)}</ol>`;
  const waiting = (jobs) => jobs > 0 ? `${plural(jobs, 'job')} ${jobs === 1 ? 'finishes its' : 'finish their'} current step first.` : 'The console is back in a few seconds.';

  /** Names for the rules. A list that cannot be read leaves the IDs. */
  async function lookupsFor(view) {
    const rules = policy(view.settings.find((s) => s.key === 'request_policy')?.value).preauthorized;
    if (!rules.length) return null;
    const read = (call, field, params) => api.call(call, { params }).then((answer) => answer[field] || [], () => []);
    const [teams, users, consumers, cas, ...templates] = await Promise.all([read('teams', 'teams'), read('users', 'users'), read('consumers', 'consumers'), read('caProfiles', 'caProfiles'),
      ...[...new Set(rules.map((rule) => rule.ca_profile_id))].map((id) => read('certificateTemplates', 'templates', { id }))]);
    const map = (items, id = 'id') => new Map(items.map((item) => [item[id], item.name]));
    return { teams: map(teams), users: map(users), consumers: map(consumers), cas: map(cas), templates: map(templates.flat(), 'versionId') };
  }

  // ---- finding a setting ----------------------------------------------------------------------
  /** Everything the search knows: the settings of this page and what belongs to them on other pages. */
  const entries = (settings) => [...settings.map((s) => ({ label: known(s.key).label, group: s.group, href: place(s), value: known(s.key).show(s.value),
    text: [known(s.key).label, known(s.key).help, known(s.key).words] })),
    ...GROUPS.flatMap(([group]) => elsewhere(group).map(([label, href, page, words]) => ({ label, group, href, value: `Edited under ${page}`, text: [label, page, words] })))]
    .map((entry) => ({ ...entry, name: GROUPS.find(([key]) => key === entry.group)[1] }))
    .map((entry) => ({ ...entry, text: [...entry.text, entry.name].filter(Boolean).join(' ').toLowerCase() }));
  /** Every word has to start a word of the setting. A match in the name comes first, then the whole word. */
  function find(settings, query) {
    const words = query.toLowerCase().trim().split(/\s+/).filter(Boolean);
    if (!words.length) return null;
    const starts = (text, word) => ` ${text}`.replace(/[^\p{L}\p{N}.:/]+/gu, ' ').includes(` ${word}`);
    const whole = (text, word) => ` ${text} `.replace(/[^\p{L}\p{N}]+/gu, ' ').includes(` ${word} `);
    const rank = (entry) => words.every((word) => starts(entry.label.toLowerCase(), word)) ? 0 : words.every((word) => whole(entry.text, word)) ? 1 : 2;
    return entries(settings).filter((entry) => words.every((word) => starts(entry.text, word))).sort((a, b) => rank(a) - rank(b));
  }
  let query = '', visit;
  const results = (found) => html`<section class="panel" aria-labelledby="server-found"><div class="panel-title"><h2 id="server-found" role="status">${found.length ? plural(found.length, 'setting') : 'No setting'} found</h2></div>
    ${found.length ? html`<ul class="setting-results">${found.map((entry) => html`<li><a href="${entry.href}"><strong>${entry.label}</strong><small>${entry.name}</small></a><div>${entry.value}</div></li>`)}</ul>`
      : html`<p>Try a shorter or more general word, for example port, proxy or DNS server.</p>`}</section>`;

  V.views[VIEW] = {
    section: 'settings', title: 'Server settings',
    async load() {
      const view = await api.call('serverSettings');
      return { ...view, lookups: await lookupsFor(view) };
    },
    busy: (view) => view.restarting || !!view.trial,
    holdRefresh: () => !!$('#server-inline'),
    render(view, params) {
      if (!allowed()) return '';
      const current = groupOf(params?.group);
      const description = `${ui.inTenant() ? 'For the whole installation, for every tenant. ' : ''}${origins(view)}`;
      const heading = ['scoped', 'requester'].includes(ui.role()) ? title('Server settings', description) : V.settingsTitle('server', description);
      const quiet = !!view.trial || view.restarting;
      const [, name, intro, what] = GROUPS.find(([key]) => key === current);
      const settings = view.settings.filter((s) => s.group === current);
      // What waits after a restore is decided together, not in its group.
      const editable = settings.some((s) => s.restored) ? [] : settings.filter((s) => !s.fixed);
      const groups = GROUPS.filter(([key]) => view.settings.some((s) => s.group === key));
      const note = (key) => {
        const own = view.settings.filter((s) => s.group === key), count = own.filter(changed).length;
        return own.some((s) => s.notApplied) ? 'Check' : count ? `${count} changed` : '';
      };
      return html`${heading}${banners(view, current)}
        <div class="server-settings">
          <div class="server-nav">
            <input type="search" id="server-search" aria-label="Find a server setting" placeholder="Find a setting" autocomplete="off" spellcheck="false" />
            <nav aria-label="Groups of server settings"><ul>${groups.map(([key, label]) => html`<li><a href="#settings/server/${key}" ${key === current && html`aria-current="page"`}>
              <span>${label}</span>${note(key) === 'Check' ? chip('warning', 'Check') : note(key) && html`<small>${note(key)}</small>`}</a></li>`)}</ul></nav>
            <select id="server-group-choice" aria-label="Group of server settings">${groups.map(([key, label]) => html`<option value="${key}" ${key === current && html`selected`}>${label}${note(key) && ` (${note(key)})`}</option>`)}</select>
          </div>
          <div id="server-results" hidden></div>
          <div id="server-group">${panel(name, html`<p class="hint">${intro}</p>
            <dl class="setting-list">${settings.map((s) => settingRow(s, quiet, s.key === params?.setting))}${elsewhere(current).map(elsewhereRow)}</dl>
            ${current === 'fixed' && commands()}`,
            { id: `server-${current}`, actions: !quiet && editable.length > 0 && (editable.length > 1 ? button(`Change ${what}…`, { action: 'server-settings-edit', data: { group: current } })
              : button(`Change ${what}`, { action: 'server-setting-edit', data: { key: editable[0].key } })) })}
            ${current === 'requests' && settings.length > 0 && rulesTable(settings[0], view.lookups, quiet || settings[0].restored)}</div>
        </div>`;
    },
    bind(main, view, params) {
      const search = $('#server-search', main);
      if (!search) return;
      const draw = () => {
        const found = find(view.settings, query);
        $('#server-results', main).hidden = !found;
        $('#server-group', main).hidden = !!found;
        if (found) put($('#server-results', main), results(found));
      };
      // A new visit starts without a search. A refresh keeps it.
      if (params !== visit) { visit = params; query = ''; }
      search.value = query;
      search.addEventListener('input', () => { query = search.value; draw(); });
      search.addEventListener('keydown', (event) => {
        if (event.key !== 'Enter' || event.isComposing) return;
        event.preventDefault();
        $('#server-results a', main)?.click();
      });
      // Following a link ends the search, also when it leads to the group that is open.
      $('.server-settings', main).addEventListener('click', (event) => {
        const link = event.target.closest('a');
        if (!link || !query || link.hash !== location.hash) return;
        query = search.value = '';
        draw();
        const row = $('[data-match]', main);
        if (row) { row.tabIndex = -1; row.focus(); }
      });
      $('#server-group-choice', main).addEventListener('change', (event) => { location.hash = `#settings/server/${event.target.value}`; });
      draw();
    },
  };
  const shown = () => V.current?.name === VIEW && allowed() ? V.current.data : null;
  const settingOf = (view, key) => view.settings.find((s) => s.key === key);
  const footer = (host) => $('.form-actions', host)?.classList.add('dialog-footer');

  // ---- entering a change ----------------------------------------------------------------------
  /** Errors of the server name the setting. The form shows them at its field. */
  function atField(error, fields) {
    const field = error.field && fields.find(({ key }) => key === error.field);
    error.field = field?.name;
    if (field) {
      error.fieldMessage = error.message;
      error.message = 'One field needs attention. Nothing was changed.';
    }
    return error;
  }
  /** The form for some settings. The dialog of a group and the editor in a row use the same one. */
  function mountForm(host, view, settings, draft, { labelledBy, onCancel, back, then }) {
    // A saved value that is not used is offered again: saving it is how it applies.
    const current = (s) => draft && s.key in draft ? draft[s.key] : s.notApplied ? s.savedValue : s.value;
    const fields = fieldsOf(settings, current, view);
    V.forms.mount(host, {
      id: 'server-form', labelledBy, submit: settings.length > 1 ? 'Review changes' : 'Review change', previewOnly: true, onCancel, fields,
      async onSubmit(entered) {
        const values = {};
        for (const s of settings) {
          if (!fields.some((f) => f.key === s.key && f.name in entered)) continue;
          const value = known(s.key).read(s.key, entered, s.value);
          const before = known(s.key).read(s.key, unchanged(s, fields), s.value);
          if (!same(value, before) || s.notApplied) values[s.key] = value;
        }
        if (!Object.keys(values).length) throw new api.ApiError('Nothing is changed yet.');
        return review(view, values).catch((error) => { throw atField(error, fields); });
      },
      onSuccess: ({ values, result }) => confirm(view, values, result, () => back(values), undefined, then),
    });
  }
  const fieldsOf = (settings, current, view) => settings.flatMap((s) => known(s.key).fields(s.key, known(s.key), current(s), s.startValue, view).map((field) => ({ ...field, key: s.key,
    ...(s.key === 'disable_unassigned_worker_adoption' && { showWhen: (values) => values.disable_worker_adoption !== false }) })));
  function edit(group, draft) {
    const view = shown();
    const [, , intro, what, how] = GROUPS.find(([key]) => key === group) || [];
    const settings = view?.settings.filter((s) => s.group === group && !s.fixed);
    if (!settings?.length) return;
    const wide = fieldsOf(settings, (s) => s.value).some((f) => f.type === 'custom' || f.group);
    const root = openModal(html`<h2 id="modal-title">Change ${what}</h2><p class="hint">${how || intro}</p><div id="server-edit"></div>`, { wide });
    const host = $('#server-edit', root);
    mountForm(host, view, settings, draft, { labelledBy: 'modal-title', onCancel: closeModal, back: (values) => edit(group, { ...draft, ...values }) });
    footer(host);
    $('input, textarea, select', host)?.focus();
  }
  /**
   * One setting where another page needs it: its form with `value(view)` as the proposal, then the same review and
   * restart. `then` goes on after that. What cannot be changed there now is shown on its own page.
   */
  async function askFor(key, { heading, intro, then, value, draft }) {
    if (!allowed()) return;
    const root = openModal(html`<h2 id="modal-title" tabindex="-1">${heading}</h2><p class="hint">${intro}</p><div id="server-edit"><p role="status">Reading the settings of the server…</p></div>`);
    const host = $('#server-edit', root);
    let view;
    try {
      view = await api.call('serverSettings');
    } catch (error) {
      if (host.isConnected) put(host, html`<p class="error-text" role="alert">${V.forms.explain(error, { write: false })}</p><div class="dialog-footer">${button('Try again', { data: { again: '' } })}</div>`);
      const again = $('[data-again]', host);
      if (again) { again.onclick = () => askFor(key, { heading, intro, then, value, draft }); again.focus(); }
      return;
    }
    if (!host.isConnected || !host.closest('dialog').open) return;
    const s = settingOf(view, key);
    if (!s || s.fixed || s.restored || s.notApplied || view.trial || view.restarting) { closeModal(); location.hash = `#settings/server/${s?.group || ''}?setting=${key}`; return; }
    mountForm(host, view, [s], draft || { [key]: value?.(view) || s.value }, { labelledBy: 'modal-title', onCancel: closeModal, then,
      back: (values) => askFor(key, { heading, intro, then, value, draft: values }) });
    footer(host);
    $('input', host)?.focus();
  }
  /** Edits a single value in its row. The entry stays there while the review is open. */
  function editInPlace(opener) {
    const { key } = opener.dataset, view = shown(), s = view && settingOf(view, key), row = $(`[data-setting="${key}"]`);
    if (!s || s.fixed || !row || $('#server-inline')) return;
    const editor = document.createElement('div');
    editor.className = 'setting-editor';
    editor.id = 'server-inline';
    row.replaceWith(editor);
    opener.disabled = true;
    mountForm(editor, view, [s], undefined, { labelledBy: `server-${s.group}`, back: closeModal,
      onCancel() { editor.replaceWith(row); opener.disabled = false; opener.focus(); } });
    $('input, textarea, select', editor)?.focus();
  }
  /** The values a form holds before anything is typed, in the form's own shape. */
  const unchanged = (s, fields) => Object.fromEntries(known(s.key).fields(s.key, known(s.key), s.value, s.startValue)
    .filter((f) => fields.some((other) => other.name === f.name)).map((f) => [f.name, f.type === 'custom' ? s.value || {} : f.type === 'list' ? f.value : f.value]));
  const review = async (view, values) => ({ values, result: await api.call('reviewServerSettings', { body: { revision: view.revision, values } }) });

  // ---- the review and the restart -------------------------------------------------------------
  function difference(line) {
    const d = known(line.key);
    if (same(line.from, line.to)) return html`<div>The value from the backup is discarded. This stays: ${d.show(line.to)}</div>`;
    const items = d.items && line.key !== 'request_policy' ? [d.items(line.from), d.items(line.to)] : null;
    if (items) {
      const [before, after] = items;
      const added = after.filter((item) => !before.includes(item)), removed = before.filter((item) => !after.includes(item));
      if (added.length || removed.length) return html`${added.length > 0 && html`<div><strong>Added</strong>${lines(added)}</div>`}
        ${removed.length > 0 && html`<div><strong>Removed</strong>${lines(removed)}</div>`}${!after.length && html`<div>Then: ${d.show(line.to)}</div>`}`;
      return 'The order changes.';
    }
    if (line.key === 'request_policy') {
      const [before, after] = [policy(line.from), policy(line.to)];
      const rules = after.preauthorized.length - before.preauthorized.length;
      return html`${before.disabled !== after.disabled && html`<div>${d.show(line.from)} → <strong>${d.show(line.to)}</strong></div>`}
        ${rules !== 0 && html`<div>${plural(Math.abs(rules), 'rule')} ${rules > 0 ? 'added' : 'removed'}</div>`}`;
    }
    return html`<div>Now: ${d.show(line.from)}</div><div>Then: <strong>${d.show(line.to)}</strong></div>`;
  }
  /** The command for each new port: a firewall rule on the server still names the previous one. */
  function firewall(changes) {
    const commands = changes.flatMap(({ key, to }) => {
      const [, address, port] = key.endsWith('listen') && /^\[?([\da-f.:]+?)\]?:(\d+)$/i.exec(to) || [];
      if (!port || address === '::1' || address.startsWith('127.')) return [];
      const every = ['0.0.0.0', '::'].includes(address);
      return [{ title: `Open port ${port} in ufw`, text: every ? `sudo ufw allow ${port}/tcp` : `sudo ufw allow proto tcp to ${address} port ${port}` },
        { title: `Open port ${port} in firewalld`, text: `sudo firewall-cmd --permanent --add-port=${port}/tcp && sudo firewall-cmd --reload` }];
    });
    return commands.length > 0 && html`<div data-server-firewall><p>If a firewall runs on this server, open the new port there first. VERNIMP doesn’t change the firewall. Close the previous port when nothing uses it any more.</p>${V.snippets.markup(commands)}</div>`;
  }
  function impact(result, detail) {
    const address = result.changes.find((line) => line.key === 'public_url');
    return html`<dl class="definition server-changes">${result.changes.map((line) => html`<div><dt>${known(line.key).label}</dt>
        <dd>${difference(line)}${line.startValue && html`<small>Start value from the installation</small>`}</dd></div>`)}</dl>
      ${detail}
      ${result.effects.length > 0 && html`<div class="notice" data-server-effects><strong>Before you continue</strong><ul class="plain">${result.effects.map((effect) => html`<li>${effect}</li>`)}</ul></div>`}
      ${address && !address.to && html`<p>Without a server address, ACME and EST clients cannot enroll, messages contain relative links and agents cannot open the console.</p>`}
      ${address?.to && html`<p>Notification links, ACME directory addresses and the default addresses that new CAs publish use the new address. ACME clients that know the old one must be changed.</p><p>If you use Microsoft sign-in, first register ${code(`${address.to}/api/v1/auth/entra/callback`)} there. Local administrators can sign in either way.</p>`}
      ${firewall(result.changes)}
      <p data-server-restart><strong>VERNIMP restarts.</strong> The console, agents and enrolling devices have no connection for a few seconds. Deliveries and orders finish their current step first.${result.workingJobs > 0 ? ` ${plural(result.workingJobs, 'job is', 'jobs are')} in a step now.` : ''}</p>
      ${result.trial && html`<p data-server-trial>Then confirm the change ${result.address && result.address !== location.origin ? html`at ${code(result.address)}` : 'on this page'} within 5 minutes. Otherwise the previous values return by themselves.</p>`}`;
  }
  async function confirm(view, values, result, back, detail, then) {
    const root = openModal(html`<h2 id="modal-title" tabindex="-1">${result.trial ? 'Try new access' : 'Review changes'}</h2>
      <div class="server-review">${impact(result, detail)}</div><div id="server-confirm"></div>`);
    const host = $('#server-confirm', root);
    const confirmed = result.confirm && await V.confirm.covering(result.fresh ? 'server_settings.access' : 'server_settings.change');
    if (!host.isConnected) return;
    V.forms.mount(host, {
      intro: confirmed ? V.confirm.recentNote(confirmed) : result.confirm && html`${result.fresh && V.confirm.alwaysNote()}${V.confirm.note()}`,
      id: 'server-confirm-form', labelledBy: 'modal-title', submit: result.trial ? 'Try new access' : 'Save and restart',
      onCancel: closeModal, clearAfterAttempt: ['ownPassword'], fields: result.confirm && !confirmed ? V.confirm.passwordFields() : [],
      onSubmit: (entered) => V.confirm.guarded({ covered: !result.confirm || !!confirmed, values: entered, host,
        body: { action: 'server_settings.change', settingsRevision: view.revision, serverSettings: values } }, async (proof) => {
        try {
          return await api.call('saveServerSettings', { body: { revision: view.revision, values, ...proof } });
        } catch (error) {
          // The answer can get lost in the restart. The page asks the server what applies.
          if (error.unreachable) return { unknown: true };
          throw error;
        }
      }),
      onSuccess: (saved) => settle(root, view.revision, result, saved, undefined, then),
    });
    const actions = $('.form-actions', host);
    footer(host);
    if (back) {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'footer-lead';
      button.textContent = 'Back';
      button.dataset.serverBack = '';
      button.onclick = back;
      actions.prepend(button);
    }
    ($('input', host) || $('#modal-title', root)).focus();
  }

  const wait = (ms) => new Promise((done) => setTimeout(done, ms));
  const POLL_MS = 1000, GIVE_UP = 90;
  /** Waits until the server runs with the change. A lost answer never counts as success. `then` goes on where the change was asked for. */
  async function settle(root, before, result, saved, done = 'Saved. VERNIMP runs with the new settings.', then) {
    const elsewhere = result.trial && result.address && result.address !== location.origin;
    put(root, html`<h2 id="modal-title" tabindex="-1">${elsewhere ? 'Open the new address' : 'VERNIMP restarts'}</h2>
      ${elsewhere && html`<p>The server now starts at ${code(result.address)}. Open it, sign in if asked and choose <strong>Keep this address</strong>. If you cannot reach it, wait: the previous address works again after 5 minutes.</p>`}
      <div id="server-steps">${restartSteps(1, saved.workingJobs, elsewhere)}</div>
      <p role="status" id="server-progress">${waiting(saved.workingJobs || 0)}</p>
      <div class="dialog-footer"><button type="button" data-close>Close</button>
        ${elsewhere && html`<a class="button primary" href="${result.address}/#settings/server" target="_blank" rel="noopener">Open the new address</a>`}</div>`);
    const opening = root.firstElementChild;
    const onPage = () => opening.isConnected && (then ? root.closest('dialog').open : !!shown());
    $('[data-close]', root).onclick = () => { closeModal(); V.app.reload(); };
    ($('a.primary', root) || $('#modal-title', root)).focus();
    const at = (step, jobs) => put($('#server-steps', root), restartSteps(step, jobs, elsewhere));
    for (let attempt = 0; onPage(); attempt++) {
      await wait(POLL_MS);
      if (!onPage()) return;
      let view;
      try {
        view = await api.call('serverSettings');
      } catch (error) {
        if (!error.unreachable && error.status !== 503) return void V.app.reload();
      }
      if (!onPage()) return;
      const progress = $('#server-progress', root);
      if (view && view.revision === before) {
        // Only possible after a lost answer: nothing was stored.
        progress.textContent = 'The server did not store the change. Close this and try again.';
        return;
      }
      if (view && !view.restarting && (!view.trial || view.trial.endsAt)) {
        if (elsewhere && view.trial) { // the old address still answers as well
          at(3);
          progress.textContent = 'The server has started. The change waits for your confirmation at the new address.';
          continue;
        }
        closeModal();
        const held = view.settings.filter((s) => s.notApplied && result.changes.some((line) => line.key === s.key));
        if (view.trial) toast('The new values are active. Confirm them on this page.');
        else if (view.reverted && result.trial) toast('The previous values were restored. The page says why.', { tone: 'error' });
        else if (held.length) {
          const reason = then ? html`<a href="${place(held[0])}">Review Server settings → Listeners</a>` : 'The page says why.';
          toast(html`${names(held.map((s) => s.key))}: the saved value is not used. ${reason}`, { tone: 'error' });
        } else {
          toast(done, { tone: 'success' });
          if (then) return void then();
        }
        return void V.app.reload();
      }
      at(view?.restarting ? 1 : 2, view?.workingJobs);
      if (view) progress.textContent = waiting(view.workingJobs);
      else if (elsewhere) progress.textContent = 'This address does not answer now. That is expected while the server listens at the new one.';
      else if (attempt > GIVE_UP) progress.textContent = 'The server has not answered for some time. The server administrator can check it with journalctl -u vernimpd.';
    }
  }

  async function change(values, heading, back, detail) {
    const view = shown();
    if (!view) return;
    const root = openModal(html`<h2 id="modal-title">${heading}</h2><p role="status">Reading what this changes…</p>`);
    const opening = root.firstElementChild;
    try {
      const { result } = await review(view, values);
      if (opening.isConnected && shown()) confirm(view, values, result, back, detail);
    } catch (error) {
      if (!opening.isConnected) return;
      put(root, html`<h2 id="modal-title" tabindex="-1">${heading}</h2><p class="error-text" role="alert">${V.forms.explain(error, { write: false })}</p>
        <div class="dialog-footer"><button type="button" data-close>Close</button></div>`);
      $('[data-close]', root).onclick = closeModal;
      $('#modal-title', root).focus();
    }
  }

  V.actions.register('server-settings-edit', (el) => edit(el.dataset.group));
  V.actions.register('server-setting-edit', editInPlace);
  V.actions.register('server-setting-start', (el) => {
    const { key } = el.dataset;
    if (shown() && settingOf(shown(), key)) return change({ [key]: null }, `Back to start value: ${known(key).label}`);
  });

  // The saved value is offered for review again: saving it is how it applies.
  V.actions.register('server-setting-again', (el) => {
    const saved = shown() && settingOf(shown(), el.dataset.key);
    if (!saved?.notApplied) return;
    // Without a value a change means the start value, so an empty one goes through its form.
    if (saved.savedValue == null) return edit(saved.group);
    return change({ [saved.key]: saved.savedValue }, `Use the saved value: ${known(saved.key).label}`);
  });

  // ---- after a restore ------------------------------------------------------------------------
  /** One decision about everything that came with the backup and allows more: use what is ticked, discard the rest. */
  function decide(chosen = []) {
    const view = shown(), restored = view?.settings.filter((s) => s.restored);
    if (!restored?.length) return;
    const group = (s) => GROUPS.find(([key]) => key === s.group);
    const root = openModal(html`<h2 id="modal-title">Settings from the backup</h2>
      <p class="hint">Tick what this server should use. The values you do not tick are discarded, and the start values stay.</p><div id="server-edit"></div>`);
    const host = $('#server-edit', root);
    V.forms.mount(host, {
      id: 'server-restored-form', labelledBy: 'modal-title', submit: 'Review decision', previewOnly: true, onCancel: closeModal,
      fields: [{ name: 'use', label: 'Use from the backup', type: 'choices', value: chosen, options: restored.map((s) => ({ value: s.key, label: `${group(s)[1]}: ${known(s.key).label}`,
        hint: known(s.key).items?.(s.savedValue).join(', ') || known(s.key).show(s.savedValue) })) }],
      onSubmit: ({ use }) => review(view, Object.fromEntries(restored.map((s) => [s.key, use.includes(s.key) ? s.savedValue : null]))).then((result) => ({ ...result, use })),
      onSuccess: ({ values, result, use }) => confirm(view, values, result, () => decide(use)),
    });
    footer(host);
    $('input', host)?.focus();
  }
  V.actions.register('server-restored', () => decide());
  /** For the acknowledgement of a restore: the names of the settings that wait, or null if this person cannot see them. */
  const restored = () => allowed() ? api.call('serverSettings').then((view) => view.settings.filter((s) => s.restored).map((s) => `${GROUPS.find(([key]) => key === s.group)[1]}: ${known(s.key).label}`), () => null) : null;

  // ---- the trial ------------------------------------------------------------------------------
  async function answerTrial(el, call, message, restarted) {
    if (!shown()?.trial) return;
    const revision = Number(el.dataset.revision);
    el.disabled = true;
    try {
      const view = await api.call(call, { body: { revision } });
      overtaken = null;
      if (view.restarting && V.current?.name === VIEW) return settle(openModal(html`<h2 id="modal-title">VERNIMP restarts</h2>`), -1, { changes: [], trial: false }, view, restarted);
      toast(message, { tone: 'success' });
    } catch (error) {
      if (error.status === 409) overtaken = revision;
      toast(V.forms.explain(error), { tone: 'error' });
    }
    return V.app.reload();
  }
  V.actions.register('server-trial-keep', (el) => answerTrial(el, 'confirmServerSettings', 'This address is kept.'));
  V.actions.register('server-trial-undo', (el) => answerTrial(el, 'revertServerSettings', 'The previous values are restored.', 'The previous values are restored.'));

  // ---- rules for automatic review -------------------------------------------------------------
  const withRules = (view, change) => {
    const now = policy(settingOf(view, 'request_policy').value);
    return { request_policy: { ...now, preauthorized: change(now.preauthorized) } };
  };
  V.actions.register('server-rule-remove', (el) => {
    const view = shown();
    const index = Number(el.dataset.index);
    const rule = view && policy(settingOf(view, 'request_policy').value).preauthorized[index];
    if (rule) return change(withRules(view, (rules) => rules.filter((_, i) => i !== index)), 'Remove rule', undefined,
      html`<p>Requests for ${code(rule.dns_name)} then wait for a person. Certificates that were already issued stay.</p>`);
  });
  V.actions.register('server-rule-add', () => addRule());
  async function addRule(draft = {}) {
    const view = shown();
    if (!view) return;
    const root = openModal(html`<h2 id="modal-title">Add a rule</h2><p role="status">Reading teams, consumers and templates…</p>`);
    const opening = root.firstElementChild;
    let teams, users, consumers, cas;
    const templates = {};
    const readTemplates = async (id) => {
      if (id && !templates[id]) templates[id] = (await api.call('certificateTemplates', { params: { id } })).templates.filter((t) => t.versionId && !t.disabled);
    };
    try {
      [{ teams }, { users }, { consumers }, { caProfiles: cas }] = await Promise.all(['teams', 'users', 'consumers', 'caProfiles'].map((name) => api.call(name)));
      await readTemplates(draft.ca_profile_id);
    } catch (error) {
      if (opening.isConnected) put(root, html`<h2 id="modal-title">Add a rule</h2><p class="error-text" role="alert">${V.forms.explain(error, { write: false })}</p>`);
      return;
    }
    if (!opening.isConnected) return;
    const usable = (items) => items.filter((item) => item.environment !== 'production').map((item) => ({ value: item.id, label: item.name }));
    const people = users.filter((user) => !user.disabled && !user.retired).map((user) => ({ value: user.id, label: user.name }));
    put(root, html`<h2 id="modal-title">Add a rule</h2><p class="hint">A request is approved automatically only if it matches every line. Production CAs and systems are not offered, because a rule never applies to them.</p><div id="server-rule"></div>`);
    const host = $('#server-rule', root);
    const choose = (name, label, options, more) => ({ name, label, type: 'select', required: true, flag: false, value: draft[name] || '', options, requiredText: `Choose ${/^[aeiou]/i.test(label) ? 'an' : 'a'} ${label.toLowerCase()}.`, ...more });
    const form = V.forms.mount(host, {
      id: 'server-rule-form', labelledBy: 'modal-title', submit: 'Review', previewOnly: true, onCancel: closeModal, redrawOn: ['ca_profile_id'],
      fields: (values) => [
        { name: 'dns_name', label: 'DNS name', required: true, flag: false, value: draft.dns_name || '', placeholder: 'app.staging.example.org', hint: 'One exact name, without a wildcard.' },
        choose('team_id', 'Team', teams.map((team) => ({ value: team.id, label: team.name }))),
        choose('requester_id', 'Requester', people),
        choose('consumer_id', 'System', usable(consumers)),
        choose('ca_profile_id', 'Certificate authority', usable(cas)),
        choose('template_version_id', 'Template', (templates[values.ca_profile_id ?? draft.ca_profile_id] || []).map((t) => ({ value: t.versionId, label: `${t.name} (version ${t.version})` })),
          { hint: 'The rule applies to this version. After a change of the template, add a new rule.' }),
        choose('reviewer_id', 'Reviewer', people, { hint: 'The approval is recorded in this person’s name.', validate: (value, all) => value === all.requester_id ? 'Choose someone other than the requester.' : '' }),
      ],
      async onChange(values, name) {
        if (name !== 'ca_profile_id' || templates[values.ca_profile_id]) return;
        try {
          await readTemplates(values.ca_profile_id);
          if (host.isConnected) { form.redraw(); footer(host); }
        } catch (error) {
          if (host.isConnected) form.setError(V.forms.explain(error, { write: false }));
        }
      },
      onSubmit: async (rule) => ({ rule, ...await review(view, withRules(view, (rules) => [...rules, rule])).catch((error) => { throw atField(error, []); }) }),
      onSuccess: ({ rule, values, result }) => confirm(view, values, result, () => addRule(rule), html`<p>Requests for ${code(rule.dns_name)} that match the rule need no person any more.</p>`),
    });
    footer(host);
    $('input', host).focus();
  }

  // Private addresses only: the server refuses every other one, and tests the chosen one before it saves it.
  const agentPort = (then) => askFor('worker_listen', { heading: 'Turn on the port for agents', intro: 'Agents connect to this address. Check that it is the one that your computers reach.', then,
    value: (view) => known('worker_listen').suggest(view)[0] });

  const estAddress = (then) => askFor('est_listen', { heading: 'Set the EST address', intro: 'Choose an address your devices can reach. After the restart, you’ll return to the EST profile.', then,
    value: (view) => known('est_listen').suggest(view)[0] });

  V.serverSettings = { allowed, find, restored, agentPort, estAddress, isGroup: (id) => GROUPS.some(([key]) => key === id) };
})();
