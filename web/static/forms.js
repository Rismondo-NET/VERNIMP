// Forms: labelled fields, validation next to the field in words, the server's refusal shown as given,
// nothing cleared by a failed submit, and one idempotency key for each distinct request body.
//
// A secret field is write-only. Its value exists only in the field and in the one request that
// sends it: it is never stored in the page's state, never echoed back, never written to the URL,
// browser storage or an error message.
(() => {
  'use strict';
  const V = (window.Vernimp = window.Vernimp || {});
  const { html, put, chip } = V.ui;
  const { api } = V;

  /**
   * A server sentence as a person reads it: the Go error class the server puts in front ("conflict: ",
   * "invalid request: ") is the HTTP status in words, which the console already conveys, so it goes.
   */
  const SERVER_PREFIX = /^(?:(?:conflict|invalid request|bad request|forbidden|not found|unauthorized|precondition failed|unprocessable entity)\s*:\s*)+/i;
  function plain(message) {
    const text = String(message ?? '').trim().replace(SERVER_PREFIX, '');
    if (!text) return '';
    const sentence = text.charAt(0).toUpperCase() + text.slice(1);
    return /[.!?)]$/.test(sentence) ? sentence : sentence + '.';
  }

  /** The words for an error the server (or the lack of one) returned. */
  function explain(error, { write = true } = {}) {
    if (error.unreachable)
      return write
        ? 'No answer from the server. The outcome is unknown. Check the affected item and History before trying again.'
        : 'No answer from the server.';
    if (error.status === 429)
      return error.retryAfter
        ? `Too many requests from this computer. Wait ${error.retryAfter} seconds and try again.`
        : plain(error.message) || 'Too many requests from this computer. Wait a minute and try again.';
    if (error.status === 401) return 'Your session ended. Sign in again and review the form before submitting.';
    // The server keeps one answer for each Idempotency-Key. The same key with other values means a request
    // that was already sent was changed afterwards.
    if (error.status === 409 && /Idempotency-Key/i.test(error.message))
      return 'This form was already sent once with other values, and the server keeps one answer for each submission. Nothing was created by this attempt. Check the list for what the first one made, then reload the page and fill the form in again.';
    if (error.status === 409 && /quarantine|restore.*acknowledge/i.test(error.message))
      return 'The instance is in restore quarantine. Open Settings → Backup and review the restored inventory before continuing.';
    return V.ui.durationWords(plain(error.message)) || (write
      ? 'The server could not complete this and gave no reason. Check the affected item before trying again.'
      : 'The server answered without a reason.');
  }

  /** The toast for a create, unless the server only repeated its first answer: then it was said already. */
  function created(result, message) {
    if (!result?.replayed) V.ui.toast(message, { tone: 'success', carry: true });
  }

  const FLAG = { required: 'required', optional: 'optional' };

  function fieldMarkup(formId, f, value) {
    const id = `${formId}-${f.name}`;
    // `hintFor` says what the present value means, and follows it while somebody types.
    const hint = f.hintFor ? f.hintFor(value) : f.hint;
    const hintId = hint ? `${id}-hint` : '';
    const stateId = f.state ? `${id}-state` : '';
    const errorId = `${id}-error`;
    const described = [hintId, stateId, errorId].filter(Boolean).join(' ');
    const flag = ['checkbox', 'period', 'display'].includes(f.type) || f.flag === false ? '' : html` <span class="field-flag">${f.required ? FLAG.required : FLAG.optional}</span>`;
    const common = html`id="${id}" name="${f.name}" aria-describedby="${described}" ${f.required && html`aria-required="true"`} ${f.disabled && html`disabled`}`;
    let control;
    switch (f.type) {
      case 'textarea':
      case 'secretText':
      case 'list':
        control = html`<textarea ${common} rows="${f.rows || 3}" ${f.rows && f.rows <= 2 && html`data-lines`} class="${f.mono || f.type !== 'textarea' ? 'mono' : ''} ${f.type === 'secretText' ? 'secret-text' : ''}"
          spellcheck="false" autocomplete="off" autocapitalize="off" ${f.placeholder && html`placeholder="${f.placeholder}"`}>${f.type === 'secretText' ? '' : Array.isArray(value) ? value.join('\n') : (value ?? '')}</textarea>`;
        break;
      case 'select':
        control = html`<select ${common}>
          ${(f.required && value) || f.noPlaceholder ? '' : html`<option value="">${f.placeholder || 'Choose…'}</option>`}
          ${(f.options || []).map(
            (o) => html`<option value="${o.value}" ${String(o.value) === String(value ?? '') && html`selected`} ${o.disabled && html`disabled`}>${o.label}</option>`,
          )}
        </select>`;
        break;
      case 'picker':
        control = V.picker.markup(id, f, value, described);
        break;
      case 'radio':
        control = html`<div class="radio-choices ${f.options.some((o) => o.hint) && 'stacked'}" role="radiogroup" aria-labelledby="${id}-legend" aria-describedby="${described}">
          ${f.options.map((o, i) => html`<label class="check"><input type="radio" id="${i ? `${id}-${o.value}` : id}" name="${f.name}" value="${o.value}" ${o.value === value && html`checked`} ${o.disabled && html`disabled`} /><span>${o.label}${o.hint && html`<small>${o.hint}</small>`}</span></label>`)}
        </div>`;
        break;
      case 'period':
        // One value: a number of days, or null for no limit.
        control = html`<div class="period-choice" role="radiogroup" aria-labelledby="${id}-legend" aria-describedby="${described}">
          <div class="period-days"><label class="check"><input type="radio" id="${id}" name="${f.name}" value="days" ${value !== null && html`checked`} /><span>${f.after}</span></label>
            <input data-period-days type="text" inputmode="numeric" autocomplete="off" maxlength="5" aria-label="${f.label}: ${f.after.toLowerCase()} this many days" value="${value ?? ''}" ${value === null && html`disabled`} /><span aria-hidden="true">days</span></div>
          <label class="check"><input type="radio" id="${id}-unlimited" name="${f.name}" value="" ${value === null && html`checked`} /><span>Keep without limit</span></label>
        </div>`;
        break;
      case 'display':
        control = html`<output id="${id}" class="${f.mono ? 'mono break' : ''}" aria-describedby="${described}">${value}</output>`;
        break;
      case 'checkbox':
        control = html`<label class="check"
          ><input type="checkbox" ${common} ${value && html`checked`} /><span>${f.label}</span></label
        >`;
        break;
      case 'secret':
        control = html`<input ${common} type="password" autocomplete="${f.currentPassword ? 'current-password' : 'new-password'}" spellcheck="false" autocapitalize="off" />`;
        break;
      case 'number':
        control = html`<input ${common} type="text" inputmode="numeric" autocomplete="off" value="${value ?? ''}" ${f.placeholder && html`placeholder="${f.placeholder}"`} />`;
        break;
      case 'endpoints':
        control = endpointRows(formId, f, value);
        break;
      case 'dnsNames':
        control = html`<div class="dns-name-rows" data-dns-names role="group" aria-labelledby="${id}-legend" aria-describedby="${described}">
          <div class="dns-name-row dns-name-heading" aria-hidden="true"><span>Type</span><span>Name</span></div>
          ${(value?.length ? value : ['']).map((name, i) => dnsNameRow(i === 0 ? id : '', name, described))}
          <button type="button" id="${id}-add" data-add-dns-name>Add DNS name</button>
        </div>`;
        break;
      case 'groupRoles':
        control = html`<div data-group-roles role="group" aria-labelledby="${id}-legend" aria-describedby="${described}">
          ${(value?.length ? value : [{}]).map((row) => groupRoleRow(f, row))}
          <button type="button" data-add-group>Add group mapping</button>
        </div>`;
        break;
      case 'accountRows':
        control = html`<div data-account-rows role="group" aria-labelledby="${id}-legend" aria-describedby="${described}">${accountRow()}<button type="button" data-add-account>Add another registration</button></div>`;
        break;
      case 'custom':
        // The field's enhance draws the controls, and gives and checks the value.
        control = html`<div id="${id}" data-custom role="group" aria-labelledby="${id}-legend" aria-describedby="${described}"></div>`;
        break;
      case 'choices': {
        const choices = (f.options || []).map(
            (o, i) => html`<label class="check" for="${id}-${i}"
              ><input type="checkbox" id="${id}-${i}" name="${f.name}" value="${o.value}" ${i === 0 && html`aria-describedby="${described}"`} ${(value || []).includes(o.value) && html`checked`} ${o.disabled && html`disabled`} /><span
                >${o.label}${o.hint && html`<small>${o.hint}</small>`}</span
              ></label
            >`,
          );
        control = html`<div class="choices" role="group" aria-labelledby="${id}-legend" data-choices="${f.name}">
          ${f.groupChoices ? f.groupChoices(choices) : choices}
          ${!choices.length && html`<p class="muted">${f.emptyText || 'Nothing to choose from.'}</p>`}
        </div>`;
        break;
      }
      default:
        control = html`<input ${common} type="${f.inputType || 'text'}" autocomplete="${f.autocomplete || 'off'}" spellcheck="false" autocapitalize="off"
          value="${value ?? ''}" ${f.readOnly && html`readonly`} ${f.placeholder && html`placeholder="${f.placeholder}"`} ${f.list && html`list="${id}-list"`} />
          ${f.list && html`<datalist id="${id}-list">${f.list.map((o) => html`<option value="${o}"></option>`)}</datalist>`}`;
    }
    const grouped = groupField(f);
    const label = f.type === 'checkbox' || grouped ? '' : html`<label for="${f.type === 'picker' ? `${id}-trigger` : id}"${f.type === 'picker' && html` id="${id}-label"`}>${f.label}${flag}</label>`;
    const body = html`${grouped ? html`<p class="field-legend" id="${id}-legend">${f.label}${flag}</p>` : label}
      ${control}
      ${f.state && html`<p class="secret-state" id="${stateId}">${chip(f.state.stored ? 'success' : 'neutral', f.state.stored ? 'Stored' : 'Not stored')} <span>${f.state.text}</span></p>`}
      ${hint && html`<p class="hint" id="${hintId}" ${f.hintFor && html`aria-live="polite"`}>${hint}</p>`}${f.help}`;
    // A folded field starts open when it has a value, unless folded says that the value is the usual one. Its error stays outside, so closing never hides it.
    return html`<div class="field ${f.type === 'checkbox' ? 'field-check' : ''} ${f.half && 'editor-half'}" data-field="${f.name}" ${f.hidden && html`hidden`}>
      ${f.fold ? html`<details class="field-fold" ${!f.folded && String(value ?? '').trim() && html`open`}><summary>${f.fold}</summary>${body}</details>` : body}
      <p class="field-error" id="${errorId}" role="alert"></p>
    </div>`;
  }

  /** NaN stands for a number of days that is missing or not a number. */
  function periodValue(wrap) {
    if (!wrap.querySelector('input[value=days]').checked) return null;
    const text = wrap.querySelector('[data-period-days]').value.trim();
    return /^\d+$/.test(text) ? Number(text) : NaN;
  }

  const dnsNameRow = (id, value, described) => html`<div class="dns-name-row" data-dns-name-row>
    <span aria-hidden="true">DNS</span>
    <input ${id && html`id="${id}"`} data-dns-name aria-label="DNS name" aria-describedby="${described}" value="${value}" autocomplete="off" autocapitalize="off" spellcheck="false">
    <button type="button" data-remove-dns-name aria-label="Remove DNS name">Remove</button>
  </div>`;
  // The snapshot keeps DNS rows in DOM order, including empty rows. Use the same
  // order for focus keys after inserting, pasting or removing a name.
  function indexDnsNames(group) {
    const base = group.querySelector('[data-dns-name]').id;
    group.querySelectorAll('[data-dns-name-row]').forEach((row, i) => {
      const id = i === 0 ? base : `${base}-${i}`;
      row.querySelector('[data-dns-name]').id = id;
      row.querySelector('[data-remove-dns-name]').id = `${id}-remove`;
    });
  }
  const groupField = (f) => ['endpoints', 'choices', 'radio', 'period', 'accountRows', 'groupRoles', 'dnsNames', 'custom'].includes(f.type);
  const groupRoleRow = (f, row = {}) => html`<fieldset data-group-role>
    <legend>Group mapping</legend>
    <label>${f.groupLabel}<input data-group-part="group" value="${row.group || ''}" autocomplete="off" spellcheck="false" /></label>
    <label>Display name<input data-group-part="displayName" value="${row.displayName || ''}" autocomplete="off" maxlength="100" /></label>
    <label>Role<select data-group-part="role">
      ${[['viewer', 'Viewer'], ['operator', 'Operator'], ['admin', 'Administrator'], ['scoped', 'Team access only'], ['requester', 'Requester']].filter(([value]) => value !== 'scoped' || !f.withoutTeams).map(([value, name]) =>
        html`<option value="${value}" ${row.role === value && html`selected`}>${name}</option>`)}
    </select></label>
    ${f.targets && html`<label>Where<select data-group-part="target"><option value="">Choose…</option>
      ${[...f.targets, ...(row.target && !f.targets.some(([value]) => value === row.target) ? [[row.target, `Unknown tenant ${row.target}`]] : [])].map(([value, name]) =>
        html`<option value="${value}" ${row.target === value && html`selected`}>${name}</option>`)}
    </select></label>`}
    <button type="button" data-remove-group>Remove group mapping</button>
  </fieldset>`;
  const groupRoleValues = (wrap) => [...wrap.querySelectorAll('[data-group-role]')].map((row) =>
    Object.fromEntries([...row.querySelectorAll('[data-group-part]')].map((c) => [c.dataset.groupPart, c.value.trim()]))
  ).filter((row) => row.group || row.displayName);

  const accountFields = [['domain', 'Certificate name'], ['subdomain', 'Subdomain'], ['fulldomain', 'Full domain'], ['username', 'Username'], ['password', 'Password']];
  const accountInput = ([key, label]) => html`<label>${label}<input data-account-part="${key}" type="${key === 'password' ? 'password' : 'text'}" autocomplete="${key === 'password' ? 'new-password' : 'off'}" spellcheck="false" autocapitalize="off" /></label>`;
  const accountRow = () => html`<fieldset data-account-row><legend>Registration</legend>
    ${accountInput(accountFields[0])}
    <div class="actions account-paste"><button type="button" data-paste-account>Paste registration JSON</button>
      <span class="hint">Or enter the four values below.</span></div>
    <div class="account-values">${accountFields.slice(1).map(accountInput)}</div>
    <p class="hint" data-cname></p>
    <div class="actions"><button type="button" data-copy-cname disabled>Copy CNAME</button><button type="button" data-remove-account>Clear row</button></div>
  </fieldset>`;
  const accountValues = (row) => Object.fromEntries(accountFields.map(([key]) => {
    const value = row.querySelector(`[data-account-part="${key}"]`).value;
    return [key, key === 'password' ? value : value.trim()];
  }));
  // A wildcard and its base use the same challenge owner. Check ASCII
  // before case folding so the preview cannot point at a different name.
  const accountLabel = (label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label);
  function accountName(input) {
    const name = input.replace(/\.$/, '');
    if (name.length > 253 || !name.includes('.') || !name.split('.').every(accountLabel)) return '';
    return name.toLowerCase();
  }
  function delegation({ domain, subdomain, fulldomain }) {
    const base = accountName(domain.replace(/^\*\./, ''));
    const target = accountName(fulldomain);
    if (domain && (!base || base.length + '_acme-challenge.'.length > 253))
      return { part: 'domain', error: 'Enter a DNS name such as example.org or *.example.org.' };
    if (fulldomain && !target) return { part: 'fulldomain', error: 'Use the full domain from the registration.' };
    const sub = subdomain.replace(/\.$/, '');
    if (subdomain && !accountLabel(sub)) return { part: 'subdomain', error: 'Use the subdomain from the registration.' };
    if (subdomain && target && target.split('.')[0] !== sub.toLowerCase())
      return { part: 'fulldomain', error: 'The full domain must start with the registered subdomain.' };
    return { base, target, record: base && target ? `_acme-challenge.${base}. CNAME ${target}.` : '' };
  }
  function registrationProblem(group) {
    const names = new Set(), targets = new Set();
    for (const element of group.querySelectorAll('[data-account-row]')) {
      const row = accountValues(element);
      if (!Object.values(row).some(Boolean)) continue;
      const issue = (key, message) => ({
        input: element.querySelector(`[data-account-part="${key}"]`),
        message: `${element.querySelector('legend').textContent} — ${message}`,
      });
      const { base, target, error, part } = delegation(row);
      if (error) return issue(part, error);
      const missing = accountFields.find(([key]) => !row[key]);
      if (missing) return issue(missing[0], missing[0] === 'domain'
        ? 'Enter the certificate name.' : `Enter the ${missing[1].toLowerCase()} or paste the registration.`);
      if (names.has(base)) return issue('domain', 'Use one registration for a name and its wildcard. Remove the duplicate row.');
      if (targets.has(target)) return issue('fulldomain', 'Each distinct certificate name needs its own acme-dns account.');
      names.add(base);
      targets.add(target);
    }
    return '';
  }
  function labelRegistrations(group) {
    const rows = group.querySelectorAll('[data-account-row]');
    rows.forEach((row, i) => {
      row.querySelector('legend').textContent = rows.length > 1 ? `Registration ${i + 1}` : 'Registration';
      row.querySelector('[data-remove-account]').textContent = rows.length > 1 ? 'Remove row' : 'Clear row';
    });
  }
  function showCname(row) {
    const { record, error } = delegation(accountValues(row));
    row.querySelector('[data-cname]').textContent = error || record || 'Enter the certificate name and full domain to see the CNAME to create.';
    row.querySelector('[data-copy-cname]').disabled = !record;
  }

  function endpointRows(formId, f, rows) {
    const list = rows && rows.length ? rows : [{ host: '', port: '', sni: '' }];
    return html`<div class="endpoint-rows" data-endpoints="${f.name}" role="group" aria-labelledby="${formId}-${f.name}-legend">
      ${list.map((r, i) => endpointRow(formId, f.name, i, r))}
      <button type="button" data-add-endpoint="${f.name}">Add another endpoint</button>
    </div>`;
  }
  function endpointRow(formId, name, i, r) {
    const id = `${formId}-${name}-${i}`;
    return html`<div class="endpoint-row" data-endpoint-row>
      <label for="${id}-host">Host<input id="${id}-host" data-part="host" value="${r.host ?? ''}" autocomplete="off" spellcheck="false" placeholder="fw.example.net" /></label>
      <label for="${id}-port">Port<input id="${id}-port" data-part="port" value="${r.port ?? ''}" inputmode="numeric" autocomplete="off" placeholder="443" /></label>
      <label for="${id}-sni">Server name <span class="field-flag">optional</span><input id="${id}-sni" data-part="sni" value="${r.sni ?? ''}" autocomplete="off" spellcheck="false" placeholder="same as host" /></label>
      <button type="button" data-remove-endpoint aria-label="Remove this endpoint">Remove</button>
    </div>`;
  }

  /**
   * Renders and binds a form.
   * @param {HTMLElement} root where the form's markup is put
   * @param {object} spec
   *   id, fields (array, or a function of the current values), submit (label), intro, cancel {href, label},
   *   onSubmit(values, {keyFor}) -> Promise, onSuccess(result, values, submitter), onChange(values, name, form)
   *   brief: names of the fields to show. Required fields without a default join them, everything else is folded.
   *   start: values that the form opens with
   *   propose: {field: (values) => text}: fills a field from the answers so far, until the person writes something else there
   *   taken: names in use. A proposed name avoids them.
   */
  function mount(root, spec) {
    const formId = spec.id;
    let values = { ...spec.start };
    for (const f of typeof spec.fields === 'function' ? spec.fields(values) : spec.fields) if (f.value !== undefined) values[f.name] = f.value;
    const proposed = Object.fromEntries(Object.keys(spec.propose || {}).map((name) => [name, values[name] || '']));
    const propose = (changed) => {
      for (const [name, from] of Object.entries(spec.propose || {})) {
        if (name === changed || (values[name] || '') !== proposed[name]) continue;
        const base = from(values) || '';
        let text = name === 'name' ? base.slice(0, 60).trim() : base;
        for (let i = 2; name === 'name' && base && spec.taken?.includes(text); i++) text = `${base} ${i}`;
        values[name] = proposed[name] = text;
        const shown = root.querySelector(`#${formId}-${name}`);
        if (shown) shown.value = text;
      }
    };
    propose();
    const keyFor = api.keyed();
    let busy = false;
    let drawing = false;
    let savedButStale = false;
    const refreshError = spec.previewOnly
      ? 'The preview could not be displayed. Close the dialog and try again.'
      : 'Saved. The view could not refresh. Reload the page before editing again.';

    const fieldsNow = () => {
      const fields = typeof spec.fields === 'function' ? spec.fields(values) : spec.fields;
      if (!spec.brief) return fields;
      const open = (f) => spec.brief.includes(f.name) || (f.required && (f.value === undefined || f.value === '' || f.value?.length === 0));
      // A secret that was never stored and the rules of a plain name need no word until something is wrong.
      return fields.map((f) => open(f) ? { ...f, section: '', state: f.state?.stored && f.state, hint: f.name === 'name' ? '' : f.hint } : { ...f, advanced: true });
    };
    // Field enhancements live only as long as this rendering of the form.
    // In particular a certificate confirmed for one device must not survive
    // switching the editor to another device type.
    const enhanced = new Map();

    function draw() {
      const fields = fieldsNow();
      const renderField = (f) => {
        const value = f.derivedValue || values[f.name] === undefined ? f.value : values[f.name];
        return html`${f.section && html`<h3 class="form-section-title">${f.section}</h3>`}
          ${fieldMarkup(formId, { ...f, hidden: f.showWhen ? !f.showWhen(values) : f.hidden }, value)}`;
      };
      const inputs = (items, column) => {
        const advanced = items.filter((f) => f.advanced);
        const advancedOpen = root.querySelector(`[data-form-advanced="${column}"]`)?.open;
        const plain = items.filter((f) => !f.advanced);
        return html`${plain.map((f) => {
          if (!f.group) return renderField(f);
          const members = plain.filter((item) => item.group === f.group);
          if (members[0] !== f) return '';
          const hintId = `${formId}-${f.name}-group-hint`;
          return html`<fieldset class="editor-field-group" ${f.groupHint && html`aria-describedby="${hintId}"`}><legend>${f.group}</legend>
            ${f.groupHint && html`<p class="hint" id="${hintId}">${f.groupHint}</p>`}${members.map(renderField)}</fieldset>`;
        })}
          ${advanced.length > 0 && html`<details class="form-advanced" data-form-advanced="${column}" ${advancedOpen && html`open`}><summary>${spec.brief ? 'Optional details' : 'Advanced'}</summary>${advanced.map(renderField)}</details>`}`;
      };
      const useColumns = typeof spec.columns === 'function' ? spec.columns(values) : spec.columns;
      const summaryContent = typeof spec.summary === 'function' ? spec.summary(values) : spec.summary;
      const summaryBelow = spec.summaryAt === 'left' && !!summaryContent;
      const summary = summaryContent && html`<section class="editor-summary" aria-label="Summary" ${summaryBelow && html`data-editor-column="left"`}>${summaryContent}</section>`;
      const guidance = spec.brief && summaryContent ? html`<details class="form-advanced"><summary>Before you save</summary>${summaryContent}</details>` : summary;
      const layout = useColumns ? html`<div class="editor-columns ${summaryBelow && 'editor-columns-with-summary'}">
        <div class="editor-column" data-editor-column="left">
          ${inputs(fields.filter((f) => f.column !== 'right'), 'left')}
        </div>
        <div class="editor-column" data-editor-column="right">
          ${!summaryBelow && summary}${inputs(fields.filter((f) => f.column === 'right'), 'right')}
        </div>
        ${summaryBelow && summary}
      </div>` : html`${spec.brief && guidance}${inputs(fields, 'single')}${!spec.brief && summary}`;
      const body = html`${spec.intro}
        ${layout}${spec.outro}
        <p class="form-error" id="${formId}-error" role="alert" tabindex="-1">${savedButStale ? refreshError : ''}</p>`;
      // Replacing a focused control fires focusout against the previous fields.
      drawing = true;
      try {
        put(root, html`<form id="${formId}" class="form ${spec.brief && 'form-brief'}" novalidate aria-labelledby="${spec.labelledBy || formId + '-title'}">
          ${spec.onCancel && root.closest('.editor') ? html`<div class="editor-fields">${body}</div>` : body}
          <div class="form-actions">
            ${spec.onCancel && html`<button type="button" id="${formId}-cancel">Cancel</button>`}
            ${spec.cancel && html`<a class="button" href="${spec.cancel.href}">${spec.cancel.label || 'Cancel'}</a>`}
            <button type="submit" class="primary" id="${formId}-submit" ${savedButStale && html`disabled`}>${spec.submit}</button>
          </div>
        </form>`);
      } finally {
        drawing = false;
      }
      bind();
    }

    const el = () => root.querySelector('form');
    const foldOf = (name) => field(name)?.querySelector('.field-fold');
    const field = (name) => el()?.querySelector(`[data-field="${CSS.escape(name)}"]`);
    const control = (name) => {
      const wrap = field(name);
      const checked = wrap?.querySelector('input[type=radio]:checked');
      return (checked?.value === 'days' && wrap.querySelector('[data-period-days]')) || checked || wrap?.querySelector('input,textarea,select');
    };

    function read() {
      const out = {};
      for (const f of fieldsNow()) {
        const wrap = field(f.name);
        if (!wrap || wrap.hidden) continue;
        const c = control(f.name);
        const enhancedField = enhanced.get(f.name);
        if (enhancedField?.read) {
          out[f.name] = enhancedField.read();
          continue;
        }
        switch (f.type) {
          case 'display':
            break;
          case 'radio':
            out[f.name] = wrap.querySelector('input:checked')?.value || '';
            break;
          case 'period':
            out[f.name] = periodValue(wrap);
            break;
          case 'checkbox':
            out[f.name] = c.checked;
            break;
          case 'list':
            out[f.name] = c.value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
            break;
          case 'dnsNames':
            out[f.name] = [...wrap.querySelectorAll('[data-dns-name]')].map((input) => input.value.trim()).filter(Boolean);
            break;
          case 'secret':
          case 'secretText':
            out[f.name] = c.value; // never trimmed, never kept
            break;
          case 'number':
            out[f.name] = c.value.trim() === '' ? null : Number(c.value.trim());
            break;
          case 'choices':
            out[f.name] = [...wrap.querySelectorAll('input[type=checkbox]')].filter((c) => c.checked).map((c) => c.value);
            break;
          case 'groupRoles':
            out[f.name] = groupRoleValues(wrap);
            break;
          case 'accountRows':
            out[f.name] = [...wrap.querySelectorAll('[data-account-row]')].map(accountValues).filter((row) => Object.values(row).some(Boolean));
            break;
          case 'endpoints':
            out[f.name] = [...wrap.querySelectorAll('[data-endpoint-row]')]
              .map((row) => ({
                host: row.querySelector('[data-part=host]').value.trim(),
                port: row.querySelector('[data-part=port]').value.trim(),
                sni: row.querySelector('[data-part=sni]').value.trim(),
              }))
              .filter((r) => r.host || r.port || r.sni);
            break;
          default:
            out[f.name] = c.value.trim();
        }
      }
      return out;
    }

    /** Values that are safe to keep across a redraw: everything but secrets. */
    function snapshot() {
      const out = {};
      for (const f of fieldsNow()) {
        const wrap = field(f.name);
        if (!wrap || f.transient || f.type === 'secret' || f.type === 'secretText' || f.type === 'accountRows') continue;
        const c = control(f.name);
        if (f.type === 'custom') out[f.name] = enhanced.get(f.name).read();
        else if (f.type === 'checkbox') out[f.name] = c.checked;
        else if (f.type === 'radio') out[f.name] = wrap.querySelector('input:checked')?.value;
        else if (f.type === 'period') out[f.name] = periodValue(wrap);
        else if (f.type === 'choices') out[f.name] = [...wrap.querySelectorAll('input[type=checkbox]')].filter((x) => x.checked).map((x) => x.value);
        else if (f.type === 'groupRoles') out[f.name] = groupRoleValues(wrap);
        else if (f.type === 'list') out[f.name] = c.value.split(/\r?\n/);
        else if (f.type === 'dnsNames') out[f.name] = [...wrap.querySelectorAll('[data-dns-name]')].map((input) => input.value);
        else if (f.type === 'endpoints')
          out[f.name] = [...wrap.querySelectorAll('[data-endpoint-row]')].map((row) => ({
            host: row.querySelector('[data-part=host]').value,
            port: row.querySelector('[data-part=port]').value,
            sni: row.querySelector('[data-part=sni]').value,
          }));
        else if (c) out[f.name] = c.value;
      }
      return out;
    }

    function problem(f, value, all) {
      const own = enhanced.get(f.name);
      // An enhancement may also hold a finding about another field, such as a
      // refused management host found while reading a certificate. Until that
      // field is corrected, its own field has nothing to add.
      if (own?.deferred?.()) return '';
      const issue = own?.problem?.() || [...enhanced.values()].map((e) => e?.problemFor?.(f.name)).find(Boolean);
      if (issue) return issue;
      const label = f.label.replace(/\s*\(.*$/, '');
      if (f.type === 'period' && value !== null && !(Number.isInteger(value) && value >= f.min && value <= f.max)) return `Enter ${f.min} to ${f.max} days.`;
      const blank =
        value === undefined || value === null || value === '' || (Array.isArray(value) && value.length === 0) || (f.type === 'number' && Number.isNaN(value));
      if (f.required && f.type !== 'checkbox' && blank) return f.requiredText || `${label} is required.`;
      if (blank && !f.validateEmpty) return '';
      if (f.type === 'number') {
        if (!Number.isInteger(value)) return `${label} must be a whole number.`;
        if ((f.min !== undefined && value < f.min) || (f.max !== undefined && value > f.max))
          return `${label} must be between ${f.min} and ${f.max}.`;
      }
      if (f.type === 'endpoints') {
        for (const r of value) {
          if (!r.host) return 'Every endpoint needs a host.';
          const port = Number(r.port);
          if (!Number.isInteger(port) || port < 1 || port > 65535) return `The port of ${r.host} must be a whole number between 1 and 65535.`;
        }
      }
      if (f.type === 'accountRows') return registrationProblem(field(f.name));
      return f.validate ? f.validate(value, all) || '' : '';
    }

    function show(name, issue) {
      const wrap = field(name);
      if (!wrap) return;
      const message = issue?.message ?? issue;
      const c = issue?.input || control(name);
      const error = wrap.querySelector('.field-error');
      error.textContent = message;
      const previous = wrap.querySelector('[data-account-part][aria-invalid]');
      if (previous) {
        previous.removeAttribute('aria-invalid');
        previous.removeAttribute('aria-describedby');
      }
      if (issue?.input) c.setAttribute('aria-describedby', error.id);
      wrap.classList.toggle('has-error', !!message);
      if (message && foldOf(name)) foldOf(name).open = true;
      if (message && wrap.closest('.form-advanced')) wrap.closest('.form-advanced').open = true;
      if (c) {
        if (message) c.setAttribute('aria-invalid', 'true');
        else c.removeAttribute('aria-invalid');
      }
    }

    function validateAll() {
      const all = read();
      let first = null;
      let count = 0;
      for (const f of fieldsNow()) {
        const wrap = field(f.name);
        if (!wrap || wrap.hidden) continue;
        const issue = problem(f, all[f.name], all);
        show(f.name, issue);
        if (issue) {
          count++;
          first ||= issue.input || V.picker.focusable(control(f.name));
        }
      }
      return { all, first, count };
    }

    // "2 fields need attention" counts down with the fields, and goes with the last one.
    let counted = false;
    const attention = (count) => `${count === 1 ? 'One field needs' : count + ' fields need'} attention before this can be ${spec.previewOnly ? 'previewed' : 'saved'}. Nothing was sent.`;
    function recount() {
      if (!counted) return;
      const all = read();
      let left = 0;
      for (const f of fieldsNow()) {
        const wrap = field(f.name);
        if (!wrap?.classList.contains('has-error')) continue;
        if (wrap.hidden || !problem(f, all[f.name], all)) show(f.name, '');
        else left++;
      }
      const error = $form('.form-error'), text = left ? attention(left) : '';
      if (error.textContent !== text) error.textContent = text;
      counted = left > 0;
    }

    function bind() {
      const form = el();
      form.querySelectorAll('[data-dns-names]').forEach(indexDnsNames);
      form.querySelectorAll('[data-picker]').forEach(V.picker.bind);
      enhanced.clear();
      for (const f of fieldsNow()) {
        if (f.enhance) enhanced.set(f.name, f.enhance(field(f.name), form, (issue) => show(f.name, issue), show));
      }
      const addName = (before, value, described) => {
        const holder = document.createElement('div');
        put(holder, dnsNameRow('', value, described));
        const row = holder.firstElementChild;
        before.before(row);
        return row.querySelector('input');
      };
      const cancel = form.querySelector(`#${formId}-cancel`);
      if (cancel) cancel.onclick = spec.onCancel;
      form.addEventListener('focusout', (event) => {
        if (drawing) return;
        const wrap = event.target.closest?.('[data-field]');
        // Leaving the summary of a folded field is not leaving the field. It would open again at once.
        if (!wrap || wrap.hidden || event.target.matches('.field-fold > summary')) return;
        const f = fieldsNow().find((x) => x.name === wrap.dataset.field);
        if (!f || ['endpoints', 'choices', 'custom'].includes(f.type)) return;
        if ((f.type === 'accountRows' || f.enhance) && wrap.contains(event.relatedTarget)) return;
        const all = read();
        // Only judge a field once it has been left, and only when it has a value or is required.
        show(f.name, problem(f, all[f.name], all));
        recount();
      });
      // A delayed clipboard response must not restore a cleared password
      // or overwrite a registration that changed while permission was pending.
      let accountRevision = 0;
      form.querySelectorAll('[data-account-row]').forEach(showCname);
      form.addEventListener('input', (event) => {
        const row = event.target.closest('[data-account-row]');
        if (row) {
          accountRevision++;
          showCname(row);
        }
        const wrap = event.target.closest?.('[data-field]');
        const name = wrap?.dataset.field;
        const follows = fieldsNow().find((f) => f.hintFor && f.name === name);
        if (follows) document.getElementById(`${formId}-${name}-hint`).textContent = follows.hintFor(read()[name]);
        const solved = (f) => f.validateWith?.includes?.(name) && Array.isArray(f.validateWith) && field(f.name)?.classList.contains('has-error');
        const live = fieldsNow().filter((f) => (f.live && (f.name === name || f.validateWith === name)) || solved(f));
        if (live.length) {
          const all = read();
          for (const f of live) {
            // As a function, `live` names what is worth saying before the field is left. What it already says stays until solved.
            const early = typeof f.live === 'function' && !field(f.name)?.classList.contains('has-error');
            show(f.name, early ? f.live(all[f.name], all) : problem(f, all[f.name], all));
          }
        }
        if (wrap?.classList.contains('has-error')) {
          const f = fieldsNow().find((x) => x.name === wrap.dataset.field);
          const all = read();
          if (row && f) show(f.name, problem(f, all[f.name], all));
          else if (f && !problem(f, all[f.name], all)) show(f.name, '');
        }
        recount();
      });
      form.addEventListener('change', (event) => {
        const wrap = event.target.closest?.('[data-field]');
        if (!wrap) return;
        const name = wrap.dataset.field;
        const days = event.target.type === 'radio' && wrap.querySelector('[data-period-days]');
        if (days) {
          days.disabled = event.target.value !== 'days';
          show(name, '');
          days.removeAttribute('aria-invalid');
          if (!days.disabled) days.focus();
        }
        const keep = snapshot();
        values = { ...values, ...keep };
        propose(name);
        const dependsOn = fieldsNow().some((f) => f.showWhen);
        // Fields that appear, disappear or change with another field are drawn again.
        if (spec.redrawOn?.includes(name)) {
          const secrets = {};
          if (!spec.discardSecretsOn?.includes(name)) {
            for (const f of fieldsNow()) if (f.type === 'secret' || f.type === 'secretText') secrets[f.name] = control(f.name)?.value;
          }
          draw();
          for (const [n, v] of Object.entries(secrets)) if (control(n) && v) control(n).value = v;
          V.picker.focusable(document.getElementById(event.target.id) || control(name))?.focus();
        } else if (dependsOn) {
          for (const f of fieldsNow()) if (f.showWhen) field(f.name).hidden = !f.showWhen(read());
        }
        recount();
        spec.onChange?.(read(), name, api2);
      });
      form.addEventListener('paste', (event) => {
        const input = event.target.closest('[data-dns-name]');
        const text = event.clipboardData?.getData('text/plain');
        if (!input || !text || !/[\r\n]/.test(text)) return;
        const [first, ...rest] = text.split(/\r\n|\n|\r/).map((line) => line.trim()).filter(Boolean);
        if (!first) return;
        event.preventDefault();
        const before = input.closest('[data-dns-name-row]').nextElementSibling;
        input.value = first;
        let last = input;
        for (const name of rest) last = addName(before, name, input.getAttribute('aria-describedby'));
        indexDnsNames(input.closest('[data-dns-names]'));
        last.focus();
        last.dispatchEvent(new Event('input', { bubbles: true }));
      });
      form.addEventListener('click', async (event) => {
        const target = event.target.closest('button');
        const names = target?.closest('[data-dns-names]');
        if (target?.matches('[data-add-dns-name]')) {
          const added = addName(target, '', names.getAttribute('aria-describedby'));
          indexDnsNames(names);
          added.focus();
        }
        if (target?.matches('[data-remove-dns-name]')) {
          const currentRow = target.closest('[data-dns-name-row]');
          const [first, second] = names.querySelectorAll('[data-dns-name]');
          const input = currentRow.querySelector('input');
          if (!second) input.value = '';
          else {
            if (input === first) second.id = first.id;
            currentRow.remove();
            indexDnsNames(names);
          }
          const remaining = names.querySelector('input');
          remaining.focus();
          remaining.dispatchEvent(new Event('input', { bubbles: true }));
        }
        const row = target?.closest('[data-account-row]');
        if (target?.matches('[data-add-account]')) {
          const holder = document.createElement('div');
          put(holder, accountRow());
          const added = holder.firstElementChild;
          target.before(added);
          labelRegistrations(added.parentElement);
          showCname(added);
          added.querySelector('input').focus();
        }
        if (row && target.matches('[data-remove-account]')) {
          row.querySelectorAll('input').forEach((input) => (input.value = ''));
          const group = row.parentElement;
          const destination = row.nextElementSibling?.matches('[data-account-row]') ? row.nextElementSibling : row.previousElementSibling;
          if (destination) {
            row.remove();
            labelRegistrations(group);
          }
          const input = (destination || row).querySelector('input');
          input.focus();
          input.dispatchEvent(new Event('input', { bubbles: true }));
        }
        if (row && target.matches('[data-copy-cname]')) {
          const { record } = delegation(accountValues(row));
          if (!record) return;
          try { await navigator.clipboard.writeText(record); V.ui.toast('CNAME copied.'); }
          catch { V.ui.toast('Could not copy. Select and copy the CNAME shown here.'); }
        }
        if (row && target.matches('[data-paste-account]')) {
          if (busy || savedButStale) return;
          const revision = ++accountRevision;
          try {
            const registration = JSON.parse(await navigator.clipboard.readText());
            if (!accountFields.slice(1).every(([key]) => typeof registration?.[key] === 'string' && registration[key])) throw new Error();
            if (!row.isConnected || revision !== accountRevision) return;
            for (const [key] of accountFields.slice(1)) row.querySelector(`[data-account-part="${key}"]`).value = registration[key];
            row.querySelector('[data-account-part="fulldomain"]').dispatchEvent(new Event('input', { bubbles: true }));
          } catch { V.ui.toast('Could not read a registration from the clipboard. Copy the registration JSON or enter the fields separately.'); }
        }
        const groups = target?.closest('[data-group-roles]');
        if (target?.matches('[data-add-group]') && groups.querySelectorAll('[data-group-role]').length < 32) {
          const f = fieldsNow().find((item) => item.name === groups.closest('[data-field]').dataset.field);
          const holder = document.createElement('div');
          put(holder, groupRoleRow(f));
          const newRow = holder.firstElementChild;
          target.before(newRow);
          newRow.querySelector('input').focus();
        }
        if (target?.matches('[data-remove-group]')) {
          target.closest('[data-group-role]').remove();
          groups.querySelector('[data-add-group]').focus();
        }
        const add = event.target.closest('[data-add-endpoint]');
        const remove = event.target.closest('[data-remove-endpoint]');
        if (add) {
          const group = add.closest('[data-endpoints]');
          const n = group.querySelectorAll('[data-endpoint-row]').length;
          const holder = document.createElement('div');
          put(holder, endpointRow(formId, add.dataset.addEndpoint, n + Date.now() % 1000, { host: '', port: '', sni: '' }));
          add.before(holder.firstElementChild);
          group.querySelectorAll('[data-endpoint-row]')[n].querySelector('input').focus();
        }
        if (remove) {
          const group = remove.closest('[data-endpoints]');
          const rows = group.querySelectorAll('[data-endpoint-row]');
          if (rows.length > 1) {
            remove.closest('[data-endpoint-row]').remove();
          } else {
            rows[0].querySelectorAll('input').forEach((i) => (i.value = ''));
          }
        }
      });
      form.addEventListener('submit', async (event) => {
        event.preventDefault();
        if (busy || savedButStale) return;
        const review = form.querySelector('[data-edit-review] h3');
        if (review) return review.focus();
        const error = $form('.form-error');
        error.textContent = '';
        const { all, first, count } = validateAll();
        counted = count > 0;
        if (count) {
          error.textContent = attention(count);
          first?.focus();
          return;
        }
        busy = true;
        accountRevision++;
        // A refused revision keeps the draft only in its controls. Clear passwords after every other attempt.
        const sentPasswords = [...form.querySelectorAll('[data-account-part="password"]')].some((i) => i.value);
        const clearPasswords = () => form.querySelectorAll('[data-account-part="password"]').forEach((i) => (i.value = ''));
        const attemptedSecrets = spec.clearSecrets ? [...form.querySelectorAll('input[type="password"], textarea.secret-text')].filter((i) => i.value) : [];
        const submit = $form(`#${formId}-submit`);
        const external = event.submitter?.form === form && !form.contains(event.submitter) ? event.submitter : null;
        const label = submit.textContent;
        submit.disabled = true;
        if (external) external.disabled = true;
        submit.textContent = 'Working…';
        if (cancel) cancel.disabled = true;
        root.dispatchEvent(new CustomEvent('vernimp:form-busy', { bubbles: true, detail: true }));
        try {
          // A failed credential-free preflight keeps the draft intact.
          for (const field of enhanced.values()) {
            if (field?.beforeSubmit && !await field.beforeSubmit()) return;
          }
          let result, keepDraft = false;
          try {
            result = await spec.onSubmit(all, { keyFor });
          } catch (failure) {
            if (failure.code === 'settings_changed') {
              keepDraft = true;
              if (failure.review) return reviewEdit(form, failure.review, submit);
            }
            const reported = $form('.form-error');
            // The server refused the person's own password: the error belongs to that (cleared) field, said once there,
            // and the focus goes back into it so the password can be typed again (writing.md › Best practices).
            const own = wrongOwnPassword(failure);
            if (own) {
              reported.textContent = '';
              clearAttempt();
              show(own, `${explain(failure)} Type it again.`);
              control(own)?.focus();
              return;
            }
            reported.textContent = `${failure instanceof api.ApiError ? explain(failure) : 'The console could not send this request.'}${!keepDraft && sentPasswords ? ' The registration passwords were cleared. Type them again.' : !keepDraft && attemptedSecrets.length ? ' Re-enter the cleared secret fields.' : ''}`;
            for (const field of enhanced.values()) field?.onFailure?.(failure, all);
            const fold = foldOf(failure.field);
            if (fold) fold.open = true;
            if (reported.isConnected) (fold ? control(failure.field) : reported).focus();
            // After the focus: leaving a field checks it again, which would clear what the server said about it.
            if (failure instanceof api.ApiError && failure.field) show(failure.field, failure.fieldMessage || plain(failure.message));
            return;
          } finally {
            if (!keepDraft) {
              clearPasswords();
              for (const input of attemptedSecrets) input.value = '';
              clearAttempt();
            }
          }
          if (result === CANCELLED) return;
          try {
            await spec.onSuccess?.(result, all, event.submitter);
          } catch {
            savedButStale = true;
            error.textContent = refreshError;
            error.focus();
          }
        } finally {
          busy = false;
          submit.disabled = savedButStale;
          submit.textContent = label;
          if (cancel) cancel.disabled = false;
          if (external) external.disabled = false;
          root.dispatchEvent(new CustomEvent('vernimp:form-busy', { bubbles: true, detail: false }));
        }
      });
    }
    const $form = (selector) => el().querySelector(selector);
    /**
     * The field of the person's own confirmation password when the server refused exactly that password (403,
     * "the password is wrong"), or ''. Only a secret field this form clears after every attempt qualifies.
     */
    const wrongOwnPassword = (failure) => {
      if (!(failure instanceof api.ApiError) || failure.status !== 403 || !/\bpassword is wrong\b/i.test(failure.message || '')) return '';
      const name = (spec.clearAfterAttempt || []).find((n) => ['ownPassword', 'password'].includes(n));
      const f = name && fieldsNow().find((x) => x.name === name);
      return f && f.type === 'secret' && field(name) && !field(name).hidden ? name : '';
    };
    /** Clear fields named in spec.clearAfterAttempt after a completed attempt. */
    const clearAttempt = () => {
      for (const name of spec.clearAfterAttempt || []) {
        const c = control(name);
        if (c) c.value = '';
      }
    };
    const api2 = {
      values: () => read(),
      setError(message) {
        $form('.form-error').textContent = message;
      },
      redraw(overrides = {}) {
        // A template list can arrive after the editor has focused a field or the
        // user has started typing. Only restore focus within this same form.
        const restore = V.ui.rememberFocus(el());
        values = { ...values, ...snapshot(), ...overrides };
        draw();
        restore?.(el(), { preventScroll: true });
      },
      hasTyped() {
        const f = el();
        if (!f) return false;
        return [...f.querySelectorAll('input:not([type=checkbox]),textarea')].some((c) => c.value.trim() !== '' && c.type !== 'hidden');
      },
    };
    draw();
    return api2;
  }

  /** What an onSubmit returns when the person backed out of a dialog it opened: nothing happened. */
  const CANCELLED = Symbol('cancelled');
  function privateAddressRange(address, bits) {
    const octets = address.split('.');
    if (octets.length === 4 && octets.every((n) => /^(0|[1-9]\d{0,2})$/.test(n) && Number(n) <= 255)) {
      const [a, b] = octets.map(Number);
      const minimum = a === 10 ? 8 : a === 172 && b >= 16 && b <= 31 ? 12 : a === 192 && b === 168 ? 16 : 33;
      return (bits ?? 32) >= minimum && (bits ?? 32) <= 32;
    }
    if (!address.includes(':') || !/^[0-9a-f:.]+$/i.test(address)) return false;
    let ipv6;
    try {
      ipv6 = new URL(`http://[${address}]/`).hostname.slice(1, -1);
    } catch {
      return false;
    }
    const mapped = /^::ffff:([0-9a-f]+):([0-9a-f]+)$/.exec(ipv6);
    if (mapped && bits === undefined) {
      const a = parseInt(mapped[1], 16), b = parseInt(mapped[2], 16);
      return privateAddressRange([a >> 8, a & 255, b >> 8, b & 255].join('.'));
    }
    if (ipv6 === 'fd00:ec2::254' && (bits ?? 128) === 128) return false;
    return (parseInt(ipv6.split(':')[0], 16) & 0xfe00) === 0xfc00 && (bits ?? 128) >= 7 && (bits ?? 128) <= 128;
  }

  function validatePrivateAddresses(entries) {
    const index = entries.findIndex((entry) => {
      const [address, bits, extra] = entry.split('/');
      return extra !== undefined || (bits !== undefined && !/^(0|[1-9]\d{0,2})$/.test(bits)) ||
        !privateAddressRange(address, bits === undefined ? undefined : Number(bits));
    });
    return index < 0 ? '' : `Enter a private IP address or range on line ${index + 1}, without a zone ID.`;
  }

  // Keep the draft in its controls. Only an explicit review advances the
  // precondition, and saving again still checks it inside the transaction.
  function editRevision(before, read, fields, key = 'revision') {
    return async (send) => {
      try {
        return await send(before?.[key]);
      } catch (error) {
        if (error.code !== 'settings_changed') throw error;
        let latest;
        try {
          latest = await read();
        } catch {
          // A deleted object or lost access must never enable an unchecked retry.
        }
        if (!latest?.[key]) {
          error.message = 'Someone else changed these settings. Could not read the latest settings. Try again.';
          throw error;
        }
        // Only project explicitly named public settings. Never inspect the submitted body.
        const changes = fields.flatMap(({ name, label, show = (row) => row[name] }) => {
          const old = display(show(before)), now = display(show(latest));
          return old === now ? [] : [html`<li><strong>${label}</strong> · Was ${old}. Now ${now}.</li>`];
        });
        if (key === 'credentialRevision' || before.secretRevision !== latest.secretRevision) {
          changes.push(html`<li>A secret was replaced.</li>`);
        }
        error.review = { changes, accept: () => { before = latest; } };
        throw error;
      }
    };
  }

  function display(value) {
    if (Array.isArray(value)) return value.map(display).join(', ') || 'None';
    if (typeof value === 'boolean') return value ? 'Yes' : 'No';
    return String(value ?? '') || 'None';
  }

  function dnsRevision(profile) {
    return editRevision(profile, async () => (await api.call('dnsProfiles')).dnsProfiles.find((p) => p.id === profile.id), [], 'credentialRevision');
  }

  function reviewEdit(form, review, submit) {
    const notice = document.createElement('section');
    notice.className = 'notice break';
    notice.dataset.editReview = '';
    put(notice, html`<h3 tabindex="-1">Someone else changed these settings.</h3>
      ${review.changes.length ? html`<ul>${review.changes}</ul>` : html`<p>The visible settings are the same again.</p>`}
      <p>Your draft is still here. Check it before saving. Saving again can replace the changes above.</p>
      <button type="button">Continue with my draft</button>`);
    form.querySelector('.form-error').before(notice);
    notice.querySelector('button').onclick = () => {
      review.accept();
      notice.remove();
      submit.focus();
    };
    notice.querySelector('h3').focus();
  }

  V.forms = { mount, editRevision, dnsRevision, explain, plain, created, validatePrivateAddresses, CANCELLED };
})();
