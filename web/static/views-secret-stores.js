// Settings › Secret stores: credentials that stay in OpenBao or HashiCorp Vault. And the quiet choice beside every credential
// field to read it from there. VERNIMP reads the value each time it needs it. The console only ever sees names of fields.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { html, may, button, openModal, closeModal, toast, put, $ } = V.ui;
  const { api } = V;
  const PAGE = '#settings/secret-stores';
  const why = (error, write) => error.cause?.summary || V.forms.explain(error, { write });
  const byName = (a, b) => a.name.localeCompare(b.name, 'en', { numeric: true });

  // ---- the store itself --------------------------------------------------------------------------
  /** Adds a store, or changes `st`. Saving signs in once, so a wrong role ID or address is said here. */
  function storeForm(host, { store: st, covered, labelledBy, intro, onCancel, onSaved }) {
    const body = ({ name, address, trustedRootsPem, namespace, roleId }) => ({ name, address, trustedRootsPem, namespace, roleId, ...(st && { revision: st.revision }) });
    // The cause sends everybody else to this form. Here the fields are above it.
    const fail = (error) => { error.message = error.message.replace(' in Settings > Secret stores', ''); throw error; };
    V.forms.mount(host, {
      id: 'secret-store', labelledBy, intro, submit: st ? 'Save secret store' : 'Add secret store', onCancel, clearSecrets: true, clearAfterAttempt: ['ownPassword'],
      fields: [
        { name: 'name', label: 'Name', required: true, value: st?.name || '', placeholder: 'OpenBao' },
        { name: 'address', label: 'Address', required: true, value: st?.address || '', placeholder: 'https://bao.example.test:8200',
          validate: (v) => /^https:\/\/[^/\s]+\/?$/i.test(v) ? '' : 'Enter the address with https:// and the port, without a path.' },
        { name: 'roleId', label: 'Role ID', required: true, value: st?.roleId || '' },
        { name: 'secretId', label: 'Secret ID', type: 'secret', required: !st, validateEmpty: true,
          hint: st ? 'Leave it empty to keep the stored one.' : 'Role ID and secret ID come from the AppRole of the store. VERNIMP stores the secret ID encrypted.',
          validate: (v, all) => st && !v && all.address.replace(/\/$/, '') !== st.address ? 'Enter the secret ID again, because the address changes.' : '' },
        { name: 'trustedRootsPem', label: 'CA certificate', type: 'textarea', mono: true, rows: 4, value: st?.trustedRootsPem || '', fold: 'The store uses a private CA', flag: false,
          hint: 'Paste it in PEM format. Without one, the CAs count that this server trusts.',
          validate: (v) => /-----BEGIN CERTIFICATE-----[\s\S]+-----END CERTIFICATE-----/.test(v) ? '' : 'Paste the PEM certificate, including its BEGIN and END lines.' },
        { name: 'namespace', label: 'Namespace', value: st?.namespace || '', fold: 'The store uses namespaces', flag: false, hint: 'As in the store, for example network/certificates.' },
        ...(st && !covered ? V.confirm.passwordFields() : []),
      ],
      outro: covered ? V.confirm.recentNote(covered) : st && V.confirm.note(),
      async onSubmit(v) {
        if (!st) return { ...body(v), ...await api.call('createSecretStore', { body: { ...body(v), secretId: v.secretId } }).catch(fail) };
        const params = { id: st.id };
        return V.confirm.guarded({ covered: !!covered, values: v, route: 'reauthSecretStore', params, body: { ...body(v), secretIdReplaced: !!v.secretId }, host },
          (proof) => api.call('changeSecretStore', { params, body: { ...body(v), ...(v.secretId && { secretId: v.secretId }), ...proof } })).catch(fail);
      },
      onSuccess: onSaved,
    });
  }

  async function edit(id) {
    const st = id && V.current?.data?.secretStores?.find((x) => x.id === id);
    if (id && !st) return;
    const covered = st && await V.confirm.covering('secret_store.change');
    const root = V.ui.openEditor(st ? `Change ${st.name}` : 'Add a secret store', {
      description: 'VERNIMP signs in to OpenBao or HashiCorp Vault with an AppRole that may only read.' });
    const host = $('#form-host', root);
    if (!host.querySelector('form')) {
      storeForm(host, { store: st, covered, labelledBy: 'modal-title', onCancel: () => V.ui.requestModalClose(),
        onSaved() {
          closeModal();
          toast(st ? 'Secret store saved.' : 'Secret store added. You can choose it beside a credential.', { tone: 'success' });
          return V.app.reload();
        } });
    }
    V.ui.focusEditor(root);
  }

  // ---- the page ----------------------------------------------------------------------------------
  const USES = { dns_profile: (u) => `#settings/dns?profile=${encodeURIComponent(u.id)}`, connection_profile: (u) => `#consumers/connections/${encodeURIComponent(u.id)}` };
  const useLink = (u) => html`<a href="${USES[u.kind]?.(u) || PAGE}">${u.name}</a>`;
  const users = (st) => !st.usedBy.length ? html`<span class="muted">Nothing yet</span>`
    : html`${st.usedBy.slice(0, 3).map((u, i) => html`${i > 0 && ', '}${useLink(u)}`)}${st.usedBy.length > 3 && ` and ${st.usedBy.length - 3} more`}`;

  V.views['settings-secret-stores'] = {
    section: 'settings', title: 'Secret stores',
    load: async () => may('manage') ? api.call('secretStores') : null,
    render(data) {
      if (!data) return V.settingsTitle('secret-stores', 'Only an administrator sees the secret stores.');
      const own = !api.isSample(), add = own && button('Add a secret store…', { action: 'edit-secret-store', tone: 'primary' });
      return html`${V.settingsTitle('secret-stores', 'A credential can stay in OpenBao or HashiCorp Vault. VERNIMP reads it there each time it needs it, so a changed value counts from the next use.', data.secretStores.length > 0 && add)}
        <section class="panel"><h2 class="visually-hidden">All secret stores</h2>${data.secretStores.length ? V.tables.list('secret-store', data.secretStores, {
          caption: 'Secret stores', noun: 'secret stores', placeholder: 'Search name or address', quiet: true,
          search: (st) => [st.name, st.address, st.usedBy.map((u) => u.name)], ids: (st) => [st.id],
          columns: [
            { id: 'name', label: 'Name', locked: true, value: (st) => st.name, cell: (st) => html`<strong class="break">${st.name}</strong>` },
            { id: 'address', label: 'Address', value: (st) => st.address, cell: (st) => html`<span class="break">${st.address}</span>${st.namespace && html`<small class="break">Namespace ${st.namespace}</small>`}` },
            { id: 'uses', label: 'Read for', type: 'number', words: ['least used first', 'most used first'], value: (st) => st.usedBy.length, cell: users },
            ...(own ? [{ id: 'actions', label: '', locked: true, fit: true, cell: (st) => V.ui.rowActions(`secret-store-more-${st.id}`, st.name,
              button('Test…', { action: 'test-secret-store', data: { id: st.id } }),
              [button('Change…', { action: 'edit-secret-store', data: { id: st.id } }), button('Delete…', { action: 'delete-secret-store', data: { id: st.id }, tone: 'danger' })]) }] : []),
          ],
        }) : V.ui.empty('No secret stores', 'You can go on entering credentials in VERNIMP. Add a store if yours are kept in OpenBao or HashiCorp Vault.', add)}</section>`;
    },
  };

  const chosen = (el) => may('manage') && !api.isSample() && V.current?.data?.secretStores?.find((x) => x.id === el.dataset.id);
  V.actions.register('edit-secret-store', (el) => { if (may('manage') && !api.isSample()) return edit(el.dataset.id); });
  V.actions.register('delete-secret-store', (el) => {
    const st = chosen(el);
    if (!st) return;
    if (st.usedBy.length) {
      const root = openModal(html`<h2 id="modal-title">${st.name} is in use</h2><p>VERNIMP reads these credentials from it. Replace each one first, with a typed credential or another store.</p>
        <ul class="spaced-list">${st.usedBy.map((u) => html`<li class="break">${useLink(u)}</li>`)}</ul><div class="dialog-footer"><button type="button" id="in-use-close">Close</button></div>`);
      $('#in-use-close', root).onclick = closeModal;
      return;
    }
    return V.pieces.confirmAction({
      heading: `Delete ${st.name}?`, body: html`<p>Nothing uses it. VERNIMP forgets its address and sign-in. The store itself stays as it is.</p>`,
      confirm: 'Delete secret store', tone: 'danger', done: 'Secret store deleted.', hasKey: false,
      request: () => ['deleteSecretStore', { params: { id: st.id } }], after: () => V.app.reload(),
    });
  });
  V.actions.register('test-secret-store', (el) => {
    const st = chosen(el);
    if (!st) return;
    const root = V.ui.openEditor(`Test ${st.name}`, { description: 'VERNIMP signs in and reads the names of the fields. It never shows a value.' }), host = $('#form-host', root);
    if (!host.querySelector('form')) V.forms.mount(host, {
      id: 'test-store', labelledBy: 'modal-title', submit: 'Test access', previewOnly: true, onCancel: () => V.ui.requestModalClose(),
      fields: placeFields().map((f) => ({ ...f, half: false, required: false, flag: false, hint: f.name === 'storePath' ? 'Leave it empty to test only the sign-in.' : f.hint })),
      outro: html`<p role="status" id="test-store-result"></p>`,
      async onSubmit(v) {
        put($('#test-store-result', host), '');
        const { fields } = await api.call('testSecretStore', { params: { id: st.id }, body: v.storePath ? { mount: v.storeMount, path: v.storePath } : { mount: '', path: '' } });
        put($('#test-store-result', host), v.storePath ? found(fields) : 'The sign-in works.');
        return V.forms.CANCELLED;
      },
    });
    V.ui.focusEditor(root);
  });
  const found = (names) => names.length ? html`VERNIMP can read it. Fields: ${names.map((n, i) => html`${i > 0 && ', '}<code class="break">${n}</code>`)}.` : 'VERNIMP can read it, but the secret has no fields.';

  // ---- the choice beside a credential ------------------------------------------------------------
  const placeFields = (at = {}) => [
    { name: 'storeMount', label: 'Mount', required: true, half: true, value: at.mount || 'secret', hint: 'The KV version 2 engine of the store.' },
    { name: 'storePath', label: 'Path', required: true, half: true, value: at.path || '', placeholder: 'network/firewall', hint: 'Below the mount, without data/.' },
  ];
  const NEW = '\u0000new';

  /**
   * One form's choice where its credential comes from. `current` is the place that counts today.
   * wrap(fields, parts, column): the fields of the form with the choice after the typed ones. A part is one field of the
   * credential that a store can fill: {name, label, typed: the form field that is entered otherwise, required, showWhen}.
   * read(values, parts): what the request carries as fromStore, or undefined when the credential was typed.
   */
  function choice(current) {
    let stores = null;
    const from = (v) => !!v.storeId;
    const nameOf = (part) => `storeField_${part.name}`;
    const options = () => [{ value: '', label: 'None, I enter it here' },
      ...(stores || (current ? [{ id: current.storeId, name: 'The store used today' }] : [])).map((s) => ({ value: s.id, label: s.name })),
      { value: NEW, label: 'Add a secret store…' }];

    function bindStore(wrap, form, say) {
      const select = $('select', wrap), fold = $('details', wrap), empty = document.createElement('div');
      let last = select.value, asked;
      empty.hidden = true;
      put(empty, html`<p class="hint">There is no secret store yet.</p><p><button type="button">Add a secret store…</button></p>`);
      select.before(empty);
      const draw = () => {
        const now = select.value;
        select.replaceChildren(...options().map((o) => new Option(o.label, o.value, false, o.value === now)));
        for (const el of wrap.querySelectorAll('label, select, .hint')) if (!empty.contains(el)) el.hidden = !stores?.length;
        empty.hidden = !stores || stores.length > 0;
      };
      const read = async () => {
        if (stores || asked) return;
        asked = true;
        try {
          stores = (await api.call('secretStores')).secretStores.sort(byName);
          if (wrap.isConnected) draw();
        } catch (error) { if (wrap.isConnected) say(`The secret stores could not be read. ${why(error, false)}`); }
        asked = false;
      };
      const add = () => here(form, (saved) => {
        stores = [...stores, saved].sort(byName);
        draw();
        select.value = saved.id;
        select.dispatchEvent(new Event('change', { bubbles: true }));
        form.elements.storePath?.focus();
      }, () => (stores.length ? select : $('button', empty)).focus());
      $('button', empty).onclick = add;
      select.addEventListener('change', (event) => {
        if (select.value !== NEW) { last = select.value; return; }
        event.stopPropagation(); // the form goes on with what was chosen before
        select.value = last;
        add();
      });
      if (stores) draw();
      else if (fold.open) read();
      fold.addEventListener('toggle', async () => {
        if (!fold.open) return;
        await read();
        if (wrap.isConnected) wrap.scrollIntoView({ block: 'nearest' }); // it is often the last field, below the edge
      });
    }

    /** "Test access" reads the names of the fields once, offers them, and fills in the ones that can only be meant. */
    function bindPath(wrap, form, say, show, parts) {
      const box = document.createElement('div');
      put(box, html`<p class="actions"><button type="button" data-test-access>Test access</button></p><p role="status" class="hint"></p>`);
      wrap.append(box);
      const test = $('button', box), status = $('[role=status]', box), { storeId, storeMount, storePath } = form.elements;
      const mapped = () => parts.map((p) => form.elements[nameOf(p)]);
      // What was said and offered belongs to the place that was asked. What is entered for the fields stays.
      const forget = () => {
        put(status, '');
        say('');
        for (const input of mapped()) { input.list?.replaceChildren(); show(input.name, ''); }
      };
      for (const input of [storeId, storeMount, storePath]) input.addEventListener('input', forget);
      storeId.addEventListener('change', forget);
      test.onclick = async () => {
        if (!storePath.value.trim()) { say('Path is required.'); storePath.focus(); return; }
        const place = () => JSON.stringify([storeId.value, storeMount.value, storePath.value]), asked = place();
        test.disabled = true;
        put(status, 'Reading the names of the fields…');
        try {
          const { fields } = await api.call('testSecretStore', { params: { id: storeId.value }, body: { mount: storeMount.value.trim(), path: storePath.value.trim() } });
          if (!wrap.isConnected || place() !== asked) return;
          put(status, found(fields));
          say('');
          const plain = (s) => s.toLowerCase().replace(/[^a-z0-9]/g, '');
          const open = parts.filter((p) => !form.querySelector(`[data-field="${CSS.escape(nameOf(p))}"]`).hidden);
          for (const part of open) {
            const input = form.elements[nameOf(part)];
            input.list?.replaceChildren(...fields.map((f) => new Option(f, f)));
            const same = fields.filter((f) => plain(f) === plain(part.name));
            if (!fields.includes(input.value)) input.value = open.length === 1 && fields.length === 1 ? fields[0] : same.length === 1 ? same[0] : input.value;
            show(nameOf(part), !input.value || fields.includes(input.value) ? '' : 'The secret has no field with this name. Choose one of its fields.');
          }
        } catch (error) {
          if (wrap.isConnected && place() === asked) { forget(); say(why(error, false)); }
        } finally {
          test.disabled = false;
          wrap.scrollIntoView({ block: 'nearest' });
        }
      };
    }

    return {
      wrap(fields, parts, column) {
        if (!parts.length || api.isSample()) return fields;
        const typed = new Map(parts.map((p) => [p.typed, p]));
        const at = column && { column };
        return [
          ...fields.map((f) => typed.has(f.name) ? { ...f, showWhen: (v) => !from(v) && (!f.showWhen || f.showWhen(v)) } : f),
          { name: 'storeId', label: 'Secret store', type: 'select', flag: false, noPlaceholder: true, value: current?.storeId || '', options: options(), ...at,
            fold: 'Use a secret store', enhance: bindStore },
          ...placeFields(current).map((f) => ({ ...f, ...at, showWhen: from, ...(f.name === 'storePath' && { enhance: (wrap, form, say, show) => bindPath(wrap, form, say, show, parts) }) })),
          ...parts.map((p) => ({ name: nameOf(p), label: parts.length === 1 ? 'Field of the secret' : `Field for ${p.label}`, required: p.required !== false, list: [], ...at,
            value: current ? current.fields[p.name] || '' : p.required === false ? '' : p.name === 'credential' ? 'token' : p.name,
            showWhen: (v) => from(v) && (!p.showWhen || p.showWhen(v)) })),
        ];
      },
      read: (v, parts) => !from(v) ? undefined : { storeId: v.storeId, mount: v.storeMount, path: v.storePath,
        fields: Object.fromEntries(parts.filter((p) => v[nameOf(p)]).map((p) => [p.name, v[nameOf(p)]])) },
    };
  }

  /** The store form in the place of `form`, which stays as it is, with everything typed, until this is done. */
  function here(form, saved, left) {
    const title = form.closest('dialog')?.querySelector('#modal-title'), before = title?.textContent, about = form.closest('.editor')?.querySelector('.editor-description');
    const host = document.createElement('div');
    host.className = 'form-here';
    if (title) title.textContent = 'Add a secret store';
    form.hidden = true;
    if (about) about.hidden = true;
    form.after(host);
    const back = () => {
      host.remove();
      form.hidden = false;
      if (about) about.hidden = false;
      if (title) title.textContent = before;
    };
    storeForm(host, { labelledBy: title ? 'modal-title' : 'store-here', intro: !title && html`<h3 id="store-here">Add a secret store</h3>`, onCancel() { back(); left(); },
      onSaved(result) { back(); toast('Secret store added.', { tone: 'success' }); saved(result); } });
    host.querySelector('input').focus();
  }

  /** The parts of a connection's credential that a store can fill. All of them replace the one typed field. */
  const connectionParts = (adapter, typed = 'token') => (adapter?.storeFields || []).map((name) => ({ name, label: name, typed }));
  /** One quiet line where the credential of a profile is shown. */
  const place = (p) => p?.fromStore && html`<small class="break">Read from a secret store: ${p.fromStore.mount}/${p.fromStore.path}</small>`;

  V.stores = { choice, connectionParts, place };
})();
