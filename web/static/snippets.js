// Text an adapter offers for the target: a role, an account, a command. It is only shown and copied.
(() => {
  'use strict';
  const V = (window.Vernimp = window.Vernimp || {});
  const { html, put, button, toast } = V.ui;

  // A name outside these characters could change the meaning of the text it is put into.
  const plain = /^[a-z0-9.-]+$/;

  /** The text with the names typed so far, or null while one is missing. */
  function fill(text, params) {
    let missing = false;
    const out = text.replace(/\{([a-z_]+)\}/g, (_, name) => {
      if (!plain.test(params[name] || '')) missing = true;
      return params[name];
    });
    return missing ? null : out;
  }

  /** key: the details of one place, so that a page drawn again keeps them open. */
  const markup = (snippets, key = '') => snippets.map((s) => html`<details class="snippet" ${key && html`data-detail="snippet ${key}"`}><summary>${s.title}</summary>
    ${s.hint && html`<p class="hint">${s.hint}</p>`}
    <div class="host-command"><pre class="update-command">${s.text}</pre>${button(html`Copy<span class="visually-hidden"> ${s.title}</span>`, { action: 'copy-snippet' })}</div></details>`);

  V.actions.register('copy-snippet', async (el) => {
    try {
      await navigator.clipboard.writeText(el.closest('.host-command').querySelector('pre').textContent);
      toast('Copied.');
    } catch { toast('Could not copy. Select the text and copy it.'); }
  });

  V.actions.register('copy-value', async (el) => {
    try {
      await navigator.clipboard.writeText(el.dataset.value);
      toast('Copied.');
    } catch { toast('Could not copy. Select the text and copy it.'); }
  });

  /** Shows below a form field what the target must allow for the place typed in the form. */
  function follow(wrap, form, snippets) {
    const panel = document.createElement('div');
    panel.className = 'field';
    wrap.after(panel);
    let shown;
    const draw = () => {
      const values = Object.fromEntries([...new FormData(form)].map(([name, value]) => [name.replace(/^param\./, ''), String(value).trim()]));
      const ready = snippets.filter((s) => Object.entries(s.when || {}).every(([name, value]) => values[name] === value))
        .map((s) => ({ ...s, text: fill(s.text, values) })).filter((s) => s.text !== null);
      const next = JSON.stringify(ready);
      if (next === shown) return;
      shown = next;
      const open = !!panel.querySelector('details[open]');
      put(panel, ready.length ? html`${markup(ready)}` : html`<p class="hint">Fill in the fields above to see the access VERNIMP needs there.</p>`);
      if (open) for (const details of panel.querySelectorAll('details')) details.open = true;
    };
    form.addEventListener('input', draw);
    form.addEventListener('change', draw);
    draw();
  }

  /** Offers the places the target lists. Choosing one fills in the fields, which can always be typed. */
  function choose(wrap, form, { noun, kind, load, saved }) {
    const id = `${form.id}-listed`;
    const fields = () => [...form.querySelectorAll('[name^="param."]')];
    const panel = document.createElement('div');
    panel.className = 'field';
    wrap.before(panel);
    const show = ({ places, notice }) => {
      const free = places.filter((p) => !p.cause);
      const taken = places.filter((p) => p.cause);
      put(panel, html`${free.length > 0 && html`<label for="${id}-trigger" id="${id}-label">Found in this system</label>
          ${V.picker.markup(id, { name: 'listedPlace', noun, search: 'Search by name', placeholder: `Choose a ${noun}…`,
            options: free.map((p) => ({ value: p.binding, label: p.name })) }, '', `${id}-hint`)}`}
        <p class="hint" id="${id}-hint" role="status">${notice?.summary || (free.length ? 'Your choice fills in the fields below.' : `No ${noun} is available here. Fill in the fields below.`)}</p>
        ${taken.length > 0 && html`<details><summary>${taken.length} not offered</summary>
          <ul class="plain">${taken.map((p) => html`<li class="break">${p.cause.summary}</li>`)}</ul></details>`}`);
      const picker = panel.querySelector('[data-picker]');
      if (picker) {
        V.picker.bind(picker);
        const select = picker.querySelector('select');
        select.onchange = () => {
          const params = new URLSearchParams(select.value.split('?', 2)[1]);
          for (const field of fields()) if (params.has(field.name.slice(6))) {
            field.value = params.get(field.name.slice(6));
            for (const type of ['input', 'change']) field.dispatchEvent(new Event(type, { bubbles: true }));
          }
        };
      }
    };
    if (saved.list) return show(saved.list);
    put(panel, html`<button type="button">Find a ${noun}…</button><p class="hint" role="status">VERNIMP reads the names from the system. You can also type them below.</p>`);
    const start = panel.querySelector('button');
    const status = panel.querySelector('[role=status]');
    start.onclick = async () => {
      start.disabled = true;
      status.textContent = 'Reading the list…';
      try {
        const { inventory } = await load();
        const places = (inventory.places || []).filter((p) => p.binding.split('?', 1)[0] === kind);
        if (places.length) saved.list = { places, notice: inventory.notice };
        if (!panel.isConnected) return;
        if (saved.list) show(saved.list);
        else {
          start.disabled = false;
          status.textContent = inventory.notice?.summary || `No ${noun} was found. Fill in the fields below.`;
        }
        (panel.querySelector('.picker-trigger') || fields()[0])?.focus();
      } catch (error) {
        if (!panel.isConnected) return;
        start.disabled = false;
        status.textContent = error.cause?.summary || V.forms.explain(error, { write: false });
        start.focus();
      }
    };
  }

  V.snippets = { fill, markup, follow, choose };
})();
