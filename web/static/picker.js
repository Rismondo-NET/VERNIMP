// A searchable choice for a long list: a button that shows the current choice and opens a list with a
// search field. A hidden select holds the value, so a form reads and redraws it like any other choice.
(() => {
  'use strict';
  const V = (window.Vernimp = window.Vernimp || {});
  const { html, put } = V.ui;

  const fold = (text) => text.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase();
  const chosen = (options, value) => options.find((o) => String(o.value) === String(value ?? ''));

  function markup(id, f, value, described) {
    const placeholder = f.placeholder || 'Choose…';
    const current = chosen(f.options, value);
    return html`<div class="picker" data-picker data-noun="${f.noun}">
      <select id="${id}" name="${f.name}" hidden>
        <option value="">${placeholder}</option>
        ${f.options.map((o) => html`<option value="${o.value}" data-group="${o.group}" ${o === current && html`selected`}>${o.label}</option>`)}
      </select>
      <button type="button" id="${id}-trigger" class="picker-trigger" popovertarget="${id}-menu" aria-haspopup="dialog" aria-expanded="false"
        aria-labelledby="${id}-label ${id}-chosen" aria-describedby="${described}">
        <span id="${id}-chosen" class="${current ? '' : 'muted'}">${current?.label || placeholder}</span>
        <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="m4 6 4 4 4-4" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>
      </button>
      <div id="${id}-menu" class="picker-menu" popover role="dialog" aria-labelledby="${id}-label">
        <div class="picker-search">
          <input id="${id}-search" type="text" role="combobox" aria-label="${f.search}" placeholder="${f.search}" aria-autocomplete="list"
            aria-expanded="true" aria-controls="${id}-options" autocomplete="off" autocapitalize="off" spellcheck="false" />
        </div>
        <div id="${id}-options" class="picker-options" role="listbox" aria-labelledby="${id}-label"></div>
        <p class="picker-count" role="status"></p>
      </div>
    </div>`;
  }

  function bind(picker) {
    const select = picker.querySelector('select');
    const trigger = picker.querySelector('.picker-trigger');
    const menu = picker.querySelector('.picker-menu');
    const search = menu.querySelector('input');
    const list = menu.querySelector('.picker-options');
    const count = menu.querySelector('.picker-count');
    const { noun } = picker.dataset;
    const entries = [...select.options].filter((o) => o.value)
      .map((o) => ({ value: o.value, label: o.textContent, group: o.dataset.group, words: fold(`${o.textContent} ${o.value}`) }));
    let matches = [];
    let active = -1;

    function activate(index) {
      active = index;
      list.querySelector('.is-active')?.classList.remove('is-active');
      const option = list.querySelectorAll('[role=option]')[index];
      if (!option) return search.removeAttribute('aria-activedescendant');
      option.classList.add('is-active');
      search.setAttribute('aria-activedescendant', option.id);
      option.scrollIntoView({ block: 'nearest' });
    }

    function draw() {
      const terms = fold(search.value).split(/\s+/).filter(Boolean);
      matches = entries.filter((entry) => terms.every((term) => entry.words.includes(term)));
      const option = (entry) => html`<div id="${list.id}-${matches.indexOf(entry)}" class="picker-option" role="option" aria-selected="${String(entry.value === select.value)}">
        <span>${entry.label}</span>${entry.value === select.value && html`<span aria-hidden="true">✓</span>`}</div>`;
      const groups = [...new Set(matches.map((entry) => entry.group))];
      put(list, !matches.length ? html`<p class="picker-empty">No ${noun} matches this search.</p>`
        : terms.length || groups.length < 2 ? html`${matches.map(option)}`
          : html`${groups.map((group, i) => html`<div role="group" aria-labelledby="${list.id}-group-${i}">
              <p class="picker-group" id="${list.id}-group-${i}">${group}</p>${matches.filter((entry) => entry.group === group).map(option)}</div>`)}`);
      count.textContent = `${matches.length} ${noun}${matches.length === 1 ? '' : 's'}`;
      list.scrollTop = 0;
      activate(terms.length ? (matches.length ? 0 : -1) : matches.findIndex((entry) => entry.value === select.value));
    }

    function choose(entry) {
      if (!entry) return;
      menu.hidePopover();
      trigger.focus();
      if (entry.value === select.value) return;
      select.value = entry.value;
      select.dispatchEvent(new Event('input', { bubbles: true }));
      select.dispatchEvent(new Event('change', { bubbles: true }));
    }

    // The button follows the select, whoever changed it.
    select.addEventListener('change', () => {
      const label = trigger.querySelector('span');
      label.textContent = select.selectedOptions[0]?.textContent;
      label.classList.toggle('muted', !select.value);
    });
    menu.addEventListener('beforetoggle', (event) => {
      if (event.newState !== 'open') return;
      // Closing returns the focus to where it was. Not every browser focuses a button that is clicked.
      trigger.focus({ preventScroll: true });
      const at = trigger.getBoundingClientRect();
      const gap = 8;
      const below = innerHeight - at.bottom - 2 * gap;
      const above = at.top - 2 * gap;
      const down = below >= 320 || below >= above;
      menu.style.width = `${at.width}px`;
      menu.style.left = `${at.left}px`;
      menu.style.top = down ? `${at.bottom + gap}px` : 'auto';
      menu.style.bottom = down ? 'auto' : `${innerHeight - at.top + gap}px`;
      menu.style.maxHeight = `${Math.min(440, down ? below : above)}px`;
      search.value = '';
    });
    menu.addEventListener('toggle', (event) => {
      const open = event.newState === 'open';
      trigger.setAttribute('aria-expanded', String(open));
      if (!open) return;
      draw();
      search.focus({ preventScroll: true });
    });
    picker.addEventListener('focusout', (event) => {
      // Moving between the button and its list does not leave the field, so the form does not judge it yet.
      if (picker.contains(event.relatedTarget)) event.stopPropagation();
      if (menu.contains(event.target) && event.relatedTarget && !menu.contains(event.relatedTarget)) menu.hidePopover();
    });
    // What is typed here is a search. It is not a change of the form.
    for (const type of ['input', 'change']) menu.addEventListener(type, (event) => event.stopPropagation());
    search.addEventListener('input', draw);
    search.addEventListener('keydown', (event) => {
      if (event.isComposing) return;
      if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
        event.preventDefault();
        const step = event.key === 'ArrowDown' ? 1 : -1;
        if (matches.length) activate(active < 0 ? (step > 0 ? 0 : matches.length - 1) : (active + step + matches.length) % matches.length);
      } else if (event.key === 'Enter') {
        event.preventDefault();
        choose(matches[active]);
      }
    });
    trigger.addEventListener('keydown', (event) => {
      if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return;
      event.preventDefault();
      menu.showPopover();
    });
    list.addEventListener('pointerdown', (event) => event.preventDefault());
    list.addEventListener('click', (event) => {
      const option = event.target.closest('[role=option]');
      if (option) choose(matches[[...list.querySelectorAll('[role=option]')].indexOf(option)]);
    });
  }

  /** The element that takes the focus for a form control: the button for a picker, the control itself otherwise. */
  const focusable = (control) => control?.closest('[data-picker]')?.querySelector('.picker-trigger') || control;

  V.picker = { markup, bind, focusable };
})();
