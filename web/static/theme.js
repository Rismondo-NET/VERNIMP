// This script runs before the deferred console scripts. Wait for all of them, even on a slow link.
(() => {
  const first = document.currentScript;
  let failed = false;
  function check(event) {
    // The console uses plain file names and deferred scripts in the head. Ignore injected scripts.
    const scripts = [...document.head.querySelectorAll('script[src]')].filter((script) =>
      script === first || (script.defer && !script.async && /^[\w-]+\.js$/.test(script.getAttribute('src'))));
    if (scripts.includes(event.target) || (event instanceof ErrorEvent && scripts.some((script) => script.src === event.filename))) failed = true;
  }
  function showError() {
    const panel = document.getElementById('load-error');
    if (!panel?.hidden) return; // The history and compliance pages also use this file.
    panel.hidden = false;
    panel.querySelector('button').addEventListener('click', () => location.reload());
  }
  window.addEventListener('error', check, true);
  document.addEventListener('DOMContentLoaded', () => {
    window.removeEventListener('error', check, true);
    if (failed) showError();
  });
  // This event reaches the window after the console's document listener has run.
  window.addEventListener('DOMContentLoaded', () => {
    if (!window.Vernimp?.app?.started) showError();
  });
})();

// Apply before styles load to avoid flashing the wrong theme on navigation.
(() => {
  const key = 'vernimp-theme';
  const system = window.matchMedia('(prefers-color-scheme: dark)');
  const valid = (value) => ['light', 'dark', 'system'].includes(value);
  const options = () => document.querySelectorAll('[data-theme-option]');
  let preference;
  try {
    preference = localStorage.getItem(key);
  } catch {
    /* Storage may be restricted. */
  }
  if (!valid(preference)) preference = 'system';
  function apply() {
    const theme = preference === 'system' ? (system.matches ? 'dark' : 'light') : preference;
    document.documentElement.dataset.theme = theme;
    options().forEach((input) => {
      input.checked = input.value === preference;
    });
  }
  apply();
  document.addEventListener('DOMContentLoaded', () => {
    apply();
    options().forEach((input) => {
      input.addEventListener('change', () => {
        if (!input.checked || !valid(input.value)) return;
        preference = input.value;
        try {
          localStorage.setItem(key, preference);
        } catch {
          /* Keep the choice for this page. */
        }
        apply();
      });
    });
  });
  system.addEventListener('change', () => {
    if (preference === 'system') apply();
  });
  window.addEventListener('storage', (event) => {
    if (event.key === key || event.key === null) {
      preference = valid(event.newValue) ? event.newValue : 'system';
      apply();
    }
  });
})();

// An explicit choice wins over the narrow desktop default. The phone has its own menu.
(() => {
  const key = 'vernimp-nav';
  const compact = window.matchMedia('(max-width: 900px)');
  let choice;
  try {
    choice = localStorage.getItem(key);
  } catch {
    /* Use the viewport default. */
  }
  function apply() {
    const rail = choice === 'rail' || (choice !== 'expanded' && compact.matches);
    document.documentElement.dataset.nav = rail ? 'rail' : 'expanded';
    const button = document.getElementById('nav-collapse');
    if (!button) return;
    button.setAttribute('aria-expanded', String(!rail));
    button.setAttribute('aria-label', rail ? 'Expand menu' : 'Collapse menu');
    button.querySelector('span').textContent = rail ? 'Expand' : 'Collapse menu';
    if (button === document.activeElement) button.scrollIntoView({ block: 'nearest' });
  }
  apply();
  document.addEventListener('DOMContentLoaded', () => {
    apply();
    document.getElementById('nav-collapse')?.addEventListener('click', () => {
      choice = document.documentElement.dataset.nav === 'rail' ? 'expanded' : 'rail';
      apply();
      try {
        localStorage.setItem(key, choice);
      } catch {
        /* Keep the choice for this page. */
      }
    });
  });
  compact.addEventListener('change', apply);
  window.addEventListener('storage', (event) => {
    if (event.key === key || event.key === null) {
      choice = event.newValue;
      apply();
    }
  });
})();
