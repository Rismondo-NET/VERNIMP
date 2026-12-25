// Apply before styles load to avoid flashing the wrong theme on navigation.
(() => {
  const key = document.documentElement.dataset.publicDemo === 'true' ? 'vernimp-public-demo-theme' : 'vernimp-theme';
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
