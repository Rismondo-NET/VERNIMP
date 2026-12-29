export const ready = "document.querySelector('#main h1') && !document.querySelector('#alert-count').hidden";

export async function reload(page) {
  await page.eval('window.beforeReload = true');
  await page.cdp('Page.reload');
  await page.wait('!window.beforeReload && ' + ready, 'fresh sample document');
}

export async function press(page, selector) {
  await page.eval(`document.querySelector('${selector}').focus()`);
  await page.key('Enter', 13, '\r');
}

// The page may set the focus in the close handler of a dialog, after the browser has already moved it.
export async function escapeTo(page, selector) {
  await page.eval(`(() => {
    const dialog = document.activeElement.closest('dialog[open]');
    window.dialogClosed = !dialog;
    // The event of an earlier close may still arrive while the dialog is open again.
    dialog?.addEventListener('close', function closed() {
      if (dialog.open) return;
      dialog.removeEventListener('close', closed);
      window.dialogClosed = true;
    });
  })()`);
  await page.key('Escape', 27);
  await page.wait('window.dialogClosed', 'the dialog closes', 2500);
  await page.wait(`document.activeElement.matches('${selector}')`, 'focus returns to ' + selector, 2500);
}

// Observe the state as soon as the parser reaches the body, before the shell or deferred scripts.
export const observe = tab => tab.cdp('Page.addScriptToEvaluateOnNewDocument', { source: `
  const observer = new MutationObserver(() => {
    if (!document.body) return;
    window.initialNav = document.documentElement.dataset.nav;
    window.initialTheme = document.documentElement.dataset.theme;
    observer.disconnect();
  });
  observer.observe(document, { childList: true, subtree: true });
` });
