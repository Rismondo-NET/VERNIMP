/**
 * Whether everything in a dialog form taller than the dialog can still be reached: Tab from `from` through to the
 * submit button with each stop scrolled into view, and the lowest field by scrolling alone. Returns what was missed.
 */
export async function missedFields(page, form, from) {
  const look = (step) => page.eval(`(() => {
    const form = document.querySelector('#${form}'), fields = form.querySelector('.editor-fields');
    ${step}
    const area = fields.getBoundingClientRect(), at = document.activeElement;
    const within = (e) => { const r = e.getBoundingClientRect(); return r.height > 0 && r.bottom > area.top && r.top < area.bottom
      && (r.height > area.height || (r.top >= area.top - 1 && r.bottom <= area.bottom + 1)); };
    const all = [...fields.querySelectorAll('input, select, textarea, summary, button')].filter((e) => e.checkVisibility());
    // The browser brings the line with the caret into view, not always the whole text area.
    const line = (e) => { const r = e.getBoundingClientRect(), c = getComputedStyle(e);
      return e.matches('textarea') && r.top >= area.top - 1 && r.top + parseFloat(c.paddingTop) + parseFloat(c.lineHeight) <= area.bottom + 1; };
    // On a narrow screen the columns are stacked, so the last field in the document need not be the lowest one.
    const last = all.at(-1), lowest = all.reduce((a, b) => b.getBoundingClientRect().bottom > a.getBoundingClientRect().bottom ? b : a);
    return { name: at.id || at.textContent.trim().slice(0, 40), done: at.id === '${form}-submit', seen: !fields.contains(at) || within(at) || line(at),
      isLast: at === last, last: last.id, lowest: lowest.id, lowestSeen: lowest.getBoundingClientRect().bottom <= area.bottom + 1 };
  })()`);
  const missed = [];
  let lastFocused = false;
  let now = await look(`document.querySelector('${from}').focus();`);
  for (let i = 0; i < 25 && !now.done; i++) {
    if (!now.seen) missed.push(`${now.name}: not in view with the focus`);
    lastFocused ||= now.isLast;
    await page.key('Tab', 9);
    now = await look('');
  }
  if (!now.done) missed.push('the submit button: not reached with Tab');
  if (!lastFocused) missed.push(`${now.last}: not reached with Tab`);
  now = await look('fields.scrollTo(0, 0); fields.scrollTo(0, fields.scrollHeight);');
  if (!now.lowestSeen) missed.push(`${now.lowest}: still below the edge after scrolling`);
  return missed;
}
