// Review tool: how the walks use the page of a system, in one place.

/**
 * Presses an action of a place: the button that the page offers now, or the same one in the menu of the place.
 * The menu is found through its action, so a page with one place needs no `bindingId`.
 */
export async function placeAction(page, action, bindingId) {
  const button = `[data-action="${action}"]${bindingId ? `[data-binding="${bindingId}"]` : ''}`;
  await page.wait(`document.querySelector('#main ${button}')`, `the action ${action} on the page of the system`);
  if (!(await page.visible(`#main ${button}`))) {
    const menu = await page.eval(`document.querySelector('#main .connection-more ${button}')?.closest('.connection-more').id || ''`);
    if (!menu) throw new Error(`the action ${action} is neither visible nor in a menu`);
    await page.click(`#main [popovertarget="${menu}"]`);
  }
  await page.eval(`[...document.querySelectorAll('#main ${button}')].find((b) => b.getClientRects().length > 0).click()`);
}

/** Presses an action of the connection, under "How VERNIMP reaches it". */
export async function accessAction(page, selector) {
  if (!(await page.visible('#main [popovertarget="access-more"]'))) await page.eval(`document.querySelector('#system-access').open = true`);
  await page.click('#main [popovertarget="access-more"]');
  await page.click(`#access-more ${selector}`);
}

/** Waits until the table of places says in green that the right certificate is served. */
export const servedRight = (page, what, timeout = 120000) =>
  page.wait(`/Right certificate/.test(document.querySelector('[aria-labelledby=system-places] .is-green')?.textContent || '')`, what, timeout);

/** Presses an action in the menu of the agent ("Allow delivery…", "Remove the agent…"). `selector` narrows it further. */
export async function agentAction(page, action, selector = '') {
  const button = `#main [id^="agent-more"] [data-action="${action}"]${selector}`;
  await page.wait(`document.querySelector('${button}')`, `the action ${action} in the menu of the agent`);
  if (!(await page.visible('#main [popovertarget^="agent-more"]'))) await page.eval(`document.querySelector('${button}').closest('details').open = true`);
  await page.click('#main [popovertarget^="agent-more"]');
  await page.click(button);
}
