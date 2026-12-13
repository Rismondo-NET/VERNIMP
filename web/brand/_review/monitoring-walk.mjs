export async function monitoringWalk({ page, check, hash, OVERFLOW, CONTRAST }) {
  await hash(page, 'settings/monitoring');
  await page.click('[data-action=new-metrics-token]');
  await page.click('#metrics-token-form-submit');
  await page.wait(`Boolean(document.querySelector('#metrics-token-value')?.value)`, 'one-time metrics token dialog');
  check('monitoring: keyboard focus starts on Copy token', await page.eval(`document.activeElement?.id === 'metrics-token-copy'`));
  const focusOrder = [];
  for (let i = 0; i < 4; i++) {
    await page.key('Tab', 9);
    focusOrder.push(await page.eval(`document.activeElement?.id`));
  }
  check('monitoring: Tab reaches the close action and the token field',
    focusOrder.includes('metrics-token-done') && focusOrder.includes('metrics-token-value'));
  check('monitoring: the token has a persistent label and is read-only', await page.eval(`(() => {
    const value = document.querySelector('#metrics-token-value');
    return value.readOnly && value.labels[0]?.textContent === 'Bearer token';
  })()`));
  await page.size(390, 844);
  for (const scheme of ['light', 'dark']) {
    await page.scheme(scheme);
    const { scroll } = await page.eval(OVERFLOW);
    const dialogFits = await page.eval(`(() => {
      const dialog = document.querySelector('#modal');
      return dialog.scrollWidth <= dialog.clientWidth;
    })()`);
    check(`monitoring: 390px token dialog and page fit in ${scheme}`, dialogFits && scroll <= 0);
    const contrast = await page.eval(CONTRAST);
    check(`monitoring: text contrasts in ${scheme}`, contrast.bad.length === 0, contrast.bad.join('; '));
  }
  await page.size(1280, 900);
  const usable = await page.eval(`(async () => {
    const value = document.querySelector('#metrics-token-value');
    const token = value?.value;
    await Vernimp.app.reload();
    if (!token || !value?.closest('dialog')?.open || value.value !== token) return false;
    const response = await fetch('/metrics', { headers: { Authorization: 'Bearer ' + token } });
    return response.ok && (await response.text()).includes('vernimp_build_info');
  })()`);
  check('monitoring: the one-time token stays visible and usable after refreshing settings', usable);
  await page.click('#metrics-token-done');
  await page.wait(`!document.querySelector('#metrics-token-value') &&
    document.querySelector('[data-action=new-metrics-token]')?.textContent.includes('Rotate token')`,
  'the token cleared and Monitoring settings refreshed');
  await page.eval(`Vernimp.api.call('revokeMetricsToken')`);
}
