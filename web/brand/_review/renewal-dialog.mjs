/** Reissue is in the Renewal options dialog of the certificate page. Ends when its confirmation has replaced that dialog. */
export async function openReissue(page) {
  await page.click('.facts [data-action=show-renewal]');
  await page.wait(`document.querySelector('#modal').open && document.querySelector('#modal-title')?.textContent === 'Renewal options'`, 'the renewal options');
  await page.clickText('Reissue…', '#modal');
  await page.wait(`document.querySelector('#modal').open && document.querySelector('#modal-title') && document.querySelector('#modal-title').textContent !== 'Renewal options'`, 'the reissue confirmation');
}
