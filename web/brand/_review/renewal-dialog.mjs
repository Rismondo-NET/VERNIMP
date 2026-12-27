/** Renew now is in the Edit automatic renewal dialog of the certificate page. Ends when its confirmation has replaced that dialog. */
export async function openReissue(page) {
  await page.click('#certificate-more [data-action=show-renewal]');
  await page.wait(`document.querySelector('#modal').open && document.querySelector('#modal-title')?.textContent === 'Edit automatic renewal'`, 'the renewal options');
  await page.clickText('Renew now', '#modal');
  await page.wait(`document.querySelector('#modal').open && document.querySelector('#modal-title') && document.querySelector('#modal-title').textContent !== 'Edit automatic renewal'`, 'the confirmation');
}
