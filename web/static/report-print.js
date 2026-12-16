// Print the audited response as displayed. A second request could change the
// evidence or the effective time range. Never offer a truncated report.
(() => {
  const button = document.getElementById('report-print');
  if (!button) return;
  if (!document.getElementById('report-end')) {
    button.parentElement.textContent = 'This report is incomplete. Reopen it from Reports before printing.';
    return;
  }
  if (typeof window.print !== 'function') return;
  button.addEventListener('click', () => window.print());
  button.disabled = false;
})();
