// Settings, "Trust this server": the internal CA that signs this console's own certificate, its
// fingerprint, the certificate to download, and how to trust it. The fingerprint is the one thing a
// person can check against a channel other than this page: the installer's status command prints the
// same value on the server, in the same form.
(() => {
  'use strict';
  const V = (window.Vernimp = window.Vernimp || {});
  const { html, panel, title, empty } = V.ui;
  const { api } = V;
  const views = (V.views = V.views || {});

  /** Lower-case hex SHA-256 as `openssl x509 -fingerprint` prints it: upper case, pairs, colons. */
  const terminalForm = (hex) => (String(hex).toUpperCase().match(/.{1,2}/g) || []).join(':');

  const STATUS = 'sudo /opt/vernimp/current/vernimp-installer status';
  /** What the first-start screen and this page share: the value, and where to read it on the server. */
  const fingerprintLine = (value) =>
    html`<p class="ca-fingerprint-line"><strong>Fingerprint of this server’s CA (SHA-256).</strong> <code class="break">${terminalForm(value).split(':').map((byte, i) => html`${i ? ':' : ''}<wbr>${byte}`)}</code></p>
      <p class="ca-fingerprint-form">Before you trust the CA, run <code class="break">${STATUS}</code> on the server and compare this value with its line <strong>CA fingerprint</strong>.</p>`;

  const command = (text, name) => html`<div class="host-command"><pre class="update-command">${text}</pre>
    <button type="button" data-action="copy-snippet">Copy<span class="visually-hidden"> ${name}</span></button></div>`;

  /** How to trust this server's CA, with the system of this browser open. */
  function steps() {
    const agent = navigator.userAgent;
    const here = /Firefox\//.test(agent) ? 'firefox' : /Windows/.test(agent) ? 'windows' : /Mac OS X/.test(agent) ? 'macos' : /Linux/.test(agent) ? 'linux' : '';
    const file = 'vernimp-internal-ca.pem';
    const system = (id, name, steps) => html`<details name="trust-steps" id="trust-steps-${id}" ${id === here && html`open`}>
      <summary>${name}</summary><ol>${steps.map((step) => html`<li>${step}</li>`)}</ol></details>`;
    return html`<div class="trust-steps">
      ${system('windows', 'Windows with Edge or Chrome', [
        html`Open PowerShell as administrator in the folder of the file and run:${command(`Import-Certificate -FilePath .\\${file} -CertStoreLocation Cert:\\LocalMachine\\Root`, 'the Windows command')}`,
        'Close every browser window and open this address again.',
      ])}
      ${system('macos', 'macOS with Safari or Chrome', [
        'Open Keychain Access and drag the file into the System keychain.',
        'Open the certificate there, expand Trust, and choose Always Trust.',
        'Close the browser and open this address again.',
      ])}
      ${system('linux', 'Linux with Chrome or Chromium', [
        html`Install the certutil tool, in the package <code>libnss3-tools</code> or <code>nss-tools</code>.`,
        html`In the folder of the file run:${command(`certutil -d sql:$HOME/.pki/nssdb -A -t C,, -n VERNIMP -i ${file}`, 'the Linux command')}`,
        'Close the browser and open this address again.',
      ])}
      ${system('firefox', 'Firefox on any system', [
        'Open Settings, Privacy & Security, Certificates, View Certificates, Authorities.',
        'Choose Import, select the file, and tick “Trust this CA to identify websites”.',
        'Open this address again. Firefox keeps its own list, so do this even when the system already trusts the CA.',
      ])}
    </div>`;
  }

  views['settings-trust'] = {
    section: 'settings',
    title: 'Trust this server',
    async load() {
      return { health: await api.call('health') };
    },
    render({ health }) {
      const value = health.internalCaFingerprint || '';
      const sample = api.isSample();
      return html`${V.settingsTitle('trust', 'How a browser or a worker learns to trust this server.')}
        ${V.ui.may('manage') && !sample && V.ui.settingOpen('address') && html`<p>For browsers and MCP clients, you can <a href="#settings/address">use a certificate from a trusted issuer</a> for the console’s DNS name. Workers keep using the internal CA.</p>`}
        ${panel(
          'The CA of this server',
          value
            ? html`<p>This CA signs worker certificates and the default console certificate. Clients need to trust it when the console presents that default certificate.</p>
                <div id="ca-fingerprint">${fingerprintLine(value)}</div>
                <p class="notice" id="ca-compare"><strong>Compare before you trust.</strong> Read the value on the server yourself, or have the person who looks after the server read it to you. A fingerprint taken from the page that offers the certificate proves nothing.</p>
                <div class="actions">
                  ${sample
                    ? html`<span class="muted" id="ca-download-note">Sample data: there is no certificate to download.</span>`
                    : html`<a class="button primary" id="ca-download" href="/api/v1/internal-ca" download="vernimp-internal-ca.pem">Download the certificate</a>`}
                </div>
                <p class="muted">The download is the public certificate only. The key of the CA never leaves the server.</p>`
            : empty('This server has no internal CA yet', html`The fingerprint appears here once the server has been set up. Until then there is nothing to trust and nothing to download.`),
          { id: 'ca-heading' },
        )}
        ${value && panel(
          'Trust it on this computer',
          html`<p class="muted">Do this only after the fingerprint above matches the one on the server.</p>
            ${steps()}`,
          { id: 'trust-heading' },
        )}`;
    },
  };

  V.trust = { fingerprintLine, terminalForm, command, steps };
  void title;
})();
