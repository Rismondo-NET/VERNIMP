// Settings, "Trust this server": the internal CA that signs this console's own certificate, its
// fingerprint, the certificate to download, and how to trust it. The fingerprint is the one thing a
// person can check against a channel other than this page, so it is shown the way `vernimpd init`
// prints it as well as in blocks.
(() => {
  'use strict';
  const V = (window.Vernimp = window.Vernimp || {});
  const { html, panel, title, empty, fingerprint } = V.ui;
  const { api } = V;
  const views = (V.views = V.views || {});

  /** Lower-case hex SHA-256 as `openssl x509 -fingerprint` prints it: upper case, pairs, colons. */
  const terminalForm = (hex) => (String(hex).toUpperCase().match(/.{1,2}/g) || []).join(':');

  /** The line the first-start screen and this page share. */
  const fingerprintLine = (value) =>
    html`<p class="ca-fingerprint-line"><strong>Fingerprint of this server’s CA (SHA-256).</strong> ${fingerprint(value)}</p>
      <p class="ca-fingerprint-form">As <code>vernimpd init</code> prints it: <code class="break">${terminalForm(value)}</code></p>`;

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
                <p class="notice" id="ca-compare"><strong>Compare before you trust.</strong> Compare this fingerprint with the one <code>vernimpd init</code> printed on the terminal of the server, through another channel than this page: read it from that terminal, or have the person who installed the server read it to you. A fingerprint taken from the page that offers the certificate proves nothing.</p>
                <div class="actions">
                  ${sample
                    ? html`<span class="muted" id="ca-download-note">Sample data: there is no certificate to download.</span>`
                    : html`<a class="button primary" id="ca-download" href="/api/v1/internal-ca" download="vernimp-internal-ca.pem">Download the certificate</a>`}
                </div>
                <p class="muted">The download is the public certificate only. The key of the CA never leaves the server.</p>`
            : empty('This server has no internal CA yet', html`The fingerprint appears here once <code>vernimpd init</code> has run on the server. Until then there is nothing to trust and nothing to download.`),
          { id: 'ca-heading' },
        )}
        ${value && panel(
          'Trust it on this computer',
          html`<p class="muted">Do this only after the fingerprint above matches the one on the terminal.</p>
            <div class="trust-steps">
              <section aria-labelledby="trust-windows">
                <h3 id="trust-windows">Windows (Edge, Chrome)</h3>
                <ol>
                  <li>Save the file. In an administrator PowerShell run <code class="break">Import-Certificate -FilePath .\\vernimp-internal-ca.pem -CertStoreLocation Cert:\\LocalMachine\\Root</code>.</li>
                  <li>Or double-click the file, choose Install Certificate, Local Machine, and place it in Trusted Root Certification Authorities.</li>
                  <li>Close the browser completely and open this address again.</li>
                </ol>
              </section>
              <section aria-labelledby="trust-macos">
                <h3 id="trust-macos">macOS (Safari, Chrome)</h3>
                <ol>
                  <li>Open Keychain Access and drag the file into the System keychain.</li>
                  <li>Open the certificate, expand Trust and choose Always Trust for “When using this certificate”.</li>
                  <li>Close the browser and open this address again.</li>
                </ol>
              </section>
              <section aria-labelledby="trust-firefox">
                <h3 id="trust-firefox">Firefox</h3>
                <ol>
                  <li>Open Settings, Privacy &amp; Security, Certificates, View Certificates, Authorities.</li>
                  <li>Choose Import, pick the file, and tick “Trust this CA to identify websites”.</li>
                  <li>Firefox keeps its own list, so do this in Firefox even when the system already trusts the CA.</li>
                </ol>
              </section>
            </div>`,
          { id: 'trust-heading' },
        )}`;
    },
  };

  V.trust = { fingerprintLine, terminalForm };
  void title;
})();
