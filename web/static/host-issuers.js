// Compare replacement routes using public profile settings. A host-reported
// issuer name is never an identity, and only the server can authorize a name.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { api, ui } = V;
  const { html, table, $, put } = ui;

  function adcsAllows(p, name) {
    return p.allowedNames?.includes(name) || (!name.startsWith('*.') &&
      p.allowedSuffixes?.some(suffix => name.endsWith('.' + suffix)));
  }

  function caAllows(p, name) {
    const within = constraint => {
      const domain = constraint.toLowerCase().replace(/^\./, '');
      return !constraint || name.endsWith('.' + domain) || (!constraint.startsWith('.') && name === domain);
    };
    const wildcard = name.startsWith('*.');
    const singleLabel = pattern => name.includes('.') && pattern === '*' + name.slice(name.indexOf('.'));
    return (!p.allowedNamePatterns?.length || p.allowedNamePatterns.some(pattern =>
      pattern.toLowerCase() === name || singleLabel(pattern.toLowerCase()))) &&
      (!p.permittedDNSDomains?.length || p.permittedDNSDomains.some(within)) &&
      !p.excludedDNSDomains?.some(domain => within(domain) || (wildcard && !domain.startsWith('.') &&
        domain.includes('.') && domain.toLowerCase().slice(domain.indexOf('.')) === name.slice(1)));
  }

  async function localCA(profile) {
    try {
      const ca = await api.call('issuingCa', { params: { id: profile.id } });
      if (ca.id === profile.id && ca.environment === profile.environment && ca.policy) return ca;
    } catch (error) {
      if (error.status === 401 || error.updateHold) throw error;
    }
  }

  async function assess(profile, names, dnsProfiles) {
    const { source, adcs } = profile;
    const none = 'Enter the client names in the form to check coverage.';
    const result = { profile };
    if (source === 'acme') {
      result.type = 'ACME';
      result.renewal = 'By default VERNIMP uses the CA window or the certificate lifetime. Every order needs valid proof.';
      if (profile.eabRejected) result.blocked = 'The CA rejected account registration. Review the CA settings.';
      const plan = V.views['certificate-new'].expectedPlan(names, dnsProfiles);
      // A tie or missing zone needs a human decision. CNAMEs and existing
      // authorizations can still make a request possible.
      const unresolved = plan.filter(r => !r.best || r.best.ambiguous);
      const providers = [...new Set(plan.map(r => r.best?.profile).filter(Boolean))];
      const higher = profile.environment !== 'production' && providers.some(p => p.environment === 'production');
      result.dns = unresolved.length || higher ? [] : providers.map(p => p.id);
      result.fit = !dnsProfiles.length ? 'Add a DNS provider or explicitly confirm existing CA validation for every renewal.'
        : !names.length ? none : unresolved.length
          ? 'Check DNS delegation or overlapping zones for ' + unresolved.map(r => r.name).join(', ') + '. Choose providers in the form.'
          : higher ? 'The closest zones include production DNS. Choose providers explicitly and review the environment.'
          : 'Closest DNS zones · ' + providers.map(p => p.name + ' (' + p.environment + ')').join(', ') + '. Check delegation in the form.';
    } else {
      let allows;
      if (source === 'adcs-agent') {
        result.type = 'Microsoft AD CS';
        result.renewal = 'The Windows agent submits each renewal to AD CS. Approval may be required.';
        if (adcs?.template) {
          result.type += ' · ' + adcs.template;
          result.renewal += adcs.renewalDays ? ' Template period · ' + adcs.renewalDays + ' days.' : ' Timing follows the certificate lifetime.';
          allows = name => adcsAllows(adcs, name);
        } else result.blocked = 'Check the AD CS template in Certificate authorities.';
      } else {
        result.type = 'VERNIMP CA';
        result.renewal = 'VERNIMP signs renewals under the CA policy. Timing follows the certificate lifetime unless overridden.';
        const ca = await localCA(profile);
        if (!ca) result.blocked = 'CA details unavailable. Reload to check activation.';
        else if (ca.status !== 'active') result.blocked = 'Activate this CA before using it.';
        else if (ca.notAfter && !(Date.parse(ca.notAfter) > ui.clock.now())) result.blocked = 'Check the CA expiry before using it.';
        else {
          result.policy = ca.policy;
          allows = name => caAllows(ca.policy, name);
        }
      }
      const outside = allows && names.filter(name => !allows(name));
      result.fit = !names.length ? none : !outside ? 'Check the name policy with the CA administrator.'
        : outside.length ? 'Outside the profile rules · ' + outside.join(', ') + '. Review the names before saving.'
          : 'The suggested names match the profile rules. The CA also checks the request.';
    }
    return result;
  }

  // Re-read the selected profile before saving. Keep the form editable, but
  // never silently substitute a different issuer, template or DNS provider.
  async function recheck(choice, input, values) {
    const { profile } = choice;
    const { caProfiles, dnsProfiles } = await V.views['certificate-new'].load();
    const current = caProfiles.find(p => p.id === profile.id);
    const identity = p => JSON.stringify([p.source, p.name, p.environment, p.adcs, p.directoryUrl, p.eabRejected]);
    if (values.caProfileId !== profile.id || !current || identity(profile) !== identity(current))
      throw new api.ApiError('The issuer changed. Cancel and compare issuers again.');
    const updated = await assess(current, values.names || [], dnsProfiles);
    if (updated.blocked || JSON.stringify(updated.policy) !== JSON.stringify(choice.policy))
      throw new api.ApiError('The CA or its policy changed. Cancel and compare issuers again.');
    if (current.source !== 'acme' || values.acmePreauthorizedOnly) return;
    const provider = (rows, id) => rows.find(p => p.id === id);
    const scope = p => p && JSON.stringify([p.name, p.environment, p.zones]);
    for (const id of values.dnsProfileIds || []) {
      const original = provider(input.dnsProfiles, id);
      if (!original || scope(original) !== scope(provider(dnsProfiles, id)))
        throw new api.ApiError('A DNS provider changed. Cancel and review DNS coverage again.');
    }
  }

  async function compare(step, input, names, { active, cancel, choose }) {
    const profiles = input.caProfiles.filter(p => p.id && ['acme', 'adcs-agent', 'vernimp'].includes(p.source));
    const choices = await Promise.all(profiles.map(p => assess(p, names, input.dnsProfiles)));
    if (!active()) return;
    put(step, html`<h3 tabindex="-1">Choose a replacement issuer</h3>
      <p class="break">Suggested names · ${names.join(', ') || 'None reported'}. Check every service and any omitted names.
        The issuer shown on the computer does not identify a configured profile.</p>
      ${choices.length ? table(['Issuer', 'Name and proof checks', 'Renewal', ''], choices.map((choice, i) => [
        html`<strong class="break">${choice.profile.name}</strong> · ${choice.profile.environment}<small class="break">${choice.type}</small>`,
        html`<span class="break">${choice.blocked || choice.fit}</span>`, choice.renewal,
        choice.blocked ? 'Unavailable' : html`<button type="button" id="adoption-issuer-${i}">Review<span class="visually-hidden"> ${choice.profile.name}</span>…</button>`,
      ]), 'Configured replacement issuers') : html`<p>No configured issuer is available for automatic renewal.</p>`}
      <p>Review <a href="#settings/ca">Certificate authorities</a> or go back to create a manual CSR. Leaving this page clears the checklist.</p>
      <button type="button" data-return>Back to open services</button>`);
    $('[data-return]', step).onclick = cancel;
    choices.forEach((choice, i) => {
      if (!choice.blocked) $('#adoption-issuer-' + i, step).onclick = () => {
        if (active()) choose(choice);
      };
    });
    $('h3', step).focus();
  }

  V.hostIssuers = { compare, recheck, adcsAllows };
})();
