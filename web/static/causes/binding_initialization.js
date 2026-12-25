(() => {
  'use strict';
  // The first setup of one binding (today LDAPS on a domain controller): a read-only check on the host,
  // then a separate first setup that an administrator approves. These causes come from that check, from
  // the start, or from the job that carries it out. None of them says that anything is verified.
  //
  // Where a fact on the host has to change first, no Retry is offered (retry: false): asking again gets
  // the same answer. The next step names what to change and, where the page knows the binding
  // (ctx.setupHref), links to its check. A check is never started from here: the person starts it.
  const { register, releaseCommand } = window.Vernimp.causes;

  /** A next step that leads to the binding's check, when the page knows the binding. */
  // Inside the first-setup sheet (ctx.inSetup) the person already is at the check: its own Check again answers it.
  const check = (text, label = 'Check LDAPS setup') => (_c, ctx = {}) =>
    ctx.setupHref ? { text, want: 'link', href: ctx.setupHref, label }
      : ctx.inSetup ? { text } : { text: `${text} Open the place to check its LDAPS setup.` };
  const settled = (icon, short, text, label) => ({ icon, short, retry: false, step: check(text, label) });
  const info = (icon, short, text) => ({ icon, short, retry: false, step: () => ({ text }) });

  register({
    // What the check found on the host and why it allows no first setup.
    binding_ldaps_machine_store_unavailable: settled('alert', 'the agent could not read Local Computer Personal',
      'Nothing was decided. Check that the agent can read the Local Computer Personal store on the computer, then check again.'),
    binding_ldaps_ntds_key_missing: settled('key', 'the NTDS certificate has no private key link',
      'Check the link to the existing private key in NTDS Personal on the domain controller, then check LDAPS setup again.'),
    binding_ldaps_served_not_local: settled('devices', 'the served certificate is not in Local Computer Personal',
      'VERNIMP can adopt only a certificate the domain controller holds in Local Computer Personal. Find where the served certificate comes from on the computer and settle it there, then check again.'),
    binding_ldaps_served_key_unusable: settled('key', 'the served certificate has no usable private key',
      'Repair the private key of the served certificate in Local Computer Personal on the computer, or replace that certificate, then check again.'),
    binding_ldaps_served_not_eligible: settled('certificate', 'the served certificate cannot be adopted',
      'Replace the served certificate on the computer with one that names the domain controller exactly, allows server authentication and is valid now, then check again.'),
    binding_ldaps_candidates_present: settled('devices', 'Local Computer Personal holds certificates the domain controller could pick',
      'Remove from Local Computer Personal the certificates the domain controller could select on its own, or let it serve one of them and adopt that. Then check again.'),
    binding_ldaps_served_not_target: settled('swap', 'port 636 serves a certificate other than the chosen version',
      'Only what is served can be adopted. Check again with the version that port 636 serves; a newer version is delivered afterwards the normal way.'),
    binding_initialize_target_unusable: settled('key', 'VERNIMP’s own copy of the chosen version is missing or cannot be used',
      'If Local Computer Personal on the computer holds a copy that VERNIMP did not import, remove it. Then check again. A first activation imports the version itself.'),
    worker_initialize_consent_required: settled('approval', 'local consent for the first setup is missing',
      'Allow the LDAPS first setup in the VERNIMP agent on the domain controller, then check again. Retrying without consent gets the same answer.'),

    // What the agent reported while carrying out a first setup.
    binding_ldaps_initialize_pending: {
      icon: 'clock', short: 'an earlier first setup is unfinished on the computer', retry: false,
      step: () => ({ text: 'Do not start another first setup. Open the job of the earlier first setup and resume it there, or let the agent finish its own recovery. If that job has ended and NTDS Personal is empty, an administrator of the computer closes the record on the domain controller. The command checks NTDS Personal and port 636 again and changes nothing else.',
        commands: [releaseCommand('Close the record of the first setup', '-LdapsSetup')], want: 'link', href: '#jobs', label: 'Open jobs' }),
    },
    binding_ldaps_initialize_reverted: settled('undo', 'the agent undid the first setup',
      'The agent removed its own entry from NTDS Personal again, so LDAPS is as it was before. Check LDAPS setup again before starting another first setup.'),
    binding_ldaps_initialize_recovery_unproven: { icon: 'alert', short: 'the agent could not prove that its recovery finished', retryable: false,
      step: () => ({ text: 'Inspect NTDS Personal and port 636 on the computer before anything else. Do not retry and do not start another first setup until the computer shows one settled state.' }) },
    // The agent removed its own entry again, but the host does not show the state from before the setup. The
    // same first setup is never sent again (it would write to a place that is not shown as approved): the
    // person reads the host first. hostDetail 'unknown' means port 636 could not be read after the removal.
    binding_ldaps_initialize_return_unproven: { icon: 'alert', short: 'the agent removed its entry, but LDAPS does not read as before', retry: false, retryable: false,
      step: (c, ctx = {}) => {
        const text = c?.evidence?.hostDetail === 'unknown'
          ? 'The agent removed its own entry from NTDS Personal, but what port 636 serves could not be read afterwards. Nothing else was removed. Check port 636 on the domain controller, then check LDAPS setup again. Retrying the same first setup is not offered.'
          : 'The agent removed its own entry from NTDS Personal, but port 636 or NTDS Personal does not show the state from before the first setup: another certificate is served now, or the store holds entries of others. Nothing else was removed. Check what port 636 serves and what Local Computer Personal holds, then check LDAPS setup again. Retrying the same first setup is not offered.';
        return check(text)(c, ctx);
      } },
    binding_ldaps_initialize_write_failed: { icon: 'alert', short: 'the write to NTDS Personal did not finish', retryable: true,
      step: (_c, ctx = {}) => ({ want: ctx.retry ? 'retry' : '', text: 'Retry the job: it reads the place back first and writes again only if nothing is in place.' }) },
    binding_initialize_prestate_changed: settled('swap', 'the place changed since the check',
      'Nothing more was written. Check LDAPS setup again and review what it shows now.'),

    // The server's own refusals and outcomes.
    binding_initialize_kind_unsupported: info('refused', 'this kind of place has no first setup',
      'Deliver to this place the normal way.'),
    binding_initialize_agent_unsupported: { icon: 'refused', short: 'the agent on the computer does not support a first setup', retry: false,
      step: (_c, ctx = {}) => ({ text: 'Update the agent on the computer, then check LDAPS setup again. Nothing was sent to the computer.', want: 'link', href: ctx.hostHref || '#hosts', label: ctx.hostHref ? 'Open computer' : 'Open Agents' }) },
    binding_initialize_leaf_usage: { icon: 'certificate', short: 'the certificate does not allow server authentication', retry: false,
      step: (_c, ctx = {}) => ({ text: 'Issue a version whose certificate allows server authentication, then check LDAPS setup with it.', want: ctx.certificateHref ? 'link' : '', href: ctx.certificateHref, label: 'Open certificate' }) },
    binding_initialize_adopt_other_leaf: settled('swap', 'an adoption names another certificate than the served one',
      'An adoption pins exactly what port 636 serves. Check again with the served version; deliver the newer version after the adoption.'),
    binding_initialize_already_selected: info('note', 'the place already selects a certificate',
      'No first setup is needed. Deliver to this place the normal way; delivery replaces the selected certificate.'),
    binding_initialize_state_changed: settled('swap', 'the place no longer shows what was approved',
      'Nothing more was written. Check LDAPS setup again and approve what it shows now.'),
    binding_initialize_no_rollback: settled('undo', 'a first setup is not rolled back',
      'Check LDAPS setup to see what the place holds now. If the first setup did not take effect, the agent already removed its own entry.'),
    binding_initialize_not_confirmed: { ...settled('alert', 'the first setup could not be confirmed on the computer',
      'Check LDAPS setup to read the place again before anything else. Do not retry until it shows what is in place.'), retryable: false },
  });
})();
