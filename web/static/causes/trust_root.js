(() => {
  'use strict';
  const V = window.Vernimp;
  const { register, plain } = V.causes;
  const hostHref = (c) => (c.evidence?.hostId ? `#hosts/${c.evidence.hostId}` : '#agents');
  const host = (icon, short, text) => plain(icon, short, text, hostHref, 'Open computer');

  register({
    trusted_root_failed: {
      icon: 'certificate', short: 'a trusted root was not changed on a computer', headline: (c) => c.summary,
      step: (c) => ({ text: 'Choose Trust on computers at the CA. It says for each computer what to correct. Then repeat the change there.', want: 'link',
        href: '#settings/ca' + (c.evidence?.caProfileId ? '?profile=' + encodeURIComponent(c.evidence.caProfileId) : ''), label: 'Open CA' }),
    },
    trust_permission_off: {
      icon: 'lock', short: 'the computer does not allow changes to its trusted roots',
      step: () => ({ text: 'An administrator of the computer can allow it there.', commands: [{ title: 'Allow it on the computer', text: V.rootTrust.ALLOW }] }),
    },
    trust_unsupported: host('certificate', 'trusted roots cannot be changed on this Linux system', 'Add the root with the tools of this system.'),
    trust_record_unclear: host('alert', 'the record of the added roots is damaged', 'Follow “Repair the record of trusted roots” in the runbook.'),
    trust_agent_update: host('clock', 'the agent is too old to change trusted roots', 'Update the agent on this computer.'),
    trust_agent_address: host('refused', 'the address of the computer is in no allowed network', 'Correct the address or the allowed networks on the page of the computer.'),
    trust_not_reported: host('clock', 'the agent has not reported yet', 'Check that the agent runs and reaches the agent address.'),
    trust_no_answer: host('unreachable', 'the computer did not answer for 7 days', 'Check that the computer is on and that its agent runs. Then repeat the change.'),
    trust_root_expired: plain('expired', 'the root certificate is not valid now', 'Choose the current root of the CA.'),
    trust_cas_changed: plain('certificate', 'the CAs under the root changed after the confirmation', 'Repeat the change. The confirmation then names the CAs of now.'),
    trust_blocked: host('pause', 'all changes are stopped on the computer', 'An administrator of the computer can allow changes there again.'),
    trust_root_invalid: plain('refused', 'the agent refused the root certificate', 'Compare its SHA-256 with the root of the CA. Then repeat the change.'),
    trust_root_distrusted: host('refused', 'the computer lists the root as untrusted', 'Find out who blocked it. VERNIMP does not change that list.'),
    trust_root_not_used: host('alert', 'the computer did not use the new root', 'Look in the log of the agent on this computer. Then repeat the change.'),
    trust_root_unfinished: host('clock', 'a change of the trusted roots is not finished', 'Check that the agent runs. If it does and this stays, look in its log. Then repeat the change.'),
    trust_root_write_failed: host('alert', 'the agent could not change the trusted roots', 'Look in the log of the agent on this computer. Then repeat the change.'),
  });
})();
