(() => {
  'use strict';
  const { register, plain } = window.Vernimp.causes;
  const to = (view, key) => (c) => `#${view}${c.evidence?.[key] ? '/' + encodeURIComponent(c.evidence[key]) : ''}`;
  const once = (...entry) => ({ ...plain(...entry), retry: false });

  register({
    setup_not_allowed: once('approval', 'the person who started this may no longer do it', 'Ask a global administrator to open this page and continue.'),
    setup_object_removed: once('alert', 'something this setup uses was removed', 'It is not made again. Start again if you still want it.'),
    setup_place_taken: once('swap', 'VERNIMP already delivers a certificate here', 'Change that certificate instead, or leave this place out.', to('consumers', 'consumerId'), 'Open it'),
    setup_place_differs: once('swap', 'this place has other settings in VERNIMP', 'Change it there, or plan it as it is.',
      (c) => to('consumers', 'consumerId')(c) + (c.evidence?.bindingId ? '/bindings/' + encodeURIComponent(c.evidence.bindingId) : ''), 'Open this place'),
    setup_already_open: once('swap', 'another setup is securing this place', 'Go on with that one.', to('secure', 'setupId'), 'Open that setup'),
    setup_changed: once('swap', 'the plan was changed', ''),
    setup_approval_lapsed: once('approval', 'the approval ended before it was used', ''),
    setup_certificate_expired: once('alert', 'the certificate is not valid any more', 'Renew it. The setup then goes on by itself.'),
    first_delivery_approval: once('approval', 'the first delivery needs an approval', ''),
    first_delivery_not_ordered: once('certificate', 'the certificate has not been ordered', 'Order it on its page.', to('certificates', 'certificateId'), 'Open the certificate'),
    first_delivery_held: once('pause', 'something holds the first delivery', 'It starts by itself when this is solved.', to('consumers', 'consumerId'), 'Open it'),
    setup_delivery_paused: once('approval', 'delivery is paused', 'Resume it there. The setup then goes on by itself.',
      (c) => (c.evidence?.consumerId ? to('consumers', 'consumerId') : to('certificates', 'certificateId'))(c), 'Open it'),
    setup_delivery_not_started: once('alert', 'the delivery has not started', 'Start it now.'),
    setup_waits: once('approval', 'a setup waits for an approval', 'Open the setup, read what it does and approve it. It then goes on by itself.', to('secure', 'setupId'), 'Open the setup'),
    setup_issuer_unsuitable: once('certificate', 'the authority signs with a key the system does not take', ''),
    setup_key_differs: once('certificate', 'the system takes only the key it has already', ''),
    setup_services_unread: once('alert', 'the last inspection does not list every connector of Exchange', 'Update the agent if it is older than 1.1.48. Then open the computer and choose Inspect now.', () => '#hosts', 'Open Agents'),
    setup_certificate_unused: once('swap', 'no mail service uses this certificate any more', 'Go back, read the computer again and choose the certificate that is in use now.'),
    setup_not_seen: once('alert', 'not seen at its address yet', 'Check it now. This only reads.'),
  });
})();
