(() => {
  'use strict';
  const V = window.Vernimp;
  const { register, plain, serverSummary, approvalDueSentence } = V.causes;

  /** The connection a failure names, else the page's own link, else the list. */
  const connectionHref = (c, ctx) => (c.evidence?.connectionProfileId
    ? `#consumers/connections/${encodeURIComponent(c.evidence.connectionProfileId)}` : ctx.credentialHref || '#consumers/connections');

  /** True when this person can start the repair on the named connection. The link then opens its form. */
  const repairs = (c) => !!c.evidence?.connectionProfileId && V.ui.may('manage') && !V.api?.isSample?.();

  register({
    certificate_template_refused: plain('certificate', 'certificate template policy refused the request'),
    acme_profile_unavailable: plain('certificate', 'the ACME profile is unavailable'),
    consumer_environment_mismatch: plain('warning', "a system has the environment of its connection", 'Choose a connection in the environment you want.'),
    connection_changed: plain('warning', "the connection's environment changed", 'Reload the connection and try again.'),
    connection_in_use_by_higher_environment: plain('warning', 'a bound certificate uses a higher environment', 'Choose an environment that covers the certificate.'),
    approval_missing: {
      icon: 'approval',
      short: 'no approval covers a production action',
      // A first delivery has one page that does all the rest: the review of "Add a certificate".
      step: (c, ctx) => c.evidence?.first && V.ui.may('manage') && !V.api?.isSample?.() ? {
        direct: true, text: 'Read what is delivered and approve it. The rest follows by itself.', want: 'link', href: `#consumers/${encodeURIComponent(c.evidence.consumerId)}`,
        label: 'Approve the first delivery…', action: 'secure-place', data: { consumer: c.evidence.consumerId, certificate: c.evidence.certificateId },
      } : ({
        text: 'An administrator gives the approval. The work then carries on where it stopped and nothing is done twice.',
        want: ctx.approve ? 'approve' : ctx.href ? 'link' : '',
        href: ctx.href,
        label: ctx.hrefLabel || 'Open it',
      }),
    },
    issuance_address_refused: {
      icon: 'refused',
      short: 'VERNIMP blocked the issuance destination',
      step: V.causes.profileStep,
    },
    credential_rejected: {
      icon: 'key',
      short: 'the system rejected the credential',
      step: (c, ctx) => {
        const profile = V.causes.profileStep(c);
        if (profile) return profile;
        if (c.evidence?.credentialReplaced) {
          if (c.evidence.retryRunning) return { text: 'The retry is in progress.' };
          return V.repair?.step(c) || { text: 'The credential works again. Review the stopped delivery and retry it with the same certificate.',
            want: ctx.href ? 'link' : 'retry', href: ctx.href, label: ctx.hrefLabel || 'Review delivery' };
        }
        if (V.app?.session?.user?.role === 'scoped')
          return { text: 'Ask an administrator to replace the connection credential before retrying.' };
        const link = { want: 'link', href: connectionHref(c, ctx) };
        if (!repairs(c)) return { ...link, text: 'Ask an administrator to replace the credential of the connection.', label: ctx.credentialLabel || 'Open connection' };
        return { ...link, ...V.repair?.step(c) };
      },
    },
    device_unreachable: {
      icon: 'unreachable',
      short: 'the system could not be reached',
      step: (c, ctx) => ctx.queued
        ? { text: `Check that ${c.evidence?.dnsProvider || 'the system'} is reachable from this server. It is tried again by itself.` }
        : { text: `Check that ${c.evidence?.dnsProvider || 'the system'} is reachable from this server. Retry when the connection is restored.`, want: 'retry' },
    },
    device_rate_limited: {
      icon: 'clock',
      short: 'the system asked to be called less often',
      step: (c, ctx) => ctx.queued
        ? { text: 'VERNIMP will try again automatically after the wait.' }
        : { text: 'Wait for the rate limit to clear before retrying.', want: 'retry' },
    },
    device_refused: {
      icon: 'refused',
      short: 'the system refused the request',
      step: () => ({ text: 'Repeating the request does not help. Change what the system objects to, then retry.', want: 'retry' }),
    },
    device_state_changed: {
      icon: 'swap',
      short: 'the system holds something that would be overwritten',
      step: () => ({ text: 'Look at what the system holds. If replacing it is right, retry: VERNIMP reads the system again first.', want: 'retry' }),
    },
    device_identity_changed: {
      icon: 'swap',
      short: 'the address answers as another device',
      // Reading comes first, so the stopped delivery can go on by itself once the right device is back.
      retry: false, again: true,
      step: (c, ctx) => ({
        text: `If the device was replaced, ${repairs(c) ? 'connect the new one' : 'an administrator connects the new one on the page of the system'}.${ctx.again ? '' : ' If the address was wrong, the alert closes when the expected device answers there again.'}`,
        after: 'If the expected device answers there again, choose Check again. VERNIMP reads the device first, then continues this delivery.',
        want: 'link',
        ...(repairs(c) && { direct: true, action: 'change-management-address', data: { id: c.evidence.connectionProfileId } }),
        href: connectionHref(c, ctx),
        label: repairs(c) ? 'This is the replacement…' : 'Open connection',
      }),
    },
    device_shared_by_profiles: {
      icon: 'devices',
      short: 'another connection already reaches this device',
      step: () => ({ text: 'A device has one target connection. Use that one for this device and leave the other unused.', want: 'link', href: '#consumers/connections', label: 'Open connections' }),
    },
    served_other_certificate: {
      icon: 'certificate',
      short: 'the system still served another certificate',
      step: () => ({ text: 'Compare the certificate on the listener and on any proxy in front of it. Review the address and choose Check live before deciding whether to deliver again.' }),
    },
    endpoint_not_observable: {
      icon: 'hidden',
      short: 'the address could not be reached to check it',
      // Nothing was observed, so a read-only Check live comes before a Retry of the job (model.nextStep).
      liveCheckFirst: true,
      step: () => ({ text: 'Check DNS, the port and the server name from the VERNIMP server. Choose Check live on the place to test it again.' }),
    },
    version_expired: {
      icon: 'expired',
      short: 'the version has expired',
      step: (c, ctx) => ({ text: 'Issue or renew the certificate, then deliver the new version.', want: ctx.certificateHref ? 'link' : '', href: ctx.certificateHref, label: 'Open the certificate' }),
    },
    rolled_back_by_administrator: { icon: 'undo', short: 'an administrator rolled it back', step: () => null },
    rollback_not_for_this_delivery: {
      icon: 'refused',
      short: 'the rollback does not belong to this delivery',
      step: (c, ctx) => ({ text: 'Roll back from the page of the system, where the delivery to undo is named.', want: ctx.consumerHref ? 'link' : '', href: ctx.consumerHref, label: 'Open system' }),
    },
    rollback_places_changed: {
      icon: 'approval',
      short: 'the places changed since the rollback was approved',
      step: (c, ctx) => ({ text: 'Roll back again. The approval has to name the places as they are now.', want: ctx.consumerHref ? 'link' : '', href: ctx.consumerHref, label: 'Open system' }),
    },
    rollback_failed: {
      icon: 'alert',
      short: 'putting the previous selection back failed',
      step: (c, ctx) => ({ text: 'Check by hand what the system serves now. Then roll back again, or deliver a version you know is right.', want: ctx.consumerHref ? 'link' : '', href: ctx.consumerHref, label: 'Open system' }),
    },
    failed: { icon: 'alert', short: 'the work failed', step: () => ({ text: 'Read the facts above, fix what they point to, then retry.', want: 'retry' }) },
    parked: { icon: 'pause', short: 'the work stopped and waits', step: () => ({ text: 'Retry when the cause has been dealt with. It resumes where it stopped.', want: 'retry' }) },
    chain_problem: { icon: 'certificate', headline: 'detail' },
    name_mismatch: { icon: 'certificate', headline: 'detail' },
    issuance_failed: { icon: 'alert', headline: 'detail' },
    expiring: {
      icon: 'expired',
      headline: (c) => c.evidence?.expiresAt ? `${c.summary} Expiry date ${c.evidence.expiresAt}.` : c.summary,
    },
    deploy_failed: { icon: 'alert', headline: 'detail' },
    not_serving: { icon: 'certificate', headline: 'detail' },
    sign_in_certificate_expiry: plain('expired', 'the sign-in certificate is about to expire', 'Prepare the next certificate, register it on the app registration, test the sign-in and activate it. The old one keeps working until then.', '#settings/signin', 'Open the sign-in settings'),
    approver_disabled: {
      icon: 'approval',
      short: 'the approver no longer has global administrator access',
      step: (c, ctx) => ({
        text: 'Review the standing approval and the actions it allows.',
        want: 'link',
        href: ctx.href || '#approvals',
        label: ctx.hrefLabel || 'Open Approvals',
      }),
    },
    endpoint_not_allowed: {
      icon: 'alert',
      short: 'the address is outside the allowed device addresses',
      step: () => (V.ui.may('manage') && !V.ui.inTenant()
        ? { text: 'Add it under Settings, Device addresses, or use an address that is already allowed.', want: 'link', href: '#settings/devices', label: 'Open device addresses' }
        : { text: V.ui.inTenant() ? 'Ask the platform administrator to allow the address, or use one that is already allowed.' : 'Ask an administrator to add it under Settings, Device addresses, or use an address that is already allowed.' }),
    },
    approval_due: {
      icon: 'approval',
      short: 'automatic work needs approval soon',
      headline: (c, ctx) => approvalDueSentence(c, ctx),
      step: (c, ctx) => ({
        text: c.nextStep, want: ctx.approve ? 'approve' : ctx.href ? 'link' : '', href: ctx.href, label: ctx.hrefLabel || 'Open the certificate',
      }),
    },
    notification_failed: plain('alert', 'a notification could not be delivered', 'Open the notification settings, look at the channel’s last result and send a test message.', '#settings/notifications', 'Open notifications'),
    audit_chain: serverSummary,
  });
})();
