(() => {
  'use strict';
  const V = window.Vernimp;
  const { register, plain, serverSummary, approvalDueSentence } = V.causes;

  register({
    certificate_template_refused: plain('certificate', 'certificate template policy refused the request'),
    acme_profile_unavailable: plain('certificate', 'the ACME profile is unavailable'),
    consumer_environment_mismatch: plain('warning', "the consumer takes its connection's environment", 'Choose a connection in the environment you want.'),
    connection_changed: plain('warning', "the connection's environment changed", 'Reload the connection and try again.'),
    connection_in_use_by_higher_environment: plain('warning', 'a bound certificate uses a higher environment', 'Choose an environment that covers the certificate.'),
    approval_missing: {
      icon: 'approval',
      short: 'no approval covers a production action',
      step: (c, ctx) => ({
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
          return { text: 'The credential was replaced. Review the stopped delivery and retry it with the same certificate.',
            want: ctx.href ? 'link' : 'retry', href: ctx.href, label: ctx.hrefLabel || 'Review delivery' };
        }
        if (V.app?.session?.user?.role === 'scoped')
          return { text: 'Ask an administrator to replace the connection credential before retrying.' };
        return {
          text: 'Replace the credential, then retry. Nothing calls the system again until it is replaced.',
          want: 'link',
          href: ctx.credentialHref || '#consumers/connections',
          label: ctx.credentialLabel || 'Replace the credential',
        };
      },
    },
    device_unreachable: {
      icon: 'unreachable',
      short: 'the system could not be reached',
      step: (c, ctx) => ctx.queued
        ? { text: 'Check that the system is reachable from this server. It is tried again by itself.' }
        : { text: 'Check that the system is reachable from this server. Retry when the connection is restored.', want: 'retry' },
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
      step: (c, ctx) => ({
        text: 'Nothing was written. Check that the address of the connection is right. If the device was replaced, the new one needs a target connection of its own.',
        want: 'link',
        href: ctx.credentialHref || '#consumers/connections',
        label: 'Open target connections',
      }),
    },
    device_shared_by_profiles: {
      icon: 'devices',
      short: 'another connection already reaches this device',
      step: () => ({ text: 'A device has one target connection. Use that one for this device and leave the other unused.', want: 'link', href: '#consumers/connections', label: 'Open target connections' }),
    },
    served_other_certificate: {
      icon: 'certificate',
      short: 'the system still served another certificate',
      step: () => ({ text: 'Compare the certificate on the listener and on any proxy in front of it. Review the endpoint and choose Check live before deciding whether to deliver again.' }),
    },
    endpoint_not_observable: {
      icon: 'hidden',
      short: 'the endpoint could not be reached to check it',
      // Nothing was observed, so a read-only Check live comes before a Retry of the job (model.nextStep).
      liveCheckFirst: true,
      step: () => ({ text: 'Check DNS, the port and the server name from the VERNIMP server. Choose Check live on the binding to test it again.' }),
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
      step: (c, ctx) => ({ text: 'Roll back from the consumer, where the delivery to undo is named.', want: ctx.consumerHref ? 'link' : '', href: ctx.consumerHref, label: 'Open the consumer' }),
    },
    rollback_places_changed: {
      icon: 'approval',
      short: 'the places changed since the rollback was approved',
      step: (c, ctx) => ({ text: 'Roll back again. The approval has to name the places as they are now.', want: ctx.consumerHref ? 'link' : '', href: ctx.consumerHref, label: 'Open the consumer' }),
    },
    rollback_failed: {
      icon: 'alert',
      short: 'putting the previous selection back failed',
      step: (c, ctx) => ({ text: 'Check by hand what the system serves now. Then roll back again, or deliver a version you know is right.', want: ctx.consumerHref ? 'link' : '', href: ctx.consumerHref, label: 'Open the consumer' }),
    },
    failed: { icon: 'alert', short: 'the work failed', step: () => ({ text: 'Read the facts above, fix what they point to, then retry.', want: 'retry' }) },
    parked: { icon: 'pause', short: 'the work stopped and waits', step: () => ({ text: 'Retry when the cause has been dealt with. It resumes where it stopped.', want: 'retry' }) },
    chain_problem: { icon: 'certificate', headline: 'detail' },
    name_mismatch: { icon: 'certificate', headline: 'detail' },
    issuance_failed: { icon: 'alert', headline: 'detail' },
    expiring: { icon: 'expired', headline: 'detail' },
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
    endpoint_not_allowed: plain('alert', 'the endpoint is outside the allowed device addresses', 'Use an address inside the device allowlist named above, or ask an administrator to add it to the instance configuration.'),
    approval_due: {
      icon: 'approval',
      short: 'automatic work needs approval soon',
      headline: (c, ctx) => approvalDueSentence(c, ctx),
      step: (c, ctx) => ({
        text: c.evidence?.action === 'deliver' ? 'Review automatic delivery for the listed bindings. Other approved systems can continue.' : 'Review the certificate’s renewal and delivery permissions before the deadline.',
        want: ctx.approve ? 'approve' : ctx.href ? 'link' : '', href: ctx.href, label: ctx.hrefLabel || 'Open the certificate',
      }),
    },
    notification_failed: plain('alert', 'a notification could not be delivered', 'Open the notification settings, look at the channel’s last result and send a test message.', '#settings/notifications', 'Open notifications'),
    destination_addresses_pending: serverSummary,
    notification_channel_unusable: serverSummary,
    audit_chain: serverSummary,
  });
})();
