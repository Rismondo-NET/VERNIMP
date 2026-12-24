(() => {
  'use strict';
  const { register } = window.Vernimp.causes;

  register({
    agent_update_slot_stalled: {
      icon: 'clock', short: 'the agent update outcome is still unknown', headline: 'detail',
      step: () => ({ text: 'Check the computer, then release the slot with a reason.', want: 'link', href: '#settings/updates', label: 'Open update settings' }),
    },
    agent_update_retries_exhausted: {
      icon: 'pause', short: 'the agent update did not reach download', headline: 'detail',
      step: () => ({ text: 'Set this computer to Manual and approve the update.', want: 'retry' }),
    },
    update_rollback_digest_refused: { icon: 'undo', short: 'this computer previously rolled back the release', headline: 'detail' },
    agent_update_release_halted: {
      icon: 'pause', short: 'a production computer rolled back the agent release',
      step: () => ({ text: 'Review the rollback before clearing the halt.', want: 'link', href: '#settings/updates', label: 'Open update settings' }),
    },
  });
})();
