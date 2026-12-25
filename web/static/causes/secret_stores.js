(() => {
  'use strict';
  const { register, plain } = window.Vernimp.causes;
  const settings = (icon, short, text) => plain(icon, short, text, '#settings/secret-stores', 'Open Secret stores');

  register({
    secret_store_unreachable: settings('unreachable', 'the secret store did not answer', 'VERNIMP tries again by itself. Check that the store runs and that the firewall lets this server through.'),
    secret_store_untrusted: settings('refused', 'the certificate of the secret store is not trusted', 'Check the address and the CA certificate of the store.'),
    secret_store_address_refused: settings('refused', 'this server may not contact the secret store', 'Add its address to the device networks, or correct the address of the store.'),
    secret_store_unexpected_answer: settings('refused', 'the address is not a secret store', 'Enter the address of the OpenBao or Vault API.'),
    secret_store_sign_in_refused: settings('key', 'the secret store refused the sign-in', 'Enter a new secret ID and check the role ID and the namespace.'),
    secret_store_sign_in_locked: settings('key', 'the secret store refuses the sign-in without checking it', 'After several wrong ones it locks the role for about 15 minutes. Wait or have the role unlocked, then choose Test. If it stays, check the namespace.'),
    secret_store_no_access: plain('key', 'the secret store does not let VERNIMP read the secret', 'Allow “read” on the path in the policy of the AppRole. VERNIMP tries again by itself.'),
    secret_store_secret_missing: plain('refused', 'the secret store has no secret at this path', 'Create the secret there, or replace the credential and correct the mount and the path.'),
    secret_store_secret_deleted: plain('refused', 'the secret was deleted in the secret store', 'Restore it there, or replace the credential in VERNIMP.'),
    secret_store_field_missing: plain('refused', 'the secret does not have the field', 'Add the field in the store, or replace the credential and choose another field.'),
    secret_store_field_colon: plain('refused', 'the field contains a colon', 'Choose another field, or enter the credential in VERNIMP.'),
  });
})();
