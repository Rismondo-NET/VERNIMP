(() => {
  'use strict';
  const V = window.Vernimp;
  const { register, plain } = V.causes;
  const connectionHref = (c) => (c.evidence?.connectionProfileId ? `#consumers/connections/${c.evidence.connectionProfileId}` : '#consumers/connections');

  register({
    connection_certificate_registration_pending: plain('key', 'the new certificate is not yet registered', 'Check that the matching public certificate is registered in the tenant. It can take a few minutes to take effect. Then test the connection.', connectionHref, 'Open the connection'),
    connection_certificate_registration_unconfirmed: plain('key', 'the certificate registration is still not confirmed', 'Check that the public certificate is registered, then test the connection with the same key.', connectionHref, 'Open the connection'),
    connection_certificate_unusable: plain('key', 'the credential certificate cannot be used', 'Prepare a replacement certificate, register its public certificate and activate it.', connectionHref, 'Open the connection'),
    connection_certificate_expiry: plain('expired', 'the connection credential is about to expire', 'Prepare a replacement, register its public certificate in the tenant, then activate it. The old key stays active until you activate.', connectionHref, 'Replace the credential'),
    application_token_client_unavailable: plain('key', 'sign-in could not find the application or tenant', 'Check the application registration, then test the connection again.', connectionHref, 'Open the connection'),
    application_token_scope: plain('key', 'sign-in refused the permission scope', 'Check the cloud and application permissions, then test the connection again.', connectionHref, 'Open the connection'),
    application_token_clock_skew: plain('clock', 'sign-in refused the time of the request', 'Synchronise this server’s clock, then test the connection again.', connectionHref, 'Open the connection'),
    application_token_unavailable: plain('unreachable', 'Microsoft did not complete sign-in', 'Try again when the service or the network is back.'),
    application_graph_unavailable: plain('unreachable', 'Microsoft did not complete the request', 'Try again when the service or the network is back.'),
    application_token_refused: plain('refused', 'Microsoft refused sign-in', 'Read the status and the diagnostic code in the facts, then test the connection again.', connectionHref, 'Open the connection'),
    application_graph_refused: plain('refused', 'Microsoft refused the request', 'Read the status, error code and request ID in the facts before trying again.'),
    application_certificate_permission_denied: plain('refused', 'Microsoft denied the certificate update', 'The registration needs a higher permission. Ask the tenant administrator.'),
    application_not_managed: plain('refused', 'the registration may not manage this application', 'Ask the tenant administrator to check ownership and access policy of the application.'),
    application_read_unavailable: plain('unreachable', 'the publishing settings could not be read', 'Check the connection before drawing conclusions from partial results.'),
    application_api_shape_changed: plain('alert', 'the management API no longer answers as expected', 'Nothing was written. This needs a VERNIMP update, not a setting.'),
    application_identity_changed: plain('swap', 'the application or its address is not what was expected', 'Nothing was written. Check the application and its published address.'),
    application_endpoint_changed: plain('swap', 'the published address is not what was expected', 'Nothing was written. Check the application and its published address.'),
    application_upload_unknown: plain('alert', 'the outcome of the upload is not confirmed', 'The configured certificate must be read before another upload. Retry reads it first.', undefined),
    application_certificate_key_unavailable: plain('key', 'the matching private key is not kept', 'Nothing was uploaded. Issue the certificate again, or deliver a version whose key is kept.'),
  });
})();
