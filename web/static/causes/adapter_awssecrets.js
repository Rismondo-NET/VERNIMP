(() => {
  'use strict';
  const V = window.Vernimp;
  const { register, serverSummary } = V.causes;

  register({
    aws_secrets_invalid_request: serverSummary,
    aws_secrets_authentication: serverSummary,
    aws_secrets_scope: serverSummary,
    aws_secrets_permission: serverSummary,
    aws_secrets_encryption: serverSummary,
    aws_secrets_missing: serverSummary,
    aws_secrets_foreign: serverSummary,
    aws_secrets_mismatch: serverSummary,
    aws_secrets_changed: serverSummary,
    aws_secrets_previous: serverSummary,
    aws_secrets_size: serverSummary,
    aws_secrets_unavailable: serverSummary,
    aws_secrets_unconfirmed: serverSummary,
    aws_secrets_refused: serverSummary,
  });
})();
