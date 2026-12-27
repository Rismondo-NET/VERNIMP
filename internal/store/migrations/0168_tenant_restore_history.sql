-- Delivery checks the last tenant restore even when there has never been one.
CREATE INDEX audit_tenant_restore_history ON audit_log(seq) WHERE action='tenant.restored';
