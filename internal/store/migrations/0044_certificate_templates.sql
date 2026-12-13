CREATE TABLE certificate_templates (
    id TEXT PRIMARY KEY,
    ca_profile_id TEXT NOT NULL REFERENCES ca_profiles(id),
    name TEXT NOT NULL COLLATE NOCASE,
    disabled INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0,1)),
    UNIQUE (ca_profile_id, name)
);

CREATE TABLE certificate_template_versions (
    id TEXT PRIMARY KEY,
    template_id TEXT NOT NULL REFERENCES certificate_templates(id) ON DELETE CASCADE,
    version INTEGER NOT NULL CHECK (version >= 1),
    policy TEXT NOT NULL CHECK (json_valid(policy)),
    UNIQUE (template_id, version)
);

-- A NULL template pins a certificate to its issuer's original defaults.
-- A NULL identity preserves the legacy names and common-name behavior.
ALTER TABLE certificates ADD COLUMN template_id TEXT REFERENCES certificate_templates(id);
ALTER TABLE certificates ADD COLUMN template_version_id TEXT REFERENCES certificate_template_versions(id);
ALTER TABLE certificates ADD COLUMN identity TEXT CHECK (identity IS NULL OR json_valid(identity));
CREATE INDEX certificates_by_template ON certificates(template_id) WHERE template_id IS NOT NULL;

-- The same defaults are used for existing CA profiles and for new ones.
-- Keep this view independent of the CA schema so earlier gaps can be filled.
CREATE VIEW certificate_template_presets AS
WITH presets(id, name, san_types, eku) AS (
    VALUES ('web-server', 'Web server', '["dns","ip"]', '["server_auth"]'),
           ('client-auth', 'Client authentication', '["dns","ip"]', '["client_auth"]'),
           ('domain-controller', 'Domain controller', '["dns"]', '["server_auth","client_auth","kdc_auth","smartcard_logon"]'),
           ('rdp', 'RDP', '["dns","ip"]', '["server_auth","rdp"]')
)
SELECT id, name, json_object(
    'keyPolicies', json('["rsa-3072","ecdsa-p256"]'),
    'keyUsages', json('["digital_signature"]'),
    'sanTypes', json(san_types),
    'extendedKeyUsages', json(eku),
    'subjectFields', json('{"O":"optional","OU":"optional","C":"optional","ST":"optional","L":"optional"}')
) AS policy FROM presets;

-- A later rebuild of issuing_ca_profiles must drop and recreate dependent template views.
CREATE VIEW certificate_template_eligible_presets AS
SELECT c.ca_profile_id, 'tpl_' || c.ca_profile_id || ':' || p.id AS id,
       p.id AS preset, p.name, p.policy
FROM issuing_ca_profiles c CROSS JOIN certificate_template_presets p
WHERE CASE p.id
    WHEN 'web-server' THEN coalesce(json_extract(c.policy,'$.ekuTemplate'),'tls_server') IN ('tls_server','tls_both')
    WHEN 'client-auth' THEN json_extract(c.policy,'$.ekuTemplate') IN ('tls_client','tls_both')
    WHEN 'rdp' THEN c.kind='root' AND coalesce(json_extract(c.policy,'$.ekuTemplate'),'tls_server') IN ('tls_server','tls_both')
    WHEN 'domain-controller' THEN c.kind='root' AND json_extract(c.policy,'$.ekuTemplate')='tls_both'
        AND json_extract(c.policy,'$.allowKerberosLogon')=1
END;

INSERT INTO certificate_templates (id, ca_profile_id, name)
SELECT id, ca_profile_id, name FROM certificate_template_eligible_presets;
INSERT INTO certificate_template_versions (id, template_id, version, policy)
SELECT id || ':1', id, 1, policy FROM certificate_template_eligible_presets;
