-- A managed ACME certificate may rely on existing authorizations alone.
-- Existing entries keep their original validation method. The restriction is accepted only on an
-- entry that names no DNS profiles (NULL, JSON null or an empty list).
ALTER TABLE certificates ADD COLUMN acme_preauthorized_only INTEGER NOT NULL DEFAULT 0
    CHECK (acme_preauthorized_only IN (0, 1) AND (acme_preauthorized_only = 0
        OR dns_profile_ids IS NULL
        OR (json_valid(dns_profile_ids) AND (json_type(dns_profile_ids) = 'null'
            OR (json_type(dns_profile_ids) = 'array' AND json_array_length(dns_profile_ids) = 0)))));
