CREATE TABLE pending_connection_certificates (
  connection_id TEXT PRIMARY KEY REFERENCES connection_profiles(id) ON DELETE CASCADE,
  secret_id TEXT NOT NULL UNIQUE REFERENCES secrets(id),
  certificate_pem TEXT NOT NULL
);

CREATE TABLE deployment_binding_evidence (
  deployment_id TEXT PRIMARY KEY REFERENCES deployments(id) ON DELETE CASCADE,
  sample TEXT
);
