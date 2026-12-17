-- A deleted tenant keeps its opaque ID but releases its name.
CREATE TABLE tenants (
    id TEXT PRIMARY KEY NOT NULL CHECK (id=trim(id) AND id NOT IN ('','platform')),
    name TEXT UNIQUE,
    is_default INTEGER NOT NULL CHECK (is_default IN (0,1)),
    state TEXT NOT NULL CHECK (state IN ('active','suspended','deleting','deleted')),
    generation INTEGER NOT NULL CHECK (typeof(generation)='integer' AND generation>0),
    schema_version INTEGER NOT NULL CHECK (typeof(schema_version)='integer' AND schema_version>0),
    created_ms INTEGER NOT NULL,
    state_ms INTEGER NOT NULL CHECK (state_ms>=created_ms),
    CHECK (is_default=0 OR state NOT IN ('deleting','deleted')),
    CHECK ((state='deleted' AND name IS NULL) OR
           (state<>'deleted' AND name IS NOT NULL AND name=trim(name) AND name<>''))
);
CREATE UNIQUE INDEX one_default_tenant ON tenants(is_default) WHERE is_default=1;
