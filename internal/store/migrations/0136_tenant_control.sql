-- What a provider controls about its tenants. Both tables are on the
-- platform and start empty; a tenant's own database never holds a row here.

-- A tenant on its way out of service, or on its way to deletion. While a tenant
-- is being suspended its registry row stays active: the row changes once, when
-- nothing of the tenant runs any more. due_ms ends the wait of a deletion. A
-- tenant that the registry has erased keeps its row as 'erasing' until its files
-- are gone; without the row nobody touches that folder again.
CREATE TABLE tenant_transitions (
    tenant_id TEXT PRIMARY KEY NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    kind TEXT NOT NULL CHECK (kind IN ('suspending','deleting','erasing')),
    actor TEXT NOT NULL,
    started_ms INTEGER NOT NULL CHECK (typeof(started_ms)='integer'),
    due_ms INTEGER CHECK (due_ms IS NULL OR (typeof(due_ms)='integer' AND due_ms>=started_ms)),
    CHECK ((kind='deleting')=(due_ms IS NOT NULL))
);

-- How long a deleted tenant can still be restored. No line means 30 days.
CREATE TABLE tenant_deletion_policy (
    singleton INTEGER PRIMARY KEY NOT NULL CHECK (singleton=1),
    wait_days INTEGER NOT NULL CHECK (typeof(wait_days)='integer' AND wait_days BETWEEN 1 AND 3650)
);
