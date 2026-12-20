-- Original file only. Retain historical orders alongside their audit chain.
-- The phase has its own authenticator; neither a row nor a phase authorizes work.
CREATE TABLE split_attempts (
    attempt_id TEXT NOT NULL PRIMARY KEY CHECK (length(attempt_id)=30 AND substr(attempt_id,1,6)='split_' AND substr(attempt_id,7) NOT GLOB '*[^0-9a-f]*' AND instr(attempt_id,char(0))=0),
    installation_id TEXT NOT NULL CHECK (length(installation_id)=29 AND substr(installation_id,1,5)='inst_' AND substr(installation_id,6) NOT GLOB '*[^0-9a-f]*' AND instr(installation_id,char(0))=0),
    approval_id TEXT NOT NULL UNIQUE REFERENCES approvals(id) ON DELETE RESTRICT
        CHECK (length(approval_id)=28 AND substr(approval_id,1,4)='apv_' AND substr(approval_id,5) NOT GLOB '*[^0-9a-f]*' AND instr(approval_id,char(0))=0),
    order_body BLOB NOT NULL CHECK (typeof(order_body)='blob' AND length(order_body) BETWEEN 1 AND 16384),
    order_tag BLOB NOT NULL CHECK (typeof(order_tag)='blob' AND length(order_tag)=32),
    phase TEXT NOT NULL CHECK (phase IN ('admitted','publishing_intent','backup_started','staging_started','aborted','completed')),
    phase_tag BLOB NOT NULL CHECK (typeof(phase_tag)='blob' AND length(phase_tag)=32),
    admitted_ms INTEGER NOT NULL CHECK (typeof(admitted_ms)='integer' AND admitted_ms>0),
    changed_ms INTEGER NOT NULL CHECK (typeof(changed_ms)='integer' AND changed_ms>=admitted_ms),
    revision INTEGER NOT NULL CHECK (typeof(revision)='integer' AND revision>=0),
    CHECK ((phase='admitted' AND revision=0 AND changed_ms=admitted_ms) OR
           (phase<>'admitted' AND revision>0))
);
-- One original database holds only one installation. A different ID must
-- not permit another open order alongside the first one.
CREATE UNIQUE INDEX split_attempts_one_open ON split_attempts ((1))
    WHERE phase NOT IN ('aborted','completed');
