-- Control data only. No host command may run inside a control transaction.
CREATE TABLE change_plans (
    plan_id TEXT PRIMARY KEY NOT NULL,
    change_id TEXT NOT NULL UNIQUE,
    resource_kind TEXT NOT NULL CHECK(resource_kind = 'systemd_unit'),
    resource_id TEXT NOT NULL,
    action_kind TEXT NOT NULL CHECK(action_kind IN ('start','stop','restart')),
    expected_revision TEXT NOT NULL,
    plan_hash TEXT NOT NULL,
    redacted_steps_json TEXT NOT NULL,
    preconditions_json TEXT NOT NULL,
    rollback_kind TEXT NOT NULL,
    expires_at BIGINT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('previewed','applied')),
    created_by INTEGER NOT NULL,
    created_at BIGINT NOT NULL
);
CREATE TABLE changes (
    change_id TEXT PRIMARY KEY NOT NULL,
    plan_id TEXT NOT NULL UNIQUE REFERENCES change_plans(plan_id),
    plan_hash TEXT NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL,
    created_by INTEGER NOT NULL,
    created_at BIGINT NOT NULL
);
CREATE TABLE jobs (
    job_id TEXT PRIMARY KEY NOT NULL,
    change_id TEXT NOT NULL UNIQUE REFERENCES changes(change_id),
    operation_id TEXT NOT NULL UNIQUE,
    resource_key TEXT NOT NULL,
    lease_generation BIGINT NOT NULL CHECK(lease_generation > 0),
    state TEXT NOT NULL CHECK(state IN (
        'queued','claimed','running','verifying','succeeded','failed','unknown',
        'reconciling','verified_success','compensating','compensated','needs_attention','cancelled'
    )),
    detail TEXT NOT NULL,
    result_json TEXT,
    request_json TEXT NOT NULL,
    cancel_requested INTEGER NOT NULL DEFAULT 0 CHECK(cancel_requested IN (0,1)),
    audit_intent_id BIGINT NOT NULL REFERENCES audit_intents(id),
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    finished_at BIGINT
);
CREATE INDEX jobs_state ON jobs(state, created_at);
-- Rows/high water marks survive release. Expiry NEVER revokes a holder by itself.
CREATE TABLE resource_leases (
    resource_key TEXT PRIMARY KEY NOT NULL,
    generation BIGINT NOT NULL CHECK(generation > 0),
    holder_job_id TEXT,
    lease_expires_at BIGINT NOT NULL
);
-- Also reserve resource_key='host:mutating' to serialize all control-plane writes.
CREATE TABLE job_events (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id TEXT NOT NULL REFERENCES jobs(job_id),
    state TEXT NOT NULL,
    detail TEXT NOT NULL,
    created_at BIGINT NOT NULL
);
CREATE INDEX job_events_job ON job_events(job_id, sequence);
CREATE TRIGGER jobs_initial_event AFTER INSERT ON jobs BEGIN
    INSERT INTO job_events(job_id,state,detail,created_at)
    VALUES(NEW.job_id,NEW.state,NEW.detail,NEW.created_at);
END;
CREATE TRIGGER jobs_transition_event AFTER UPDATE OF state ON jobs WHEN OLD.state <> NEW.state BEGIN
    INSERT INTO job_events(job_id,state,detail,created_at)
    VALUES(NEW.job_id,NEW.state,NEW.detail,NEW.updated_at);
END;
