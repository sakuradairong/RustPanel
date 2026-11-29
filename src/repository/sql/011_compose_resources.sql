-- Append-only upgrade. Preserve every existing systemd plan and its child rows.
-- Copy dependents, then rebuild in FK order inside the migration transaction.
CREATE TEMP TABLE rp011_changes AS SELECT * FROM changes;
CREATE TEMP TABLE rp011_jobs AS SELECT * FROM jobs;
CREATE TEMP TABLE rp011_events AS SELECT * FROM job_events;
CREATE TEMP TABLE rp011_sequence AS SELECT seq FROM sqlite_sequence WHERE name='job_events';
DROP TABLE job_events;
DROP TABLE jobs;
DROP TABLE changes;
CREATE TABLE change_plans_expanded (
    plan_id TEXT PRIMARY KEY NOT NULL,
    change_id TEXT NOT NULL UNIQUE,
    resource_kind TEXT NOT NULL CHECK(resource_kind IN ('systemd_unit','nginx_site','compose_project')),
    resource_id TEXT NOT NULL,
    action_kind TEXT NOT NULL CHECK(action_kind IN ('start','stop','restart','nginx_publish','compose_validate','compose_deploy','compose_stop','compose_health_check')),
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
INSERT INTO change_plans_expanded SELECT * FROM change_plans;
DROP TABLE change_plans;
ALTER TABLE change_plans_expanded RENAME TO change_plans;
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
CREATE TABLE job_events (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id TEXT NOT NULL REFERENCES jobs(job_id),
    state TEXT NOT NULL,
    detail TEXT NOT NULL,
    created_at BIGINT NOT NULL
);
CREATE INDEX job_events_job ON job_events(job_id, sequence);
INSERT INTO changes SELECT * FROM rp011_changes;
INSERT INTO jobs SELECT * FROM rp011_jobs;
INSERT INTO job_events SELECT * FROM rp011_events;
UPDATE sqlite_sequence SET seq=MAX(seq,COALESCE((SELECT seq FROM rp011_sequence),0)) WHERE name='job_events';
DROP TABLE rp011_changes;
DROP TABLE rp011_jobs;
DROP TABLE rp011_events;
DROP TABLE rp011_sequence;
CREATE TRIGGER jobs_initial_event AFTER INSERT ON jobs BEGIN
    INSERT INTO job_events(job_id,state,detail,created_at)
    VALUES(NEW.job_id,NEW.state,NEW.detail,NEW.created_at);
END;
CREATE TRIGGER jobs_transition_event AFTER UPDATE OF state ON jobs WHEN OLD.state <> NEW.state BEGIN
    INSERT INTO job_events(job_id,state,detail,created_at)
    VALUES(NEW.job_id,NEW.state,NEW.detail,NEW.updated_at);
END;

CREATE TEMP TABLE rp011_versions AS SELECT * FROM managed_config_versions;
DROP TABLE managed_config_versions;
CREATE TABLE managed_resources_expanded (
    resource_id TEXT PRIMARY KEY NOT NULL,
    kind TEXT NOT NULL CHECK(kind IN ('nginx_site','compose_project')),
    owner TEXT NOT NULL CHECK(owner IN ('observed','managed')),
    controller TEXT NOT NULL CHECK(controller='rustpanel'),
    revision BIGINT NOT NULL CHECK(revision>0),
    spec_hash TEXT,
    observed_hash TEXT NOT NULL,
    spec_json TEXT,
    external_id TEXT NOT NULL UNIQUE,
    provenance TEXT NOT NULL,
    original_config TEXT NOT NULL,
    adopted_by INTEGER NOT NULL,
    updated_at BIGINT NOT NULL
);
INSERT INTO managed_resources_expanded SELECT * FROM managed_resources;
DROP TABLE managed_resources;
ALTER TABLE managed_resources_expanded RENAME TO managed_resources;
CREATE TABLE managed_config_versions (
    resource_id TEXT NOT NULL REFERENCES managed_resources(resource_id),
    revision BIGINT NOT NULL, observed_hash TEXT NOT NULL, spec_hash TEXT,
    config TEXT NOT NULL, provenance TEXT NOT NULL, operation_id TEXT UNIQUE,
    created_at BIGINT NOT NULL, PRIMARY KEY(resource_id,revision)
);
INSERT INTO managed_config_versions SELECT * FROM rp011_versions;
DROP TABLE rp011_versions;
