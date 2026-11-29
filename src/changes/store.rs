//! Every function is synchronous and holds only a short SQLite transaction.
use super::model::*;
use crate::{
    audit::{self, IntentHandle, IntentSpec, Outcome},
    privileged::protocol::OperationRequest,
};
use diesel::{
    sql_query,
    sql_types::{BigInt, Integer, Nullable, Text},
    Connection, OptionalExtension, QueryableByName, RunQueryDsl, SqliteConnection,
};
use serde_json::json;

pub const LEASE_SECONDS: i64 = 120;
pub const GLOBAL_RESOURCE: &str = "host:mutating";

#[derive(QueryableByName)]
struct Number {
    #[diesel(sql_type = BigInt)]
    n: i64,
}

pub fn authorize(conn: &mut SqliteConnection, actor: i32) -> Result<(), Error> {
    authorize_kind(conn, actor, "systemd_unit")
}
pub fn authorize_kind(conn: &mut SqliteConnection, actor: i32, kind: &str) -> Result<(), Error> {
    let permission = if kind == "nginx_site" {
        "site:write"
    } else if kind == "compose_project" {
        "docker:write"
    } else {
        "service:write"
    };
    let active: Number = sql_query(
        "SELECT COUNT(*) AS n FROM rp_users WHERE id=? AND status=0 AND must_change_password=0",
    )
    .bind::<Integer, _>(actor)
    .get_result(conn)?;
    if active.n == 0
        || !crate::service::rbac::user_has_permission(conn, actor, permission)
            .map_err(|_| Error::new(503, "authorization unavailable"))?
    {
        return Err(Error::new(
            403,
            format!("{permission} required for active user"),
        ));
    }
    Ok(())
}
pub fn authorize_any(conn: &mut SqliteConnection, actor: i32) -> Result<(), Error> {
    match authorize(conn, actor) {
        Err(e) if e.status == 403 => match authorize_kind(conn, actor, "nginx_site") {
            Err(e) if e.status==403 => authorize_kind(conn,actor,"compose_project"),
            other=>other,
        },
        other => other,
    }
}
pub fn authorize_job(conn: &mut SqliteConnection, actor: i32, id: &str) -> Result<(), Error> {
    authorize_any(conn, actor)?;
    let j = job(conn, id)?;
    authorize_kind(
        conn,
        actor,
        if j.resource_key.starts_with("nginx:") {
            "nginx_site"
        } else if j.resource_key.starts_with("compose:") {
            "compose_project"
        } else {
            "systemd_unit"
        },
    )
}
pub fn plan(conn: &mut SqliteConnection, id: &str) -> Result<Plan, Error> {
    Ok(sql_query("SELECT * FROM change_plans WHERE plan_id=?")
        .bind::<Text, _>(id)
        .get_result(conn)?)
}
pub fn job(conn: &mut SqliteConnection, id: &str) -> Result<Job, Error> {
    Ok(sql_query("SELECT * FROM jobs WHERE job_id=?")
        .bind::<Text, _>(id)
        .get_result(conn)?)
}
pub fn events(conn: &mut SqliteConnection, id: &str) -> Result<Vec<Event>, Error> {
    Ok(sql_query(
        "SELECT sequence,state,detail,created_at FROM job_events WHERE job_id=? ORDER BY sequence",
    )
    .bind::<Text, _>(id)
    .load(conn)?)
}
/// Durable ordered, bounded replay. Event ids are global SQLite sequence numbers.
pub(crate) fn events_after(conn: &mut SqliteConnection, actor: i32, id: &str, after: i64, limit: usize) -> Result<Vec<Event>, Error> {
    authorize_job(conn, actor, id)?;
    Ok(sql_query("SELECT sequence,state,detail,created_at FROM job_events WHERE job_id=? AND sequence>? ORDER BY sequence LIMIT ?")
        .bind::<Text,_>(id).bind::<BigInt,_>(after).bind::<BigInt,_>(limit as i64).load(conn)?)
}
pub fn save_plan(conn: &mut SqliteConnection, p: &Plan) -> Result<(), Error> {
    conn.immediate_transaction(|conn| {
        authorize_kind(conn,p.created_by,&p.resource_kind)?;
        super::nginx::check_baseline(conn,p)?;
        super::compose::check_baseline(conn,p)?;
        sql_query("DELETE FROM change_plans WHERE status='previewed' AND expires_at<=?").bind::<BigInt,_>(now()).execute(conn)?;
        let count: Number=sql_query("SELECT COUNT(*) AS n FROM change_plans WHERE status='previewed'").get_result(conn)?;
        if count.n >= 1000 { return Err(Error::new(429,"preview capacity reached")); }
        sql_query("INSERT INTO change_plans(plan_id,change_id,resource_kind,resource_id,action_kind,expected_revision,plan_hash,redacted_steps_json,preconditions_json,rollback_kind,expires_at,status,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
            .bind::<Text,_>(&p.plan_id).bind::<Text,_>(&p.change_id).bind::<Text,_>(&p.resource_kind)
            .bind::<Text,_>(&p.resource_id).bind::<Text,_>(&p.action_kind).bind::<Text,_>(&p.expected_revision)
            .bind::<Text,_>(&p.plan_hash).bind::<Text,_>(&p.redacted_steps_json).bind::<Text,_>(&p.preconditions_json)
            .bind::<Text,_>(&p.rollback_kind).bind::<BigInt,_>(p.expires_at).bind::<Text,_>(&p.status)
            .bind::<Integer,_>(p.created_by).bind::<BigInt,_>(p.created_at).execute(conn)?;
        Ok(())
    })
}
/// Returns the same job before checking expiry or current drift on a replay.
/// Actor and hash are still checked, including after permission revocation.
pub fn existing(
    conn: &mut SqliteConnection,
    actor: i32,
    input: &ApplyInput,
) -> Result<Option<Job>, Error> {
    authorize_any(conn, actor)?;
    #[derive(QueryableByName)]
    struct Existing {
        #[diesel(sql_type = Text)]
        job_id: String,
        #[diesel(sql_type = Text)]
        plan_hash: String,
        #[diesel(sql_type = Integer)]
        created_by: i32,
    }
    let row: Option<Existing> = sql_query("SELECT j.job_id,c.plan_hash,c.created_by FROM changes c JOIN jobs j ON j.change_id=c.change_id WHERE c.idempotency_key=?")
        .bind::<Text,_>(&input.idempotency_key).get_result(conn).optional()?;
    match row {
        Some(row) if row.plan_hash == input.plan_hash && row.created_by == actor => {
            authorize_job(conn, actor, &row.job_id)?;
            Ok(Some(job(conn, &row.job_id)?))
        }
        Some(_) => Err(Error::conflict(
            "idempotency_key already bound to a different plan or actor",
        )),
        None => Ok(None),
    }
}
pub fn check_plan(p: &Plan, actor: i32, input: &ApplyInput) -> Result<(), Error> {
    if p.created_by != actor {
        return Err(Error::new(403, "plan belongs to another actor"));
    }
    if p.plan_hash != input.plan_hash || p.hash() != p.plan_hash {
        return Err(Error::conflict("plan hash mismatch"));
    }
    if p.expires_at <= now() {
        return Err(Error::conflict("plan expired"));
    }
    if p.status != "previewed" {
        return Err(Error::conflict(
            "plan already applied with another idempotency key",
        ));
    }
    Ok(())
}
/// Caller must hold BEGIN IMMEDIATE. Never steals expired holders.
pub(crate) fn acquire(
    conn: &mut SqliteConnection,
    resource: &str,
    holder: &str,
    minimum: i64,
) -> Result<i64, Error> {
    let occupied: Number=sql_query("SELECT COUNT(*) AS n FROM resource_leases WHERE resource_key IN (?,?) AND holder_job_id IS NOT NULL")
        .bind::<Text,_>(GLOBAL_RESOURCE).bind::<Text,_>(resource).get_result(conn)?;
    if occupied.n != 0 {
        return Err(Error::conflict(
            "host write lease held; inspect/reconcile before new writes",
        ));
    }
    let exhausted:Number=sql_query("SELECT COUNT(*) AS n FROM resource_leases WHERE resource_key IN (?,?) AND generation=9223372036854775807")
        .bind::<Text,_>(GLOBAL_RESOURCE).bind::<Text,_>(resource).get_result(conn)?;
    if exhausted.n != 0 {
        return Err(Error::conflict("generation exhausted"));
    }
    for key in [GLOBAL_RESOURCE, resource] {
        sql_query("INSERT INTO resource_leases(resource_key,generation,holder_job_id,lease_expires_at) VALUES(?,?,?,?) ON CONFLICT(resource_key) DO UPDATE SET generation=MAX(resource_leases.generation+1,excluded.generation),holder_job_id=excluded.holder_job_id,lease_expires_at=excluded.lease_expires_at")
            .bind::<Text,_>(key).bind::<BigInt,_>(minimum.max(1)).bind::<Text,_>(holder).bind::<BigInt,_>(now()+LEASE_SECONDS).execute(conn)?;
    }
    let generation: Number =
        sql_query("SELECT generation AS n FROM resource_leases WHERE resource_key=?")
            .bind::<Text, _>(resource)
            .get_result(conn)?;
    Ok(generation.n)
}
pub(crate) fn release(conn: &mut SqliteConnection, holder: &str) -> Result<(), Error> {
    sql_query("UPDATE resource_leases SET holder_job_id=NULL WHERE holder_job_id=?")
        .bind::<Text, _>(holder)
        .execute(conn)?;
    Ok(())
}
pub fn enqueue(
    conn: &mut SqliteConnection,
    actor: i32,
    input: &ApplyInput,
    observed_generation: i64,
    runtime: &crate::limits::Runtime,
) -> Result<Job, Error> {
    conn.immediate_transaction(|conn| {
        if let Some(job)=existing(conn,actor,input)? { return Ok(job); }
        let p=plan(conn,&input.plan_id)?;
        authorize_kind(conn,actor,&p.resource_kind)?;
        check_plan(&p,actor,input)?;
        super::nginx::check_baseline(conn,&p)?;
        super::compose::check_baseline(conn,&p)?;
        let queued: Number = sql_query("SELECT COUNT(*) AS n FROM jobs WHERE state='queued'").get_result(conn)?;
        if queued.n >= runtime.quotas.max_queued_jobs as i64 {
            runtime.reject(&runtime.metrics.queue_rejected_total);
            return Err(Error::new(429,"job queue capacity reached; retry later"));
        }
        let job_id=id("job");
        let operation_id=id("operation");
        let mut action=p.action()?;
        super::compose::attach_secret(conn,&mut action)?;
        let generation=acquire(conn,&action.resource(),&job_id,observed_generation.checked_add(1).ok_or_else(|| Error::conflict("generation exhausted"))?)?;
        let mut request=OperationRequest::new(operation_id.clone(),generation as u64,action);
        request.expected_revision=Some(p.expected_revision.clone());
        request.request_hash=request.compute_hash();
        let intent=audit::begin_intent_with_limits_conn(conn,IntentSpec {
            operation_id:operation_id.clone(),actor_id:Some(actor),request_id:Some(p.change_id.clone()),
            action:request.action.id().into(),resource:Some(request.resource.clone()),
            params:json!({"plan_id":p.plan_id,"job_id":job_id,"generation":generation,"request_hash":request.request_hash}),ip:None,
        }, runtime)?;
        sql_query("INSERT INTO changes(change_id,plan_id,plan_hash,idempotency_key,status,created_by,created_at) VALUES(?,?,?,?,'queued',?,?)")
            .bind::<Text,_>(&p.change_id).bind::<Text,_>(&p.plan_id).bind::<Text,_>(&p.plan_hash)
            .bind::<Text,_>(&input.idempotency_key).bind::<Integer,_>(actor).bind::<BigInt,_>(now()).execute(conn)?;
        sql_query("INSERT INTO jobs(job_id,change_id,operation_id,resource_key,lease_generation,state,detail,request_json,audit_intent_id,created_at,updated_at) VALUES(?,?,?,?,?,'queued','durably queued',?,?,?,?)")
            .bind::<Text,_>(&job_id).bind::<Text,_>(&p.change_id).bind::<Text,_>(&operation_id).bind::<Text,_>(&request.resource)
            .bind::<BigInt,_>(generation).bind::<Text,_>(serde_json::to_string(&request).expect("request"))
            .bind::<BigInt,_>(intent.id).bind::<BigInt,_>(now()).bind::<BigInt,_>(now()).execute(conn)?;
        sql_query("UPDATE change_plans SET status='applied' WHERE plan_id=?").bind::<Text,_>(&p.plan_id).execute(conn)?;
        job(conn,&job_id)
    })
}
fn allowed(from: &str, to: &str) -> bool {
    matches!(
        (from, to),
        ("queued", "claimed" | "cancelled")
            | ("claimed", "running" | "failed" | "unknown")
            | (
                "running",
                "verifying" | "failed" | "unknown" | "compensating" | "needs_attention"
            )
            | ("verifying", "succeeded" | "failed" | "unknown")
            | ("unknown" | "needs_attention", "reconciling")
            | (
                "reconciling",
                "verified_success" | "failed" | "needs_attention" | "unknown" | "compensating"
            )
            | (
                "compensating",
                "compensated" | "needs_attention" | "unknown"
            )
    )
}
pub fn transition(
    conn: &mut SqliteConnection,
    id: &str,
    from: &str,
    to: &str,
    detail: &str,
    result: Option<&str>,
) -> Result<Job, Error> {
    if !allowed(from, to) {
        return Err(Error::conflict("invalid job transition"));
    }
    conn.transaction(|conn| {
        let old=job(conn,id)?;
        if old.state != from { return Err(Error::conflict("job already advanced")); }
        let terminal=matches!(to,"succeeded"|"verified_success"|"failed"|"cancelled"|"compensated");
        if matches!(to,"succeeded"|"verified_success") { super::nginx::commit(conn,&old)?; super::compose::commit(conn,&old)?; }
        sql_query("UPDATE jobs SET state=?,detail=?,result_json=COALESCE(?,result_json),updated_at=?,finished_at=? WHERE job_id=? AND state=?")
            .bind::<Text,_>(to).bind::<Text,_>(detail).bind::<Nullable<Text>,_>(result)
            .bind::<BigInt,_>(now()).bind::<Nullable<BigInt>,_>(terminal.then(now))
            .bind::<Text,_>(id).bind::<Text,_>(from).execute(conn)?;
        sql_query("UPDATE changes SET status=? WHERE change_id=?").bind::<Text,_>(to).bind::<Text,_>(&old.change_id).execute(conn)?;
        if terminal || matches!(to,"unknown"|"needs_attention") {
            let outcome=match to { "succeeded"|"verified_success" => Outcome::Success, "failed"|"compensated"=>Outcome::Failure,"cancelled"=>Outcome::Rejected,_=>Outcome::Unknown };
            audit::complete_intent_conn(conn,&IntentHandle { id:old.audit_intent_id,operation_id:old.operation_id },outcome,None,
                json!({"job_id":id,"state":to,"detail":detail,"cancel_requested":old.cancel_requested!=0}),None)?;
        }
        if terminal { release(conn,id)?; }
        job(conn,id)
    })
}
pub fn claim(conn: &mut SqliteConnection) -> Result<Option<Job>, Error> {
    conn.immediate_transaction(|conn| {
        let next: Option<Job> =
            sql_query("SELECT * FROM jobs WHERE state='queued' ORDER BY created_at LIMIT 1")
                .get_result(conn)
                .optional()?;
        if let Some(next) = next {
            sql_query("UPDATE resource_leases SET lease_expires_at=? WHERE holder_job_id=?")
                .bind::<BigInt, _>(now() + LEASE_SECONDS)
                .bind::<Text, _>(&next.job_id)
                .execute(conn)?;
            Ok(Some(transition(
                conn,
                &next.job_id,
                "queued",
                "claimed",
                "worker claimed",
                None,
            )?))
        } else {
            Ok(None)
        }
    })
}
pub fn cancel(conn: &mut SqliteConnection, id: &str) -> Result<Job, Error> {
    conn.immediate_transaction(|conn| {
        let j=job(conn,id)?;
        if j.state=="queued" { return transition(conn,id,"queued","cancelled","cancelled before dispatch",None); }
        if j.finished_at.is_none() {
            // Do not abort the runner future: wait for confirmed exit and verification.
            sql_query("UPDATE jobs SET cancel_requested=1,detail='cancellation requested; waiting for runner exit and verification',updated_at=? WHERE job_id=?")
                .bind::<BigInt,_>(now()).bind::<Text,_>(id).execute(conn)?;
        }
        job(conn,id)
    })
}
pub fn recover_expired(conn: &mut SqliteConnection, runtime: &crate::limits::Runtime) -> Result<(), Error> {
    let recovered = conn.immediate_transaction(|conn| {
        let jobs:Vec<Job>=sql_query("SELECT j.* FROM jobs j JOIN resource_leases l ON l.resource_key=j.resource_key AND l.holder_job_id=j.job_id WHERE j.state IN ('claimed','running','verifying','reconciling','compensating') AND l.lease_expires_at<=?")
            .bind::<BigInt,_>(now()).load(conn)?;
        let count = jobs.len();
        for j in jobs { transition(conn,&j.job_id,&j.state,"unknown","worker lease expired; inspect original operation only",None)?; }
        Ok::<_, Error>(count)
    })?;
    runtime.metrics.lease_expired_total.fetch_add(recovered as u64, std::sync::atomic::Ordering::Relaxed);
    Ok(())
}

pub(crate) fn enabled(conn: &mut SqliteConnection) -> Result<bool, Error> {
    let count: Number =
        sql_query("SELECT COUNT(*) AS n FROM resource_leases WHERE resource_key='host:mutating'")
            .get_result(conn)?;
    Ok(count.n != 0)
}
