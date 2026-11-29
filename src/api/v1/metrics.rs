//! Authenticated operations metrics. Fixed keys, numeric aggregates only.
use crate::{
    api::auth::AuthUser,
    errors::common::CommonError,
    limits,
    service::{db::DBPool, rbac},
};
use actix_web::{web, HttpRequest, HttpResponse};
use diesel::{sql_query, sql_types::BigInt, RunQueryDsl};

pub async fn get(
    user: AuthUser,
    req: HttpRequest,
    pool: web::Data<DBPool>,
) -> Result<HttpResponse, actix_web::Error> {
    let (queued, backlog) = web::block(move || {
        rbac::require_perm(&pool, &user, rbac::PERM_USER_ADMIN)?;
        let mut conn = pool.get().map_err(|_| CommonError::ServiceUnavailable("Metrics database unavailable".into()))?;
        #[derive(diesel::QueryableByName)]
        struct Counts { #[diesel(sql_type=BigInt)] queued: i64, #[diesel(sql_type=BigInt)] backlog: i64 }
        let c: Counts = sql_query("SELECT (SELECT COUNT(*) FROM jobs WHERE state='queued') AS queued, (SELECT COUNT(*) FROM audit_outbox WHERE delivered_at IS NULL) AS backlog").get_result(&mut conn).map_err(|_| CommonError::ServiceUnavailable("Metrics database unavailable".into()))?;
        Ok::<_, CommonError>((c.queued, c.backlog))
    }).await??;
    let runtime = limits::for_request(&req);
    let m = &runtime.metrics;
    Ok(HttpResponse::Ok().insert_header(("Cache-Control", "no-store")).json(serde_json::json!({
        "requests_total":limits::read(&m.requests_total), "request_duration_us_total":limits::read(&m.request_duration_us_total),
        "queued_jobs":queued, "audit_backlog":backlog, "lease_expired_total":limits::read(&m.lease_expired_total),
        "runner_rejected_total":limits::read(&m.runner_rejected_total), "backup_failed_total":limits::read(&m.backup_failed_total),
        "sse_active":runtime.sse_active(), "sse_dropped_total":limits::read(&m.sse_dropped_total),
        "overload_rejected_total":limits::read(&m.overload_rejected_total), "queue_rejected_total":limits::read(&m.queue_rejected_total),
        "password_rejected_total":limits::read(&m.password_rejected_total), "sse_rejected_total":limits::read(&m.sse_rejected_total), "audit_rejected_total":limits::read(&m.audit_rejected_total)
    })))
}
