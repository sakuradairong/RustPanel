//! Session-bound single-use tickets and durable, bounded Job event replay.
use crate::{
    api::{auth::AuthUser, ResponseStructure},
    changes::{store, Error},
    errors::common::CommonError,
    limits,
    service::{
        db::DBPool,
        sse_stream,
        sse_tickets::{self, StreamIdentity, JOBS_STREAM},
    },
};
use actix_web::{web, HttpRequest, HttpResponse};
use std::{collections::HashMap, sync::Arc, time::Duration};

pub async fn ticket(
    user: AuthUser,
    pool: web::Data<DBPool>,
    body: web::Json<crate::api::v1::monitor::TicketBody>,
) -> Result<HttpResponse, actix_web::Error> {
    if body.stream != JOBS_STREAM {
        return Err(CommonError::BadRequest("Unsupported SSE stream".into()).into());
    }
    let identity = StreamIdentity::from(&user);
    let (ticket, expires_in) = web::block(move || {
        let mut c = pool
            .get()
            .map_err(|_| CommonError::ServiceUnavailable("SSE ticket store unavailable".into()))?;
        sse_tickets::issue_ticket(
            &mut c,
            &identity,
            JOBS_STREAM,
            sse_tickets::DEFAULT_TTL_SECS,
        )
    })
    .await??;
    Ok(ResponseStructure::ok(
        serde_json::json!({"ticket":ticket,"stream":JOBS_STREAM,"expires_in":expires_in}),
    ))
}
pub async fn stream(
    req: HttpRequest,
    pool: web::Data<DBPool>,
    id: web::Path<String>,
) -> Result<HttpResponse, actix_web::Error> {
    let params = web::Query::<HashMap<String, String>>::from_query(req.query_string())?;
    if params.contains_key("token") {
        return Err(CommonError::Unauthorized(
            "Use a one-time SSE ticket; query tokens are forbidden".into(),
        )
        .into());
    }
    let ticket = params
        .get("ticket")
        .filter(|s| s.len() <= 128)
        .ok_or_else(|| CommonError::Unauthorized("SSE ticket required".into()))?
        .clone();
    // EventSource sends Last-Event-ID on reconnect; it supersedes the initial URL cursor.
    let cursor = if let Some(header) = req.headers().get("Last-Event-ID") {
        header
            .to_str()
            .map_err(|_| Error::new(400, "invalid event cursor"))?
    } else {
        params.get("after_seq").map(String::as_str).unwrap_or("0")
    };
    if cursor.is_empty() || !cursor.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::new(400, "invalid event cursor").into());
    }
    let cursor = cursor
        .parse::<i64>()
        .map_err(|_| Error::new(400, "invalid event cursor"))?;
    let id = id.into_inner();
    let runtime = limits::for_request(&req);
    let check_pool = pool.clone();
    let check_id = id.clone();
    let check_runtime = runtime.clone();
    let (identity, permit) = web::block(move || {
        let mut c = check_pool
            .get()
            .map_err(|_| Error::new(503, "SSE store unavailable"))?;
        // Consume is atomic and stream-bound; failing authorization never opens a body.
        let identity = sse_tickets::consume_ticket(&mut c, &ticket, JOBS_STREAM).map_err(|e| {
            use actix_web::ResponseError;
            Error::new(e.error_response().status().as_u16(), e.to_string())
        })?;
        store::authorize_job(&mut c, identity.user_id, &check_id)?;
        let permit = check_runtime.sse_permit(identity.user_id).map_err(|_| {
            Error::new(
                429,
                "SSE connection capacity reached; request a new ticket and retry later",
            )
        })?;
        Ok::<_, Error>((identity, permit))
    })
    .await??;
    let stream_runtime = runtime.clone();
    Ok(sse_stream::response(runtime, permit, move |tx| {
        produce(
            pool.get_ref().clone(),
            identity,
            id,
            cursor,
            stream_runtime,
            tx,
        )
    }))
}
async fn produce(
    pool: DBPool,
    identity: StreamIdentity,
    id: String,
    mut cursor: i64,
    runtime: Arc<limits::Runtime>,
    mut tx: sse_stream::Sender,
) {
    let mut changes = crate::service::sessions::subscribe_changes();
    let mut timer = tokio::time::interval(Duration::from_millis(runtime.quotas.sse_poll_ms));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            _ = changes.changed() => (),
            _ = timer.tick() => (),
        }
        if tx.is_closed() {
            return;
        }
        let (p, i, j) = (pool.clone(), identity.clone(), id.clone());
        let limit = runtime.quotas.sse_buffer_events;
        let guard = tx.work_guard();
        let read = tokio::task::spawn_blocking(move || {
            let _guard = guard;
            let mut c = p.get().map_err(|_| ())?;
            sse_tickets::validate_stream(&mut c, &i, JOBS_STREAM).map_err(|_| ())?;
            let events =
                store::events_after(&mut c, i.user_id, &j, cursor, limit).map_err(|_| ())?;
            Ok::<_, ()>(events)
        })
        .await;
        let events = match read {
            Ok(Ok(v)) => v,
            _ => {
                tx.revoke();
                return;
            }
        };
        if changes.has_changed().unwrap_or(true) { continue; }
        if events.is_empty() && !tx.send(": heartbeat\n\n") {
            return;
        }
        for event in events {
            cursor = event.sequence;
            let payload = serde_json::to_string(&event).expect("typed event");
            if !tx.send(format!("id: {cursor}\nevent: job\ndata: {payload}\n\n")) {
                return;
            }
        }
    }
}
