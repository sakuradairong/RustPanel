//! Self-service sessions; management identifiers are hashes, never JWTs.
use crate::{
    api::{
        auth::{session_ttl_seconds, AuthUser},
        ResponseStructure,
    },
    errors::common::CommonError,
    service::{db::DBPool, global::CONF, sessions},
};
use actix_web::{web, Error, HttpResponse};

pub async fn list(user: AuthUser, pool: web::Data<DBPool>) -> Result<HttpResponse, Error> {
    let rows = web::block(move || {
        let mut conn = pool
            .get()
            .map_err(|_| CommonError::ServiceUnavailable("Session store unavailable".into()))?;
        sessions::list_active(&mut conn, user.id, &user.jti)
    })
    .await??;
    Ok(HttpResponse::Ok()
        .insert_header(("Cache-Control", "no-store"))
        .json(serde_json::json!({"success":true,"code":200,"data":rows})))
}

pub async fn revoke(
    user: AuthUser,
    pool: web::Data<DBPool>,
    id: web::Path<String>,
) -> Result<HttpResponse, Error> {
    let found = web::block(move || {
        let mut conn = pool
            .get()
            .map_err(|_| CommonError::ServiceUnavailable("Session store unavailable".into()))?;
        sessions::revoke_owned(&mut conn, &user, &id)
    })
    .await??;
    if !found {
        return Ok(HttpResponse::NotFound().finish());
    }
    Ok(HttpResponse::NoContent().finish())
}

pub async fn rotate(user: AuthUser, pool: web::Data<DBPool>) -> Result<HttpResponse, Error> {
    let (next, token) = web::block(move || {
        let mut conn = pool
            .get()
            .map_err(|_| CommonError::ServiceUnavailable("Session store unavailable".into()))?;
        sessions::rotate(&mut conn, &user, session_ttl_seconds())
    })
    .await??;
    Ok(HttpResponse::Ok()
        .insert_header(("Cache-Control", "no-store"))
        .cookie(super::login::token_cookie(token.clone(), crate::service::bind_policy::cookie_secure_recommended(&CONF.app.host)))
        .json(ResponseStructure {
            success: true, code: 200, message: "success".to_owned(),
            data: Some(serde_json::json!({"jti":sessions::hash_jti(&next.jti), "expires_at_unix":next.expires_at_unix, "token":token})),
        }))
}
