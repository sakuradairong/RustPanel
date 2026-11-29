//! Changes/Jobs HTTP adapters. Authorization remains independent of UI visibility.
use crate::{
    api::auth::AuthUser,
    changes::{ApplyInput, Changes, Error, PreviewInput},
    service::{db::DBPool, rbac},
};
use actix_web::{web, HttpResponse};

fn engine<'a>(
    user: &AuthUser,
    pool: &DBPool,
    engine: &'a Option<web::Data<Changes>>,
) -> Result<&'a Changes, actix_web::Error> {
    rbac::require_perm(pool, user, rbac::PERM_SERVICE_WRITE)?;
    engine
        .as_ref()
        .map(|data| data.get_ref())
        .ok_or_else(|| Error::new(503, "Changes requires a configured socket runner").into())
}
pub async fn preview(
    user: AuthUser,
    pool: web::Data<DBPool>,
    jobs: Option<web::Data<Changes>>,
    input: web::Json<PreviewInput>,
) -> Result<HttpResponse, actix_web::Error> {
    Ok(HttpResponse::Ok().json(
        engine(&user, &pool, &jobs)?
            .preview(user.id, input.into_inner())
            .await?
            .view(),
    ))
}
pub async fn apply(
    user: AuthUser,
    pool: web::Data<DBPool>,
    jobs: Option<web::Data<Changes>>,
    input: web::Json<ApplyInput>,
) -> Result<HttpResponse, actix_web::Error> {
    let job = engine(&user, &pool, &jobs)?
        .apply(user.id, input.into_inner())
        .await?;
    Ok(HttpResponse::Accepted()
        .append_header(("Location", format!("/api/v1/jobs/{}", job.job_id)))
        .json(job))
}
pub async fn get_change(
    user: AuthUser,
    pool: web::Data<DBPool>,
    jobs: Option<web::Data<Changes>>,
    id: web::Path<String>,
) -> Result<HttpResponse, actix_web::Error> {
    Ok(HttpResponse::Ok().json(
        engine(&user, &pool, &jobs)?
            .get_change(user.id, id.into_inner())
            .await?,
    ))
}
pub async fn get_job(
    user: AuthUser,
    pool: web::Data<DBPool>,
    jobs: Option<web::Data<Changes>>,
    id: web::Path<String>,
) -> Result<HttpResponse, actix_web::Error> {
    Ok(HttpResponse::Ok().json(
        engine(&user, &pool, &jobs)?
            .get_job(user.id, id.into_inner())
            .await?,
    ))
}
pub async fn reconcile(
    user: AuthUser,
    pool: web::Data<DBPool>,
    jobs: Option<web::Data<Changes>>,
    id: web::Path<String>,
) -> Result<HttpResponse, actix_web::Error> {
    Ok(HttpResponse::Ok().json(
        engine(&user, &pool, &jobs)?
            .reconcile(user.id, id.into_inner())
            .await?,
    ))
}
pub async fn cancel(
    user: AuthUser,
    pool: web::Data<DBPool>,
    jobs: Option<web::Data<Changes>>,
    id: web::Path<String>,
) -> Result<HttpResponse, actix_web::Error> {
    let job = engine(&user, &pool, &jobs)?
        .cancel(user.id, id.into_inner())
        .await?;
    if job.finished_at.is_some() {
        Ok(HttpResponse::Ok().json(job))
    } else {
        Ok(HttpResponse::Accepted().json(job))
    }
}
