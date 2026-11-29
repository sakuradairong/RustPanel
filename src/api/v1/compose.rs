//! Project-scoped credentials; deployment uses the existing Changes API.
use crate::{
    api::auth::AuthUser,
    changes::Error,
    secrets::MasterKey,
    service::{db::DBPool, rbac},
};
use actix_web::{web, HttpResponse};
use serde::Deserialize;
use zeroize::Zeroize;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialInput {
    password: String,
}
impl Drop for CredentialInput {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}
pub async fn credential(
    user: AuthUser,
    pool: web::Data<DBPool>,
    key: Option<web::Data<MasterKey>>,
    project: web::Path<String>,
    body: web::Json<CredentialInput>,
) -> Result<HttpResponse, actix_web::Error> {
    rbac::require_perm(pool.get_ref(), &user, rbac::PERM_DOCKER_WRITE)?;
    if !crate::compose::project_id(&project)
        || body.password.len() < 16
        || body.password.len() > 128
        || !body.password.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(Error::new(
            400,
            "project and 16–128 printable ASCII credential required",
        )
        .into());
    }
    let key = match key {
        Some(k) => k.get_ref().clone(),
        None => MasterKey::from_environment()
            .map_err(|_| Error::new(503, "business KEK unavailable"))?,
    };
    let body = body.into_inner();
    let project = project.into_inner();
    let (secret_id, secret_ref) = web::block(move || {
        crate::secrets::business::store(
            pool.get_ref(),
            &key,
            user.id,
            "postgres",
            &format!("compose/{project}"),
            body.password.as_bytes(),
        )
    })
    .await
    .map_err(|_| Error::new(503, "credential worker unavailable"))??;
    Ok(HttpResponse::Created()
        .json(serde_json::json!({"secret_id":secret_id,"secret_ref":secret_ref})))
}
