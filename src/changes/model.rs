use crate::privileged::{Action, SystemctlVerb};
use actix_web::{http::StatusCode, HttpResponse, ResponseError};
use diesel::{
    sql_types::{BigInt, Integer, Nullable, Text},
    QueryableByName,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Debug)]
pub struct Error {
    pub status: u16,
    pub message: String,
}
impl Error {
    pub fn new(status: u16, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
    pub fn conflict(message: &str) -> Self {
        Self::new(409, message)
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for Error {}
impl From<diesel::result::Error> for Error {
    fn from(e: diesel::result::Error) -> Self {
        if matches!(e, diesel::result::Error::NotFound) {
            Self::new(404, "change or job not found")
        } else {
            log::error!("changes database: {e}");
            Self::new(503, "control database unavailable")
        }
    }
}
impl From<crate::audit::AuditError> for Error {
    fn from(e: crate::audit::AuditError) -> Self {
        log::error!("changes audit: {e}");
        Self::new(503, "audit unavailable")
    }
}
impl From<crate::privileged::protocol::ProtocolError> for Error {
    fn from(e: crate::privileged::protocol::ProtocolError) -> Self {
        Self::new(e.http_status(), e.to_string())
    }
}
impl ResponseError for Error {
    fn status_code(&self) -> StatusCode {
        StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
    }
    fn error_response(&self) -> HttpResponse {
        HttpResponse::build(self.status_code())
            .json(json!({"success":false,"message":self.message}))
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreviewInput {
    pub resource_id: String,
    pub action_kind: String,
}
impl PreviewInput {
    pub fn action(&self) -> Result<Action, Error> {
        crate::privileged::validate::validate_unit(&self.resource_id)
            .map_err(|e| Error::new(400, e.message()))?;
        if !self.resource_id.ends_with(".service") {
            return Err(Error::new(400, "canonical .service unit required"));
        }
        let verb = match self.action_kind.as_str() {
            "start" => SystemctlVerb::Start,
            "stop" => SystemctlVerb::Stop,
            "restart" => SystemctlVerb::Restart,
            _ => return Err(Error::new(400, "supported actions: start, stop, restart")),
        };
        Ok(Action::Systemctl {
            verb,
            unit: Some(self.resource_id.clone()),
        })
    }
}
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyInput {
    pub plan_id: String,
    pub plan_hash: String,
    pub idempotency_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, QueryableByName)]
pub struct Plan {
    #[diesel(sql_type = Text)]
    pub plan_id: String,
    #[diesel(sql_type = Text)]
    pub change_id: String,
    #[diesel(sql_type = Text)]
    pub resource_kind: String,
    #[diesel(sql_type = Text)]
    pub resource_id: String,
    #[diesel(sql_type = Text)]
    pub action_kind: String,
    #[diesel(sql_type = Text)]
    pub expected_revision: String,
    #[diesel(sql_type = Text)]
    pub plan_hash: String,
    #[diesel(sql_type = Text)]
    pub redacted_steps_json: String,
    #[diesel(sql_type = Text)]
    pub preconditions_json: String,
    #[diesel(sql_type = Text)]
    pub rollback_kind: String,
    #[diesel(sql_type = BigInt)]
    pub expires_at: i64,
    #[diesel(sql_type = Text)]
    pub status: String,
    #[diesel(sql_type = Integer)]
    pub created_by: i32,
    #[diesel(sql_type = BigInt)]
    pub created_at: i64,
}
impl Plan {
    pub fn hash(&self) -> String {
        crate::privileged::protocol::digest(
            &serde_json::to_vec(&(
                1,
                &self.plan_id,
                &self.change_id,
                &self.resource_kind,
                &self.resource_id,
                &self.action_kind,
                &self.expected_revision,
                &self.redacted_steps_json,
                &self.preconditions_json,
                &self.rollback_kind,
                self.expires_at,
                self.created_by,
                self.created_at,
            ))
            .expect("typed plan"),
        )
    }
    pub fn action(&self) -> Result<Action, Error> {
        if self.resource_kind == "compose_project" {
            let pre: super::compose::Preconditions = serde_json::from_str(&self.preconditions_json)
                .map_err(|_| Error::new(503, "invalid stored Compose plan"))?;
            return Ok(Action::Compose {
                project: self.resource_id.clone(),
                verb: crate::compose::ComposeVerb::parse(&self.action_kind)
                    .map_err(|e| Error::new(503, e))?,
                spec: pre.spec,
                secret: None,
            });
        }
        if self.resource_kind == "nginx_site" {
            let pre: super::nginx::Preconditions =
                serde_json::from_str(&self.preconditions_json)
                    .map_err(|_| Error::new(503, "invalid stored Nginx plan"))?;
            if self.action_kind != "nginx_publish" || pre.observation_hash != self.expected_revision
            {
                return Err(Error::new(503, "inconsistent stored Nginx plan"));
            }
            return Ok(Action::NginxPublish {
                site: self.resource_id.clone(),
                spec: pre.spec,
            });
        }
        PreviewInput {
            resource_id: self.resource_id.clone(),
            action_kind: self.action_kind.clone(),
        }
        .action()
    }
    pub fn view(&self) -> Value {
        let mut value = serde_json::to_value(self).expect("plan");
        value.as_object_mut().unwrap().remove("redacted_steps_json");
        value.as_object_mut().unwrap().remove("preconditions_json");
        value["redacted_steps"] =
            serde_json::from_str(&self.redacted_steps_json).unwrap_or(Value::Null);
        value["preconditions"] =
            serde_json::from_str(&self.preconditions_json).unwrap_or(Value::Null);
        value
    }
}
#[derive(Debug, Clone, Serialize, QueryableByName)]
pub struct Job {
    #[diesel(sql_type = Text)]
    pub job_id: String,
    #[diesel(sql_type = Text)]
    pub change_id: String,
    #[diesel(sql_type = Text)]
    pub operation_id: String,
    #[diesel(sql_type = Text)]
    pub resource_key: String,
    #[diesel(sql_type = BigInt)]
    pub lease_generation: i64,
    #[diesel(sql_type = Text)]
    pub state: String,
    #[diesel(sql_type = Text)]
    pub detail: String,
    #[diesel(sql_type = Nullable<Text>)]
    pub result_json: Option<String>,
    #[serde(skip)]
    #[diesel(sql_type = Text)]
    pub request_json: String,
    #[diesel(sql_type = Integer)]
    pub cancel_requested: i32,
    #[serde(skip)]
    #[diesel(sql_type = BigInt)]
    pub audit_intent_id: i64,
    #[diesel(sql_type = BigInt)]
    pub created_at: i64,
    #[diesel(sql_type = BigInt)]
    pub updated_at: i64,
    #[diesel(sql_type = Nullable<BigInt>)]
    pub finished_at: Option<i64>,
}
#[derive(Serialize, QueryableByName)]
pub struct Event {
    #[diesel(sql_type = BigInt)]
    pub sequence: i64,
    #[diesel(sql_type = Text)]
    pub state: String,
    #[diesel(sql_type = Text)]
    pub detail: String,
    #[diesel(sql_type = BigInt)]
    pub created_at: i64,
}
pub fn now() -> i64 {
    chrono::Utc::now().timestamp()
}
pub fn id(prefix: &str) -> String {
    format!("{prefix}-{}", crate::privileged::runner::new_operation_id())
}
