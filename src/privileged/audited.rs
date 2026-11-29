//! Run privileged actions only after a durable audit intent is recorded.
use serde_json::{json, Value};

use crate::audit::{self, IntentSpec, Outcome};
use crate::service::db::DBPool;

use super::action::Action;
use super::runner::{self, RunnerError, RunnerRequest, RunnerResult};

#[derive(Debug)]
pub enum AuditedError {
    Audit(audit::AuditError),
    Runner(RunnerError),
}

impl AuditedError {
    pub fn error_response(&self) -> actix_web::HttpResponse {
        use actix_web::ResponseError;
        match self {
            Self::Runner(err) => err.error_response(),
            Self::Audit(err) => {
                let code = if matches!(err, audit::AuditError::Rejected(_)) {
                    403
                } else {
                    503
                };
                actix_web::HttpResponse::build(actix_web::http::StatusCode::from_u16(code).unwrap())
                    .json(serde_json::json!({"success": false, "code": code, "message": err.message()}))
            }
        }
    }
    pub fn message(&self) -> String {
        match self {
            Self::Audit(e) => e.message().to_string(),
            Self::Runner(e) => e.message(),
        }
    }

    pub fn is_rejected(&self) -> bool {
        match self {
            Self::Audit(audit::AuditError::Rejected(_)) => true,
            Self::Audit(audit::AuditError::Unavailable(_)) => false,
            Self::Runner(e) => e.is_rejected(),
        }
    }

    pub fn is_unavailable(&self) -> bool {
        matches!(self, Self::Audit(audit::AuditError::Unavailable(_)))
    }
}

fn action_params(action: &Action) -> Value {
    match action {
        Action::Compose {project,verb,spec,..} => json!({"project":project,"verb":verb,"spec_hash":spec.hash()}),
        Action::NginxPublish { site, spec } => json!({"site":site,"spec_hash":spec.spec_hash()}),
        Action::IptablesList => json!({}),
        Action::UfwStatus => json!({}),
        Action::IptablesAppend { chain, args } => json!({"chain": chain, "args": args}),
        Action::IptablesDelete { chain, num } => json!({"chain": chain, "num": num}),
        Action::IptablesAllowPort {
            port,
            protocol,
            jump,
        } => json!({"port": port, "protocol": protocol, "jump": jump}),
        Action::Systemctl { verb, unit } => json!({"verb": verb.as_str(), "unit": unit}),
    }
}

fn resource_for(action: &Action) -> Option<String> {
    Some(action.resource())
}

/// Persist intent → execute → record outcome/outbox. Intent failure refuses execution.
pub async fn execute_audited(
    pool: &DBPool,
    actor_id: Option<i32>,
    action: Action,
) -> Result<RunnerResult, AuditedError> {
    let req = RunnerRequest {
        operation_id: runner::new_operation_id(),
        actor_id,
        job_id: None,
        action: action.clone(),
    };
    let mut params = action_params(&action);
    #[cfg(target_os = "linux")]
    if let Ok(super::dispatch::ExecutionMode::Socket { generation, .. }) =
        super::dispatch::ExecutionMode::from_env()
    {
        let request = super::protocol::OperationRequest::new(
            req.operation_id.clone(),
            generation,
            action.clone(),
        );
        params["generation"] = generation.into();
        params["request_hash"] = request.request_hash.into();
    }
    let spec = IntentSpec {
        operation_id: req.operation_id.clone(),
        actor_id,
        request_id: None,
        action: action.id().to_string(),
        resource: resource_for(&action),
        params,
        ip: None,
    };
    #[cfg(target_os = "linux")]
    let reserved = matches!(
        super::dispatch::ExecutionMode::from_env(),
        Ok(super::dispatch::ExecutionMode::Socket { .. })
    ) && !matches!(
        &action,
        Action::IptablesList
            | Action::UfwStatus
            | Action::Systemctl {
                verb: super::SystemctlVerb::Status | super::SystemctlVerb::ListUnits,
                ..
            }
    );
    #[cfg(not(target_os = "linux"))]
    let reserved = false;
    let mut conn = pool.get().map_err(|_| {
        AuditedError::Audit(audit::AuditError::Unavailable(
            "audit database unavailable".into(),
        ))
    })?;
    #[cfg(target_os = "linux")]
    let reserved = reserved
        && crate::changes::store::enabled(&mut conn)
            .map_err(|e| AuditedError::Audit(audit::AuditError::Unavailable(e.to_string())))?;
    let intent = conn
        .immediate_transaction::<_, AuditedTransactionError, _>(|conn| {
            #[cfg(target_os = "linux")]
            if reserved {
                crate::changes::store::acquire(conn, &action.resource(), &req.operation_id, 1)
                    .map_err(AuditedTransactionError::Lease)?;
            }
            audit::begin_intent_conn(conn, spec).map_err(AuditedTransactionError::Audit)
        })
        .map_err(AuditedTransactionError::into_audited)?;
    drop(conn);
    let holder = req.operation_id.clone();
    let executed = runner::execute(req).await;
    #[cfg(target_os = "linux")]
    if reserved && !executed.as_ref().is_err_and(|error| error.is_unknown()) {
        let mut conn = pool.get().map_err(|_| {
            AuditedError::Audit(audit::AuditError::Unavailable(
                "lease database unavailable".into(),
            ))
        })?;
        crate::changes::store::release(&mut conn, &holder)
            .map_err(|e| AuditedError::Audit(audit::AuditError::Unavailable(e.to_string())))?;
    }
    match executed {
        Ok(result) => {
            let outcome = if result.exit_code == Some(0) {
                Outcome::Success
            } else {
                Outcome::Failure
            };
            if let Err(audit_err) = audit::complete_intent(
                pool,
                &intent,
                outcome,
                result.exit_code,
                json!({
                    "stdout": result.stdout,
                    "stderr": result.stderr,
                }),
                Some(result.duration_ms as i64),
            ) {
                // The action already ran; report loudly instead of dropping
                // the outcome. The stale-intent reconciliation records an
                // unknown outcome if this write truly failed; do not retry the action.
                crate::log_error!(
                    target: "audit",
                    "audit completion failed for {}: {}",
                    intent.operation_id,
                    audit_err.message()
                );
                return Err(AuditedError::Audit(audit_err));
            }
            Ok(result)
        }
        Err(RunnerError::TimedOut { action, timeout_ms }) => {
            if let Err(audit_err) = audit::complete_intent(
                pool,
                &intent,
                Outcome::Timeout,
                None,
                json!({"timeout_ms": timeout_ms}),
                Some(timeout_ms as i64),
            ) {
                crate::log_error!(
                    target: "audit",
                    "audit completion failed for {}: {}",
                    intent.operation_id,
                    audit_err.message()
                );
            }
            Err(AuditedError::Runner(RunnerError::TimedOut {
                action,
                timeout_ms,
            }))
        }
        Err(err) => {
            let outcome = if err.is_unknown() {
                Outcome::Unknown
            } else if err.is_rejected() {
                Outcome::Rejected
            } else {
                Outcome::Failure
            };
            if let Err(audit_err) = audit::complete_intent(
                pool,
                &intent,
                outcome,
                None,
                json!({"error": err.message()}),
                None,
            ) {
                crate::log_error!(
                    target: "audit",
                    "audit completion failed for {}: {}",
                    intent.operation_id,
                    audit_err.message()
                );
            }
            Err(AuditedError::Runner(err))
        }
    }
}

// Shared with Jobs so the compatibility HTTP write routes cannot bypass its leases.
#[derive(Debug)]
enum AuditedTransactionError {
    Database(diesel::result::Error),
    Audit(audit::AuditError),
    #[cfg(target_os = "linux")]
    Lease(crate::changes::Error),
}
impl From<diesel::result::Error> for AuditedTransactionError {
    fn from(error: diesel::result::Error) -> Self {
        Self::Database(error)
    }
}
impl AuditedTransactionError {
    fn into_audited(self) -> AuditedError {
        match self {
            Self::Audit(error) => AuditedError::Audit(error),
            Self::Database(error) => {
                AuditedError::Audit(audit::AuditError::Unavailable(error.to_string()))
            }
            #[cfg(target_os = "linux")]
            Self::Lease(error) if error.status == 409 => {
                AuditedError::Runner(RunnerError::Protocol {
                    operation_id: String::new(),
                    error: super::protocol::ProtocolError::new(
                        super::protocol::ErrorCode::ResourceBlocked,
                        error.message,
                    ),
                    uncertain: false,
                })
            }
            #[cfg(target_os = "linux")]
            Self::Lease(error) => {
                AuditedError::Audit(audit::AuditError::Unavailable(error.to_string()))
            }
        }
    }
}
