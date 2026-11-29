//! V1: bounded, length-prefixed JSON. No implicit version compatibility or actor claims.
use std::{future::Future, io, time::Duration};

use crypto::{digest::Digest, sha2::Sha256};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::Action;

pub const SUPPORTED_VERSIONS: &[u16] = &[1];
pub const MAX_REQUEST_BYTES: usize = 16 * 1024;
pub const MAX_OUTPUT_BYTES: usize = 64 * 1024;
// JSON can escape every output byte as six bytes; leave room for result metadata.
pub const MAX_RESPONSE_BYTES: usize = MAX_OUTPUT_BYTES * 6 + 4096;
pub const MAX_TIMEOUT_MS: u64 = 60_000;
pub const IO_TIMEOUT_MS: u64 = 2_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    VersionMismatch,
    Unauthorized,
    InvalidRequest,
    TooLarge,
    Deadline,
    PolicyDenied,
    Conflict,
    StaleGeneration,
    ResourceBlocked,
    JournalUnavailable,
    Overloaded,
    Transport,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProtocolError {
    pub code: ErrorCode,
    pub message: String,
}
impl ProtocolError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
    /// HTTP adapters can preserve conflict / overload semantics without guessing text.
    pub fn http_status(&self) -> u16 {
        match self.code {
            ErrorCode::Conflict | ErrorCode::StaleGeneration | ErrorCode::ResourceBlocked => 409,
            ErrorCode::Unauthorized | ErrorCode::PolicyDenied => 403,
            ErrorCode::TooLarge => 413,
            ErrorCode::Deadline => 408,
            ErrorCode::JournalUnavailable | ErrorCode::Overloaded | ErrorCode::Transport => 503,
            _ => 400,
        }
    }
}
impl std::fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}: {}", self.code, self.message)
    }
}
impl std::error::Error for ProtocolError {}

pub fn negotiate(versions: &[u16]) -> Result<u16, ProtocolError> {
    SUPPORTED_VERSIONS
        .iter()
        .rev()
        .find(|v| versions.contains(v))
        .copied()
        .ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::VersionMismatch,
                "no explicitly supported common version",
            )
        })
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    pub supported_versions: Vec<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OperationRequest {
    pub operation_id: String,
    pub request_hash: String,
    pub resource: String,
    pub generation: u64,
    pub action: Action,
    pub timeout_ms: u64,
    pub output_limit: usize,
    /// Checked host extension: old V1 servers reject this field, never downgrade.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<String>,
}
impl OperationRequest {
    pub fn new(operation_id: String, generation: u64, action: Action) -> Self {
        let mut request = Self {
            operation_id,
            request_hash: String::new(),
            resource: resource_for(&action),
            generation,
            timeout_ms: action.timeout_ms().min(MAX_TIMEOUT_MS),
            output_limit: action.output_limit().min(MAX_OUTPUT_BYTES),
            action,
            expected_revision: None,
        };
        request.request_hash = request.compute_hash();
        request
    }
    /// Canonical typed V1 representation, independent of JSON object key order.
    pub fn compute_hash(&self) -> String {
        let bytes = serde_json::to_vec(&(
            1u16,
            &self.operation_id,
            &self.resource,
            self.generation,
            &self.action,
            self.timeout_ms,
            self.output_limit,
        ))
        .expect("typed request serialization");
        match &self.expected_revision {
            Some(revision) => {
                let domain = if matches!(self.action, Action::NginxPublish { .. }) {
                    "nginx-checked-v1"
                } else if matches!(self.action, Action::Compose { .. }) {
                    "compose-checked-v1"
                } else {
                    "systemd-checked-v1"
                };
                digest(&serde_json::to_vec(&(domain, bytes, revision)).expect("typed hash"))
            }
            None => digest(&bytes),
        }
    }
    pub fn check(&self) -> Result<(), ProtocolError> {
        check_id(&self.operation_id)?;
        if let Some(revision) = &self.expected_revision {
            if revision.len() != 64
                || !revision.bytes().all(|b| b.is_ascii_hexdigit())
                || !matches!(
                    self.action,
                    Action::Systemctl {
                        verb: super::SystemctlVerb::Start
                            | super::SystemctlVerb::Stop
                            | super::SystemctlVerb::Restart,
                        unit: Some(_)
                    } | Action::NginxPublish { .. } | Action::Compose { .. }
                )
            {
                return Err(ProtocolError::new(
                    ErrorCode::InvalidRequest,
                    "invalid checked host request",
                ));
            }
        }
        if self.generation == 0
            || self.resource != resource_for(&self.action)
            || self.request_hash != self.compute_hash()
        {
            return Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                "invalid generation, resource or request hash",
            ));
        }
        if self.timeout_ms == 0
            || self.timeout_ms > MAX_TIMEOUT_MS
            || self.output_limit == 0
            || self.output_limit > MAX_OUTPUT_BYTES
        {
            return Err(ProtocolError::new(
                ErrorCode::TooLarge,
                "deadline or output budget exceeds protocol bounds",
            ));
        }
        if serde_json::to_vec(self).map_err(json_error)?.len() + 128 > MAX_REQUEST_BYTES {
            return Err(ProtocolError::new(
                ErrorCode::TooLarge,
                "request exceeds protocol bounds",
            ));
        }
        Ok(())
    }
}
pub fn resource_for(action: &Action) -> String {
    action.resource()
}
pub fn check_id(id: &str) -> Result<(), ProtocolError> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
    {
        return Err(ProtocolError::new(
            ErrorCode::InvalidRequest,
            "invalid operation id",
        ));
    }
    Ok(())
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NginxObservation {
    pub site: String,
    pub exists: bool,
    pub observed_hash: String,
    pub content: String,
    pub source: String,
    pub generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NginxEvidence {
    pub site: String,
    pub before_hash: String,
    /// Actual final disk hash; None when it cannot be safely observed.
    pub after_hash: Option<String>,
    pub spec_hash: String,
    pub stages: Vec<String>,
    pub probe_verified: bool,
    pub configuration_only: bool,
}
pub(crate) fn digest(bytes: &[u8]) -> String {
    let mut sha = Sha256::new();
    sha.input(bytes);
    sha.result_str()
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub version: u16,
    pub command: Command,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(
    tag = "method",
    content = "params",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Command {
    Validate(OperationRequest),
    Apply(OperationRequest),
    Inspect { operation_id: String },
    ObserveUnit { unit: String },
    ObserveNginx { site: String },
    ObserveCompose { project: String },
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationState {
    Succeeded,
    Failed,
    Unknown,
    Compensated,
    NeedsAttention,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationResult {
    pub operation_id: String,
    pub request_hash: String,
    pub resource: String,
    pub generation: u64,
    /// Obtained from SO_PEERCRED, never from a request field.
    pub peer_uid: u32,
    pub state: OperationState,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit_state: Option<UnitObservation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nginx: Option<Box<NginxEvidence>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compose: Option<Box<super::compose::ComposeEvidence>>,
}
impl OperationResult {
    pub(crate) fn unknown(request: &OperationRequest, peer_uid: u32, detail: &str) -> Self {
        Self {
            operation_id: request.operation_id.clone(),
            request_hash: request.request_hash.clone(),
            resource: request.resource.clone(),
            generation: request.generation,
            peer_uid,
            state: OperationState::Unknown,
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            detail: detail.into(),
            unit_state: None,
            nginx: None,
            compose: None,
        }
    }
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Response {
    ComposeObservation { observation: super::compose::ComposeObservation },
    NginxObservation {
        observation: NginxObservation,
    },
    UnitObservation {
        observation: UnitObservation,
    },
    Hello {
        supported_versions: Vec<u16>,
        selected_version: u16,
        max_request_bytes: usize,
        max_response_bytes: usize,
        max_output_bytes: usize,
        max_timeout_ms: u64,
        io_timeout_ms: u64,
    },
    Validated,
    Operation {
        result: OperationResult,
    },
    NotFound,
    Error {
        error: ProtocolError,
    },
}

pub trait HostOperations {
    fn validate(
        &self,
        request: OperationRequest,
    ) -> impl Future<Output = Result<(), ProtocolError>> + Send;
    /// Transport failure after submission requires inspect; never automatically retry apply.
    fn apply(
        &self,
        request: OperationRequest,
    ) -> impl Future<Output = Result<OperationResult, ProtocolError>> + Send;
    fn inspect(
        &self,
        operation_id: &str,
    ) -> impl Future<Output = Result<Option<OperationResult>, ProtocolError>> + Send;
}

fn json_error(err: serde_json::Error) -> ProtocolError {
    ProtocolError::new(ErrorCode::InvalidRequest, err.to_string())
}
fn io_error(err: io::Error) -> ProtocolError {
    ProtocolError::new(ErrorCode::Transport, err.to_string())
}

pub async fn read_frame<R: AsyncRead + Unpin, T: DeserializeOwned>(
    reader: &mut R,
    limit: usize,
) -> Result<T, ProtocolError> {
    read_frame_timeout(reader, limit, IO_TIMEOUT_MS).await
}

pub(crate) async fn read_frame_timeout<R: AsyncRead + Unpin, T: DeserializeOwned>(
    reader: &mut R,
    limit: usize,
    timeout_ms: u64,
) -> Result<T, ProtocolError> {
    tokio::time::timeout(Duration::from_millis(timeout_ms), async {
        let len = reader.read_u32().await.map_err(io_error)? as usize;
        if len == 0 || len > limit {
            return Err(ProtocolError::new(
                ErrorCode::TooLarge,
                "frame length out of bounds",
            ));
        }
        let mut bytes = vec![0; len];
        reader.read_exact(&mut bytes).await.map_err(io_error)?;
        serde_json::from_slice(&bytes).map_err(json_error)
    })
    .await
    .map_err(|_| ProtocolError::new(ErrorCode::Deadline, "frame read deadline exceeded"))?
}
pub async fn write_frame<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    value: &T,
    limit: usize,
) -> Result<(), ProtocolError> {
    let bytes = serde_json::to_vec(value).map_err(json_error)?;
    if bytes.is_empty() || bytes.len() > limit {
        return Err(ProtocolError::new(
            ErrorCode::TooLarge,
            "frame length out of bounds",
        ));
    }
    tokio::time::timeout(Duration::from_millis(IO_TIMEOUT_MS), async {
        writer
            .write_u32(bytes.len() as u32)
            .await
            .map_err(io_error)?;
        writer.write_all(&bytes).await.map_err(io_error)?;
        writer.flush().await.map_err(io_error)
    })
    .await
    .map_err(|_| ProtocolError::new(ErrorCode::Deadline, "frame write deadline exceeded"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn frame_bounds_apply_to_both_directions_before_payload_reads() {
        let (mut writer, mut reader) = tokio::io::duplex(16);
        writer
            .write_u32((MAX_RESPONSE_BYTES + 1) as u32)
            .await
            .unwrap();
        assert_eq!(
            read_frame::<_, Response>(&mut reader, MAX_RESPONSE_BYTES)
                .await
                .unwrap_err()
                .code,
            ErrorCode::TooLarge
        );
        let (mut writer, _reader) = tokio::io::duplex(16);
        assert_eq!(
            write_frame(&mut writer, &"too long", 2)
                .await
                .unwrap_err()
                .code,
            ErrorCode::TooLarge
        );
    }
    #[test]
    fn hash_commits_to_generation_resource_action_and_execution_budgets() {
        let request = OperationRequest::new("op-1".into(), 7, Action::UfwStatus);
        for mutation in [0, 1, 2, 3] {
            let mut changed = request.clone();
            match mutation {
                0 => changed.generation += 1,
                1 => changed.output_limit -= 1,
                2 => changed.timeout_ms -= 1,
                _ => changed.action = Action::IptablesList,
            }
            assert_eq!(changed.check().unwrap_err().code, ErrorCode::InvalidRequest);
        }
        let mut changed = request;
        changed.resource = "forged-resource".into();
        changed.request_hash = changed.compute_hash();
        assert!(changed.check().is_err());
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnitObservation {
    pub unit: String,
    pub load_state: String,
    pub active_state: String,
    pub sub_state: String,
    pub revision: String,
    pub generation: u64,
}
impl UnitObservation {
    pub fn satisfies(&self, action: &Action) -> bool {
        match action {
            Action::Systemctl {
                verb,
                unit: Some(unit),
            } if self.unit == *unit && self.load_state == "loaded" => match verb {
                super::SystemctlVerb::Start | super::SystemctlVerb::Restart => {
                    self.active_state == "active"
                }
                super::SystemctlVerb::Stop => self.active_state == "inactive",
                _ => false,
            },
            _ => false,
        }
    }
}
