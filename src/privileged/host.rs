//! Serialized host operations, independent from the panel control SQLite/audit outbox.
use super::{
    journal::Journal,
    policy::{PreparedCommand, RunnerPolicy},
    protocol::{
        check_id, ErrorCode, OperationRequest, OperationResult, OperationState, ProtocolError,
    },
};
use std::{path::Path, time::Duration};
use tokio::io::AsyncReadExt;

pub struct Runner {
    pub(crate) policy: RunnerPolicy,
    journal: Journal,
}
impl Runner {
    pub(crate) fn policy(&self) -> &RunnerPolicy {
        &self.policy
    }
    pub fn open(
        policy: RunnerPolicy,
        directory: &Path,
        capacity: u64,
    ) -> Result<Self, ProtocolError> {
        Ok(Self {
            policy,
            journal: Journal::open(directory, capacity)?,
        })
    }
    pub fn validate(&self, request: &OperationRequest) -> Result<(), ProtocolError> {
        self.policy.prepare(request)?;
        self.preconditions(request)
    }
    fn preconditions(&self, request: &OperationRequest) -> Result<(), ProtocolError> {
        if request.generation < self.journal.generation(&request.resource) {
            return Err(ProtocolError::new(
                ErrorCode::StaleGeneration,
                "generation is below durable high water mark",
            ));
        }
        if self.journal.blocked(&request.resource) {
            return Err(ProtocolError::new(
                ErrorCode::ResourceBlocked,
                "unresolved operation on resource; reconcile/manual intervention required",
            ));
        }
        Ok(())
    }
    pub fn inspect(&self, operation_id: &str) -> Result<Option<OperationResult>, ProtocolError> {
        check_id(operation_id)?;
        Ok(self.journal.inspect(operation_id))
    }
    /// `peer_uid` is supplied only by the socket server (or a trusted local caller).
    pub async fn apply(
        &mut self,
        request: OperationRequest,
        peer_uid: u32,
    ) -> Result<OperationResult, ProtocolError> {
        self.policy.authorize_peer(peer_uid)?;
        request.check()?;
        if let Some(existing) = self.journal.inspect(&request.operation_id) {
            if existing.request_hash != request.request_hash {
                return Err(ProtocolError::new(
                    ErrorCode::Conflict,
                    "operation id already bound to another request hash",
                ));
            }
            return Ok(existing); // Never re-run, including an unknown result or a stale retry.
        }
        let prepared = self.policy.prepare(&request)?;
        self.preconditions(&request)?;
        self.journal.accept(&request, peer_uid)?;
        let result = execute(prepared, &request, peer_uid).await;
        if self.journal.complete(result.clone()).is_err() {
            let unknown = OperationResult::unknown(
                &request,
                peer_uid,
                "action may have occurred; final result persistence failed",
            );
            self.journal.remember_unknown(unknown.clone());
            return Ok(unknown);
        }
        Ok(result)
    }
}

async fn execute(
    prepared: PreparedCommand,
    request: &OperationRequest,
    peer_uid: u32,
) -> OperationResult {
    let mut result = OperationResult::unknown(request, peer_uid, "execution state unknown");
    let mut child = match prepared.command().spawn() {
        Ok(child) => child,
        Err(_) => {
            result.state = OperationState::Failed;
            result.detail = "spawn failed".into();
            return result;
        }
    };
    let pid = child.id();
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut stderr = child.stderr.take().expect("piped stderr");
    let mut out = Vec::new();
    let mut err = Vec::new();
    let mut out_buffer = [0; 4096];
    let mut err_buffer = [0; 4096];
    let mut out_done = false;
    let mut err_done = false;
    let mut status = None;
    let deadline = tokio::time::sleep(Duration::from_millis(request.timeout_ms));
    tokio::pin!(deadline);
    let failure = loop {
        if out_done && err_done && status.is_some() {
            break None;
        }
        tokio::select! {
            _ = &mut deadline => break Some("deadline exceeded; side effects require reconciliation"),
            read = stdout.read(&mut out_buffer), if !out_done => match read {
                Ok(0) => out_done = true,
                Ok(n) => { if out.len() + err.len() + n > request.output_limit { break Some("combined output limit exceeded; side effects require reconciliation"); } out.extend_from_slice(&out_buffer[..n]); },
                Err(_) => break Some("stdout read failed"),
            },
            read = stderr.read(&mut err_buffer), if !err_done => match read {
                Ok(0) => err_done = true,
                Ok(n) => { if out.len() + err.len() + n > request.output_limit { break Some("combined output limit exceeded; side effects require reconciliation"); } err.extend_from_slice(&err_buffer[..n]); },
                Err(_) => break Some("stderr read failed"),
            },
            waited = child.wait(), if status.is_none() => match waited {
                Ok(exit) => status = Some(exit), Err(_) => break Some("child wait failed"),
            },
        }
    };
    if let Some(message) = failure {
        // SAFETY: child is placed in its own process group before exec.
        if let Some(pid) = pid {
            unsafe {
                libc::kill(-(pid as i32), libc::SIGKILL);
            }
        }
        let _ = child.start_kill();
        let reaped = tokio::time::timeout(
            Duration::from_millis(super::protocol::IO_TIMEOUT_MS),
            child.wait(),
        )
        .await;
        result.detail = match reaped {
            Ok(Ok(_)) => message.into(),
            _ => format!("{message}; child exit unconfirmed; resource remains blocked"),
        };
    } else {
        let exit = status.expect("wait completed");
        result.exit_code = exit.code();
        result.state = if exit.success() {
            OperationState::Succeeded
        } else if exit.code().is_some() {
            OperationState::Failed
        } else {
            OperationState::Unknown
        };
        result.detail = "durable command completion (external health not verified)".into();
    }
    // Lossy conversion can expand invalid UTF-8. Bound the encoded strings as well.
    fn bounded(bytes: &[u8], limit: usize) -> String {
        let mut text = String::from_utf8_lossy(bytes).into_owned();
        if text.len() > limit {
            let mut end = limit;
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            text.truncate(end);
        }
        text
    }
    result.stdout = bounded(&out, request.output_limit);
    result.stderr = bounded(&err, request.output_limit - result.stdout.len());
    result
}
