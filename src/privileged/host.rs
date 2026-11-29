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
        if let super::Action::NginxPublish { site, .. } = &request.action {
            if Some(self.observe_nginx(site)?.observed_hash) != request.expected_revision {
                return Err(ProtocolError::new(
                    ErrorCode::Conflict,
                    "Nginx drift: discover then explicitly adopt",
                ));
            }
        }
        if request.expected_revision.is_some() {
            if let super::Action::Systemctl {
                unit: Some(unit), ..
            } = &request.action
            {
                self.policy.prepare_observe(unit)?;
            }
        }
        if let super::Action::Compose { project, .. } = &request.action {
            if Some(self.observe_compose(project)?.revision) != request.expected_revision {
                return Err(ProtocolError::new(ErrorCode::Conflict, "Compose baseline drift"));
            }
        }
        self.preconditions(request)
    }
    pub fn observe_compose(&self, project: &str) -> Result<super::compose::ComposeObservation, ProtocolError> {
        super::compose::observe(&self.policy, project, self.journal.generation(&format!("compose:{project}")))
    }
    pub fn observe_nginx(
        &self,
        site: &str,
    ) -> Result<super::protocol::NginxObservation, ProtocolError> {
        super::nginx::observe(
            &self.policy,
            site,
            self.journal.generation(&format!("nginx:{site}")),
        )
    }
    /// Observation never accepts a journal operation or advances fencing.
    pub async fn observe_unit(
        &self,
        unit: &str,
    ) -> Result<super::protocol::UnitObservation, ProtocolError> {
        use super::protocol::{digest, UnitObservation};
        let prepared = self.policy.prepare_observe(unit)?;
        let mut request = OperationRequest::new(
            "observe".into(),
            1,
            super::Action::Systemctl {
                verb: super::SystemctlVerb::Status,
                unit: Some(unit.into()),
            },
        );
        request.timeout_ms = 5_000;
        request.output_limit = 4096;
        let result = execute(prepared, &request, 0).await;
        if result.state != OperationState::Succeeded {
            return Err(ProtocolError::new(
                ErrorCode::Transport,
                "unit observation unavailable",
            ));
        }
        let properties: std::collections::BTreeMap<_, _> = result
            .stdout
            .lines()
            .filter_map(|line| line.split_once('='))
            .collect();
        let property = |name| {
            properties
                .get(name)
                .copied()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ProtocolError::new(ErrorCode::InvalidRequest, "incomplete unit observation")
                })
        };
        if property("Id")? != unit
            || property("LoadState")? != "loaded"
            || property("NeedDaemonReload")? != "no"
        {
            return Err(ProtocolError::new(
                ErrorCode::Conflict,
                "unit must be loaded, canonical and without pending daemon reload",
            ));
        }
        property("StateChangeTimestampMonotonic")?;
        // Bound typed evidence independently of stdout so response/journal reserves
        // remain valid even for a malformed server-owned executable.
        for name in ["LoadState", "ActiveState", "SubState"] {
            let value = property(name)?;
            if value.len() > 64
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err(ProtocolError::new(
                    ErrorCode::InvalidRequest,
                    "invalid unit state property",
                ));
            }
        }
        Ok(UnitObservation {
            unit: unit.into(),
            load_state: property("LoadState")?.into(),
            active_state: property("ActiveState")?.into(),
            sub_state: property("SubState")?.into(),
            revision: digest(&serde_json::to_vec(&properties).expect("properties")),
            generation: self.journal.generation(&format!("service:{unit}")),
        })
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
        if let super::Action::Compose { project, spec, secret, verb } = &request.action {
            let context = super::compose::prepare(&self.policy, project, Some(spec), secret.as_ref())?;
            if Some(self.observe_compose(project)?.revision) != request.expected_revision {
                return Err(ProtocolError::new(ErrorCode::Conflict, "Compose baseline drift"));
            }
            self.journal.accept(&request, peer_uid)?;
            let result = super::compose::execute(context, prepared, &request, peer_uid, *verb, spec, secret.as_ref()).await;
            return Ok(self.complete(&request, peer_uid, result));
        }
        if let super::Action::NginxPublish { site, spec } = &request.action {
            if Some(self.observe_nginx(site)?.observed_hash) != request.expected_revision {
                return Err(ProtocolError::new(
                    ErrorCode::Conflict,
                    "Nginx drift: discover then explicitly adopt",
                ));
            }
            let context = super::nginx::prepare(&self.policy, site, Some(spec))?;
            context.check_expected(request.expected_revision.as_deref())?;
            self.journal.accept(&request, peer_uid)?;
            let result = super::nginx::publish(context, prepared, &request, peer_uid, spec).await;
            return Ok(self.complete(&request, peer_uid, result));
        }
        if let Some(revision) = &request.expected_revision {
            let super::Action::Systemctl {
                unit: Some(unit), ..
            } = &request.action
            else {
                unreachable!("checked request")
            };
            if self.observe_unit(unit).await?.revision != *revision {
                return Err(ProtocolError::new(
                    ErrorCode::Conflict,
                    "unit drifted since preview",
                ));
            }
        }
        self.journal.accept(&request, peer_uid)?;
        let mut result = execute(prepared, &request, peer_uid).await;
        if request.expected_revision.is_some() && result.state == OperationState::Succeeded {
            let super::Action::Systemctl {
                unit: Some(unit), ..
            } = &request.action
            else {
                unreachable!("checked request")
            };
            match self.observe_unit(unit).await {
                Ok(observation) => result.unit_state = Some(observation),
                Err(_) => {
                    result.state = OperationState::Unknown;
                    result.detail =
                        "command exited successfully; postcondition observation unavailable".into();
                }
            }
        }
        Ok(self.complete(&request, peer_uid, result))
    }
    fn complete(
        &mut self,
        request: &OperationRequest,
        peer_uid: u32,
        result: OperationResult,
    ) -> OperationResult {
        if self.journal.complete(result.clone()).is_err() {
            let unknown = OperationResult::unknown(
                request,
                peer_uid,
                "action may have occurred; final result persistence failed",
            );
            self.journal.remember_unknown(unknown.clone());
            return unknown;
        }
        result
    }
}

pub(crate) async fn execute(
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
    let mut out = zeroize::Zeroizing::new(Vec::new());
    let mut err = zeroize::Zeroizing::new(Vec::new());
    let mut out_buffer = zeroize::Zeroizing::new([0; 4096]);
    let mut err_buffer = zeroize::Zeroizing::new([0; 4096]);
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
            read = stdout.read(&mut *out_buffer), if !out_done => match read {
                Ok(0) => out_done = true,
                Ok(n) => { if out.len() + err.len() + n > request.output_limit { break Some("combined output limit exceeded; side effects require reconciliation"); } out.extend_from_slice(&out_buffer[..n]); },
                Err(_) => break Some("stdout read failed"),
            },
            read = stderr.read(&mut *err_buffer), if !err_done => match read {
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
