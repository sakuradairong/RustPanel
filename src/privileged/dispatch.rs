//! Panel execution mode. A configured/required runner can never select local execution.
use super::runner::{RunnerError, RunnerRequest, RunnerResult};

#[derive(Debug, Clone)]
pub enum ExecutionMode {
    /// Compatibility for existing installations and local development only.
    Local,
    Socket {
        path: std::path::PathBuf,
        server_uid: u32,
        generation: u64,
    },
}

impl ExecutionMode {
    pub fn from_env() -> Result<Self, RunnerError> {
        let invalid = |message: &str| RunnerError::Unavailable(message.into());
        let required = match std::env::var("RP_RUNNER_REQUIRED") {
            Ok(value) => match value.as_str() {
                "1" | "true" => true,
                "0" | "false" => false,
                _ => return Err(invalid("RP_RUNNER_REQUIRED must be 0/1 or false/true")),
            },
            Err(std::env::VarError::NotPresent) => false,
            Err(_) => return Err(invalid("invalid RP_RUNNER_REQUIRED")),
        };
        let socket = std::env::var_os("RP_RUNNER_SOCKET");
        if socket.is_none() && !required {
            return Ok(Self::Local);
        }
        let path = socket.map(std::path::PathBuf::from)
            .filter(|path| path.is_absolute())
            .ok_or_else(|| invalid("runner required: configure an absolute RP_RUNNER_SOCKET; local fallback is disabled"))?;
        let server_uid = match std::env::var("RP_RUNNER_UID") {
            Ok(value) => value
                .parse()
                .map_err(|_| invalid("RP_RUNNER_UID must be a u32"))?,
            Err(std::env::VarError::NotPresent) => 0,
            Err(_) => return Err(invalid("invalid RP_RUNNER_UID")),
        };
        // Compatibility routes retain an explicit installation epoch. Changes/Jobs
        // allocates persistent resource generations separately; neither uses clocks
        // or bumps a generation to retry an uncertain operation.
        let generation = match std::env::var("RP_RUNNER_GENERATION") {
            Ok(value) => value
                .parse::<u64>()
                .ok()
                .filter(|g| *g > 0)
                .ok_or_else(|| invalid("RP_RUNNER_GENERATION must be a positive u64"))?,
            Err(std::env::VarError::NotPresent) => 1,
            Err(_) => return Err(invalid("invalid RP_RUNNER_GENERATION")),
        };
        Ok(Self::Socket {
            path,
            server_uid,
            generation,
        })
    }

    /// Run before binding HTTP, creating the control DB, or delivering bootstrap credentials.
    pub fn validate_startup(&self) -> Result<(), RunnerError> {
        if matches!(self, Self::Local) {
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        {
            if unsafe { libc::geteuid() } == 0 {
                return Err(RunnerError::Unavailable(
                    "runner mode requires a non-root panel (User=rustpanel)".into(),
                ));
            }
            // Probe permissions only: never connect to Docker or require it to be running.
            // Docker group membership is forbidden even when no daemon socket exists yet.
            let groups = std::fs::read_to_string("/etc/group").map_err(|e| {
                RunnerError::Unavailable(format!("cannot verify Docker group isolation: {e}"))
            })?;
            let docker_gid = groups.lines().find_map(|line| {
                let mut fields = line.split(':');
                (fields.next()? == "docker").then_some(())?;
                fields.next()?;
                fields.next()?.parse::<u32>().ok()
            });
            if let Some(gid) = docker_gid {
                let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
                if count < 0 {
                    return Err(RunnerError::Unavailable(
                        "cannot verify supplementary groups".into(),
                    ));
                }
                let mut groups = vec![0; count as usize];
                if unsafe { libc::getgroups(count, groups.as_mut_ptr()) } < 0 {
                    return Err(RunnerError::Unavailable(
                        "cannot verify supplementary groups".into(),
                    ));
                }
                if unsafe { libc::getegid() } == gid || groups.contains(&gid) {
                    return Err(RunnerError::Unavailable(
                        "runner panel must not belong to the docker group".into(),
                    ));
                }
            }
            let mut paths = vec![
                "/var/run/docker.sock".to_string(),
                "/run/docker.sock".into(),
            ];
            if let Ok(host) = std::env::var("DOCKER_HOST") {
                if let Some(path) = host.strip_prefix("unix://") {
                    paths.push(path.into());
                }
            }
            for path in paths {
                let path_c = std::ffi::CString::new(path.as_bytes())
                    .map_err(|_| RunnerError::Unavailable("invalid Docker socket path".into()))?;
                if unsafe {
                    libc::faccessat(
                        libc::AT_FDCWD,
                        path_c.as_ptr(),
                        libc::W_OK,
                        libc::AT_EACCESS,
                    )
                } == 0
                {
                    return Err(RunnerError::Unavailable(format!(
                        "panel has forbidden direct Docker socket access: {path}"
                    )));
                }
                let error = std::io::Error::last_os_error();
                if !matches!(
                    error.raw_os_error(),
                    Some(libc::EACCES | libc::ENOENT | libc::ENOTDIR)
                ) {
                    return Err(RunnerError::Unavailable(format!(
                        "cannot verify Docker socket isolation: {error}"
                    )));
                }
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        Err(RunnerError::Unavailable(
            "socket runner requires Linux".into(),
        ))
    }
}

/// Apply after authentication and RBAC, before any legacy I/O or task spawn.
/// Invalid runner configuration also closes every unsupported entry point.
pub fn guard_legacy(operation: &str) -> Result<(), RunnerError> {
    match ExecutionMode::from_env()? {
        ExecutionMode::Local => Ok(()),
        ExecutionMode::Socket { .. } => Err(RunnerError::Unsupported(format!(
            "{operation} is disabled in runner mode: legacy host access has not migrated to runner"
        ))),
    }
}

pub async fn execute(req: RunnerRequest) -> Result<RunnerResult, RunnerError> {
    match ExecutionMode::from_env()? {
        ExecutionMode::Local => super::runner::execute_local(req).await,
        ExecutionMode::Socket {
            path,
            server_uid,
            generation,
        } => {
            #[cfg(target_os = "linux")]
            {
                use super::{
                    protocol::{ErrorCode, HostOperations, OperationRequest},
                    socket::RunnerClient,
                };
                let request =
                    OperationRequest::new(req.operation_id.clone(), generation, req.action.clone());
                let client = RunnerClient::new(path).with_server_uid(server_uid);
                let started = std::time::Instant::now();
                let result = match client.apply(request.clone()).await {
                    Ok(result) => result,
                    Err(error) => {
                        let uncertain =
                            matches!(error.code, ErrorCode::Transport | ErrorCode::Deadline);
                        // A lost acknowledgement is never grounds for another apply.
                        if uncertain {
                            if let Ok(Some(result)) = client.inspect(&request.operation_id).await {
                                return convert_result(
                                    req,
                                    &request,
                                    result,
                                    started.elapsed().as_millis() as u64,
                                );
                            }
                        }
                        return Err(RunnerError::Protocol {
                            operation_id: req.operation_id,
                            error,
                            uncertain,
                        });
                    }
                };
                convert_result(req, &request, result, started.elapsed().as_millis() as u64)
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (req, path, server_uid, generation);
                Err(RunnerError::Unavailable(
                    "socket runner requires Linux".into(),
                ))
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn convert_result(
    req: RunnerRequest,
    request: &super::protocol::OperationRequest,
    result: super::protocol::OperationResult,
    duration_ms: u64,
) -> Result<RunnerResult, RunnerError> {
    use super::protocol::OperationState;
    if result.operation_id != request.operation_id
        || result.request_hash != request.request_hash
        || result.resource != request.resource
        || result.generation != request.generation
        || result.state == OperationState::Unknown
        || result.state == OperationState::NeedsAttention
        || result.state == OperationState::Compensated
        || (result.state == OperationState::Succeeded) != (result.exit_code == Some(0))
    {
        return Err(RunnerError::Unknown { operation_id: req.operation_id,
            detail: format!("runner result unknown or inconsistent: {}; inspect original operation_id before reconciliation", result.detail) });
    }
    Ok(RunnerResult {
        operation_id: req.operation_id,
        action_id: req.action.id().into(),
        exit_code: result.exit_code,
        stdout: result.stdout,
        stderr: result.stderr,
        timed_out: false,
        duration_ms,
        actor_id: req.actor_id,
        job_id: req.job_id,
    })
}
