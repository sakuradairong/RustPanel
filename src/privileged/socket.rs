//! Authenticated local transport. One bounded connection/operation at a time.
use super::{
    host::Runner,
    policy::RunnerPolicy,
    protocol::{self, *},
    secure_fs,
};
use std::{
    fs,
    future::Future,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::net::{UnixListener, UnixStream};

fn transport(error: impl std::fmt::Display) -> ProtocolError {
    ProtocolError::new(ErrorCode::Transport, error.to_string())
}

pub struct RunnerServer {
    runner: Runner,
    listener: UnixListener,
    socket: PathBuf,
    identity: (u64, u64),
}
impl RunnerServer {
    pub fn bind(
        socket: &Path,
        policy: RunnerPolicy,
        journal: &Path,
        capacity: u64,
        socket_gid: Option<u32>,
    ) -> Result<Self, ProtocolError> {
        // Acquire the independent journal lock before considering a stale socket.
        let runner = Runner::open(policy, journal, capacity)?;
        let parent = socket
            .parent()
            .ok_or_else(|| transport("socket parent required"))?;
        secure_fs::open(parent, libc::O_RDONLY | libc::O_DIRECTORY, 0).map_err(transport)?;
        match fs::symlink_metadata(socket) {
            Ok(meta) => {
                if !meta.file_type().is_socket() || meta.uid() != unsafe { libc::geteuid() } {
                    return Err(transport("refusing to replace unsafe socket path"));
                }
                match std::os::unix::net::UnixStream::connect(socket) {
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                        fs::remove_file(socket).map_err(transport)?
                    }
                    _ => {
                        return Err(transport(
                            "socket is already active or cannot be safely recovered",
                        ))
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(transport(e)),
        }
        let listener = UnixListener::bind(socket).map_err(transport)?;
        // Parent is server-owned and not writable by panel; no peer accepted until mode set.
        fs::set_permissions(socket, fs::Permissions::from_mode(0o660)).map_err(transport)?;
        if let Some(gid) = socket_gid {
            use std::os::unix::ffi::OsStrExt;
            let path = std::ffi::CString::new(socket.as_os_str().as_bytes()).map_err(transport)?;
            // SAFETY: valid CString, preserve owner and set only the socket group.
            if unsafe { libc::chown(path.as_ptr(), !0, gid) } != 0 {
                let _ = fs::remove_file(socket);
                return Err(transport(std::io::Error::last_os_error()));
            }
        }
        let meta = fs::symlink_metadata(socket).map_err(transport)?;
        Ok(Self {
            runner,
            listener,
            socket: socket.into(),
            identity: (meta.dev(), meta.ino()),
        })
    }
    /// Shutdown finishes an accepted operation, persists its result, then unlinks the socket.
    pub async fn serve(mut self, shutdown: impl Future<Output = ()>) -> Result<(), ProtocolError> {
        tokio::pin!(shutdown);
        loop {
            let (mut stream, _) = tokio::select! {
                biased;
                _ = &mut shutdown => break,
                connection = self.listener.accept() => connection.map_err(transport)?,
            };
            let result = self.connection(&mut stream).await;
            if let Err(error) = result {
                let _ =
                    write_frame(&mut stream, &Response::Error { error }, MAX_RESPONSE_BYTES).await;
            }
        }
        Ok(())
    }
    async fn connection(&mut self, stream: &mut UnixStream) -> Result<(), ProtocolError> {
        // Tokio's Linux peer_cred uses getsockopt(SOL_SOCKET, SO_PEERCRED).
        let uid = stream.peer_cred().map_err(transport)?.uid();
        self.runner.policy().authorize_peer(uid)?;
        let hello: Hello = read_frame(stream, MAX_REQUEST_BYTES).await?;
        let version = negotiate(&hello.supported_versions)?;
        write_frame(
            stream,
            &Response::Hello {
                supported_versions: SUPPORTED_VERSIONS.to_vec(),
                selected_version: version,
                max_request_bytes: MAX_REQUEST_BYTES,
                max_response_bytes: MAX_RESPONSE_BYTES,
                max_output_bytes: MAX_OUTPUT_BYTES,
                max_timeout_ms: MAX_TIMEOUT_MS,
                io_timeout_ms: IO_TIMEOUT_MS,
            },
            MAX_RESPONSE_BYTES,
        )
        .await?;
        let request: Request = read_frame(stream, MAX_REQUEST_BYTES).await?;
        if request.version != version {
            return Err(ProtocolError::new(
                ErrorCode::VersionMismatch,
                "request does not use negotiated version",
            ));
        }
        let response = match request.command {
            Command::ObserveCompose { project } => Response::ComposeObservation { observation: self.runner.observe_compose(&project)? },
            Command::ObserveNginx { site } => Response::NginxObservation {
                observation: self.runner.observe_nginx(&site)?,
            },
            Command::ObserveUnit { unit } => Response::UnitObservation {
                observation: self.runner.observe_unit(&unit).await?,
            },
            Command::Validate(request) => {
                self.runner.validate(&request)?;
                Response::Validated
            }
            Command::Apply(request) => Response::Operation {
                result: self.runner.apply(request, uid).await?,
            },
            Command::Inspect { operation_id } => match self.runner.inspect(&operation_id)? {
                Some(result) => Response::Operation { result },
                None => Response::NotFound,
            },
        };
        // Disconnect/lost ack never cancels apply and never causes an automatic retry.
        write_frame(stream, &response, MAX_RESPONSE_BYTES).await
    }
}
impl Drop for RunnerServer {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.socket) {
            if (meta.dev(), meta.ino()) == self.identity {
                let _ = fs::remove_file(&self.socket);
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct RunnerClient {
    runtime: std::sync::Arc<crate::limits::Runtime>,
    socket: PathBuf,
    server_uid: u32,
}
impl RunnerClient {
    pub async fn observe_compose(&self, project: &str) -> Result<super::compose::ComposeObservation, ProtocolError> {
        match self.call(Command::ObserveCompose { project: project.into() }, IO_TIMEOUT_MS*2).await? {
            Response::ComposeObservation { observation } if observation.project==project => Ok(observation),
            _ => Err(transport("unexpected Compose observation")),
        }
    }
    pub async fn observe_nginx(&self, site: &str) -> Result<NginxObservation, ProtocolError> {
        match self
            .call(
                Command::ObserveNginx { site: site.into() },
                IO_TIMEOUT_MS * 2,
            )
            .await?
        {
            Response::NginxObservation { observation } if observation.site == site => {
                Ok(observation)
            }
            _ => Err(transport("unexpected nginx observation")),
        }
    }
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
            runtime: crate::limits::global(),
            server_uid: 0,
        }
    }
    pub fn with_runtime(mut self, runtime: std::sync::Arc<crate::limits::Runtime>) -> Self {
        self.runtime = runtime;
        self
    }
    fn rejected(&self, error: ProtocolError) -> ProtocolError {
        if error.code == ErrorCode::Overloaded { self.runtime.reject(&self.runtime.metrics.runner_rejected_total); }
        else { crate::limits::increment(&self.runtime.metrics.runner_rejected_total); }
        error
    }
    /// Non-root local tests or explicitly installed runner identities.
    pub fn with_server_uid(mut self, uid: u32) -> Self {
        self.server_uid = uid;
        self
    }
    pub async fn observe_unit(&self, unit: &str) -> Result<UnitObservation, ProtocolError> {
        match self
            .call(
                Command::ObserveUnit { unit: unit.into() },
                5_000 + IO_TIMEOUT_MS * 2,
            )
            .await?
        {
            Response::UnitObservation { observation } if observation.unit == unit => {
                Ok(observation)
            }
            _ => Err(transport("unexpected unit observation")),
        }
    }
    async fn call(&self, command: Command, wait_ms: u64) -> Result<Response, ProtocolError> {
        let mut stream = tokio::time::timeout(
            Duration::from_millis(IO_TIMEOUT_MS),
            UnixStream::connect(&self.socket),
        )
        .await
        .map_err(|_| ProtocolError::new(ErrorCode::Deadline, "connect deadline exceeded"))?
        .map_err(transport)?;
        if stream.peer_cred().map_err(transport)?.uid() != self.server_uid {
            return Err(ProtocolError::new(
                ErrorCode::Unauthorized,
                "unexpected runner UID",
            ));
        }
        write_frame(
            &mut stream,
            &Hello {
                supported_versions: SUPPORTED_VERSIONS.to_vec(),
            },
            MAX_REQUEST_BYTES,
        )
        .await?;
        let response: Response = read_frame(&mut stream, MAX_RESPONSE_BYTES).await?;
        let version = match response {
            Response::Hello {
                supported_versions,
                selected_version,
                ..
            } if SUPPORTED_VERSIONS.contains(&selected_version)
                && supported_versions.contains(&selected_version) =>
            {
                selected_version
            }
            Response::Error { error } => return Err(self.rejected(error)),
            _ => {
                return Err(ProtocolError::new(
                    ErrorCode::VersionMismatch,
                    "invalid runner handshake",
                ))
            }
        };
        write_frame(
            &mut stream,
            &Request { version, command },
            MAX_REQUEST_BYTES,
        )
        .await?;
        // A malformed/oversized reply after sending apply is a lost acknowledgement,
        // not proof the server rejected the operation before acceptance.
        let response = protocol::read_frame_timeout(&mut stream, MAX_RESPONSE_BYTES, wait_ms)
            .await
            .map_err(|error| match error.code {
                ErrorCode::Transport | ErrorCode::Deadline => error,
                _ => transport("invalid runner acknowledgement; inspect original operation"),
            })?;
        match response {
            Response::Error { error } => Err(self.rejected(error)),
            response => Ok(response),
        }
    }
}
impl HostOperations for RunnerClient {
    async fn validate(&self, request: OperationRequest) -> Result<(), ProtocolError> {
        request.check()?;
        match self.call(Command::Validate(request), IO_TIMEOUT_MS).await? {
            Response::Validated => Ok(()),
            _ => Err(transport("unexpected validate response")),
        }
    }
    async fn apply(&self, request: OperationRequest) -> Result<OperationResult, ProtocolError> {
        request.check()?;
        let wait_ms = request.timeout_ms
            + IO_TIMEOUT_MS * 2
            + if request.expected_revision.is_some() {
                10_000
            } else {
                0
            };
        match self.call(Command::Apply(request), wait_ms).await? {
            Response::Operation { result } => Ok(result),
            _ => Err(transport("unexpected apply response")),
        }
    }
    async fn inspect(&self, operation_id: &str) -> Result<Option<OperationResult>, ProtocolError> {
        check_id(operation_id)?;
        match self
            .call(
                Command::Inspect {
                    operation_id: operation_id.into(),
                },
                MAX_TIMEOUT_MS + IO_TIMEOUT_MS * 2,
            )
            .await?
        {
            Response::Operation { result } => Ok(Some(result)),
            Response::NotFound => Ok(None),
            _ => Err(transport("unexpected inspect response")),
        }
    }
}
