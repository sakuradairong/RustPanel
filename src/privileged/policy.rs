//! Server-owned authorization, resource allowlists and pinned executable selection.
use super::{
    protocol::{ErrorCode, OperationRequest, ProtocolError},
    secure_fs, Action, SystemctlVerb,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Read,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::{Path, PathBuf},
    process::Stdio,
};
use tokio::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunnerPolicy {
    pub allowed_uids: BTreeSet<u32>,
    /// Exact action IDs -> absolute server-selected executable paths. No argv templates.
    pub executables: BTreeMap<String, PathBuf>,
    pub resources: BTreeSet<String>,
    pub known_units: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nginx: Option<super::nginx::NginxPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compose: Option<super::compose::ComposePolicy>,
}
fn denied(message: impl Into<String>) -> ProtocolError {
    ProtocolError::new(ErrorCode::PolicyDenied, message)
}
impl RunnerPolicy {
    pub fn load(path: &Path) -> Result<Self, ProtocolError> {
        let file = secure_fs::open(path, libc::O_RDONLY | libc::O_NONBLOCK, 0)
            .map_err(|e| denied(e.to_string()))?;
        if !file
            .metadata()
            .map_err(|e| denied(e.to_string()))?
            .is_file()
        {
            return Err(denied("policy must be a regular file"));
        }
        let mut bytes = Vec::new();
        file.take(64 * 1024 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| denied(e.to_string()))?;
        if bytes.len() > 64 * 1024 {
            return Err(denied("policy too large"));
        }
        let policy: Self = serde_json::from_slice(&bytes).map_err(|e| denied(e.to_string()))?;
        if policy.allowed_uids.is_empty() {
            return Err(denied("at least one allowed UID required"));
        }
        Ok(policy)
    }
    pub fn authorize_peer(&self, uid: u32) -> Result<(), ProtocolError> {
        if self.allowed_uids.contains(&uid) {
            Ok(())
        } else {
            Err(ProtocolError::new(
                ErrorCode::Unauthorized,
                "peer UID is not allowed",
            ))
        }
    }
    /// Fixed read-only systemctl show; uses the separately allowed status executable.
    pub(crate) fn prepare_observe(&self, unit: &str) -> Result<PreparedCommand, ProtocolError> {
        let request = OperationRequest::new(
            "observe".into(),
            1,
            Action::Systemctl {
                verb: SystemctlVerb::Status,
                unit: Some(unit.into()),
            },
        );
        let mut prepared = self.prepare(&request)?;
        prepared.args = vec!["show".into(), "--no-pager".into(),
            "--property=Id,LoadState,ActiveState,SubState,InvocationID,StateChangeTimestampMonotonic,FragmentPath,UnitFileState,NeedDaemonReload".into(),
            "--".into(), unit.into()];
        Ok(prepared)
    }
    pub(crate) fn prepare(
        &self,
        request: &OperationRequest,
    ) -> Result<PreparedCommand, ProtocolError> {
        request.check()?;
        super::validate::validate_action(&request.action).map_err(|e| denied(e.message()))?;
        if !self.resources.contains(&request.resource) {
            return Err(denied("resource is not managed by this runner"));
        }
        if let Action::Systemctl {
            unit: Some(unit), ..
        } = &request.action
        {
            if !self.known_units.contains(unit) {
                return Err(denied("unknown systemd unit"));
            }
        }
        let args = match &request.action {
            Action::Compose {
                project,
                spec,
                secret,
                ..
            } => {
                if request.expected_revision.is_none() || request.timeout_ms != 60_000 {
                    return Err(denied(
                        "Compose requires checked baseline and bounded budget",
                    ));
                }
                super::compose::prepare(self, project, Some(spec), secret.as_ref())?;
                vec![]
            }
            Action::NginxPublish { site, spec } => {
                if request.expected_revision.is_none() || request.timeout_ms != 60_000 {
                    return Err(denied(
                        "Nginx requires a baseline hash and the bounded transaction budget",
                    ));
                }
                super::nginx::prepare(self, site, Some(spec))?;
                vec![] // The Nginx executor owns every command argument.
            }
            Action::IptablesList => vec!["-L".into(), "-n".into(), "--line-numbers".into()],
            Action::UfwStatus => vec!["status".into()],
            // Free-form extension arguments need a separately designed semantic policy.
            Action::IptablesAppend { .. } => {
                return Err(denied(
                    "free-form iptables append is unsupported by the socket runner",
                ))
            }
            Action::IptablesDelete { chain, num } => {
                vec!["-D".into(), chain.clone(), num.to_string()]
            }
            Action::IptablesAllowPort {
                port,
                protocol,
                jump,
            } => {
                if *port == 0
                    || !matches!(protocol.as_str(), "tcp" | "udp")
                    || !matches!(jump.as_str(), "ACCEPT" | "DROP" | "REJECT")
                {
                    return Err(denied("invalid port rule semantics"));
                }
                vec![
                    "-A".into(),
                    "INPUT".into(),
                    "-p".into(),
                    protocol.clone(),
                    "--dport".into(),
                    port.to_string(),
                    "-j".into(),
                    jump.clone(),
                ]
            }
            Action::Systemctl {
                verb: SystemctlVerb::ListUnits,
                ..
            } => vec![
                "list-units".into(),
                "--type=service".into(),
                "--no-pager".into(),
                "--no-legend".into(),
            ],
            Action::Systemctl { verb, unit } => {
                let mut args = vec![
                    verb.as_str().into(),
                    "--".into(),
                    unit.clone().expect("validated unit"),
                ];
                if *verb == SystemctlVerb::Status {
                    args = vec![
                        "status".into(),
                        "--no-pager".into(),
                        "--lines=20".into(),
                        "--".into(),
                        unit.clone().unwrap(),
                    ];
                }
                args
            }
        };
        let path = self
            .executables
            .get(request.action.id())
            .ok_or_else(|| denied("action is not allowed"))?;
        let executable = secure_fs::open(path, libc::O_RDONLY | libc::O_NONBLOCK, 0)
            .map_err(|e| denied(format!("invalid executable: {e}")))?;
        let meta = executable.metadata().map_err(|e| denied(e.to_string()))?;
        if !meta.is_file() || meta.mode() & 0o111 == 0 {
            return Err(denied("executable must be an executable regular file"));
        }
        Ok(PreparedCommand { executable, args })
    }
}

pub(crate) struct PreparedCommand {
    executable: File,
    args: Vec<String>,
}
impl PreparedCommand {
    pub(crate) fn with_args(&self, args: Vec<String>) -> Result<Self, ProtocolError> {
        Ok(Self {
            executable: self
                .executable
                .try_clone()
                .map_err(|e| denied(e.to_string()))?,
            args,
        })
    }
    pub(crate) fn command(&self) -> Command {
        // Pin the checked inode across exec. This also prevents a path replacement race.
        let fd = self.executable.as_raw_fd();
        let mut command = Command::new(format!("/proc/self/fd/{fd}"));
        command
            .args(&self.args)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin")
            .env("LANG", "C")
            .env("LC_ALL", "C")
            .env("HOME", "/")
            .env("SYSTEMD_PAGER", "")
            .env("SYSTEMD_COLORS", "0")
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        // SAFETY: pre_exec only invokes async-signal-safe syscalls. Keep the executable
        // descriptor through exec, including a trusted script interpreter's reopening it.
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(fd, libc::F_SETFD, 0) == -1 || libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        command
    }
}
