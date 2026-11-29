//! Root-owned Compose policy, operation-scoped secrets, and durable typed evidence.
use super::{
    policy::{PreparedCommand, RunnerPolicy},
    protocol::{
        digest, ErrorCode, OperationRequest, OperationResult, OperationState, ProtocolError,
    },
    secure_fs,
};
use crate::{
    compose::{ComposeSpec, ComposeVerb},
    secrets::{decrypt_guarded, MasterKey, SecretRecord},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs::File,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::PathBuf,
};
use zeroize::Zeroize;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposePolicy {
    pub state_dir: PathBuf,
    /// Install on private tmpfs (/run), separate from persistent control state.
    pub runtime_dir: PathBuf,
    pub kek_file: PathBuf,
    pub key_id: String,
    pub http_images: BTreeSet<String>,
    pub postgres_images: BTreeSet<String>,
    pub listen_ports: BTreeSet<u16>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeObservation {
    pub project: String,
    pub revision: String,
    pub generation: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeEvidence {
    pub project: String,
    pub spec_hash: String,
    pub before_hash: String,
    pub after_hash: String,
    pub verb: ComposeVerb,
    pub verified: bool,
    pub volumes_preserved: bool,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    spec: ComposeSpec,
    stopped: bool,
}
pub(crate) fn after_revision(spec: &ComposeSpec, verb: ComposeVerb, before: &str) -> String {
    if matches!(verb, ComposeVerb::Deploy | ComposeVerb::Stop) {
        digest(
            &serde_json::to_vec(&State {
                spec: spec.clone(),
                stopped: verb == ComposeVerb::Stop,
            })
            .expect("state"),
        )
    } else {
        before.into()
    }
}
pub(crate) struct Context {
    policy: ComposePolicy,
    project: String,
    _state: File,
    _runtime: File,
}
fn denied(message: &str) -> ProtocolError {
    ProtocolError::new(ErrorCode::PolicyDenied, message)
}
fn io_error(_: std::io::Error) -> ProtocolError {
    denied("Compose private filesystem unavailable")
}
impl Context {
    fn path(&self) -> PathBuf {
        self.policy.state_dir.join(format!("{}.json", self.project))
    }
    fn read(&self) -> Result<Vec<u8>, ProtocolError> {
        match secure_fs::open(&self.path(), libc::O_RDONLY | libc::O_NONBLOCK, 0) {
            Ok(f) => {
                let m = f.metadata().map_err(io_error)?;
                if !m.is_file() || m.nlink() != 1 || m.mode() & 0o777 != 0o600 {
                    return Err(denied("invalid Compose state file"));
                }
                let mut bytes = Vec::new();
                f.take(16385).read_to_end(&mut bytes).map_err(io_error)?;
                if bytes.len() > 16384 {
                    return Err(denied("Compose state too large"));
                }
                let state: State =
                    serde_json::from_slice(&bytes).map_err(|_| denied("invalid Compose state"))?;
                state
                    .spec
                    .validate()
                    .map_err(|_| denied("invalid stored Compose spec"))?;
                Ok(bytes)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(io_error(e)),
        }
    }
}
pub(crate) fn prepare(
    policy: &RunnerPolicy,
    project: &str,
    spec: Option<&ComposeSpec>,
    secret: Option<&SecretRecord>,
) -> Result<Context, ProtocolError> {
    if !crate::compose::project_id(project)
        || !policy.resources.contains(&format!("compose:{project}"))
    {
        return Err(denied("unmanaged Compose project"));
    }
    let policy = policy
        .compose
        .clone()
        .ok_or_else(|| denied("Compose policy required"))?;
    let state = secure_fs::open(&policy.state_dir, libc::O_RDONLY | libc::O_DIRECTORY, 0)
        .map_err(io_error)?;
    let runtime = secure_fs::open(&policy.runtime_dir, libc::O_RDONLY | libc::O_DIRECTORY, 0)
        .map_err(io_error)?;
    for dir in [&state, &runtime] {
        if dir.metadata().map_err(io_error)?.mode() & 0o777 != 0o700 {
            return Err(denied("Compose directories require mode 0700"));
        }
    }
    // Pin/check every KEK path component; loader retains the 0600/owner contract.
    let key_file = secure_fs::open(&policy.kek_file, libc::O_RDONLY | libc::O_NONBLOCK, 0)
        .map_err(io_error)?;
    if key_file.metadata().map_err(io_error)?.nlink() != 1 {
        return Err(denied("KEK hard links forbidden"));
    }
    if let Some(spec) = spec {
        spec.validate()
            .map_err(|_| denied("Compose semantics rejected"))?;
        if !policy.http_images.contains(&spec.services["http"].image)
            || !policy
                .postgres_images
                .contains(&spec.services["postgres"].image)
            || !policy.listen_ports.contains(&spec.port())
        {
            return Err(denied("Compose image/port not in root catalog"));
        }
        if !spec
            .secret_ref()
            .starts_with(&format!("compose/{project}/"))
        {
            return Err(denied("credential belongs to another project"));
        }
        if let Some(secret) = secret {
            if secret.name != spec.secret_ref()
                || secret.purpose != "postgres"
                || secret.sealed.key_id != policy.key_id
                || secret.sealed.ciphertext.len() > 4096
            {
                return Err(denied("credential binding rejected"));
            }
        }
    }
    let context = Context {
        policy,
        project: project.into(),
        _state: state,
        _runtime: runtime,
    };
    if let Some(spec) = spec {
        let bytes = context.read()?;
        if !bytes.is_empty() {
            let old: State = serde_json::from_slice(&bytes).map_err(|_| denied("invalid state"))?;
            // Changing PG image or password against an existing volume needs a data migration.
            if old.spec.services["postgres"] != spec.services["postgres"]
                || old.spec.secret_ref() != spec.secret_ref()
            {
                return Err(denied("PG image/credential upgrade requires a separate data migration; no automatic data rollback"));
            }
        }
    }
    Ok(context)
}
pub(crate) fn observe(
    policy: &RunnerPolicy,
    project: &str,
    generation: u64,
) -> Result<ComposeObservation, ProtocolError> {
    let context = prepare(policy, project, None, None)?;
    Ok(ComposeObservation {
        project: project.into(),
        revision: digest(&context.read()?),
        generation,
    })
}

/// This path never retains arbitrary docker stdout/stderr in journal or API evidence.
async fn command(
    prepared: &PreparedCommand,
    request: &OperationRequest,
    uid: u32,
    base: &[String],
    args: &[&str],
) -> OperationResult {
    let mut argv = base.to_vec();
    argv.extend(args.iter().map(|a| (*a).into()));
    let mut sub = request.clone();
    sub.timeout_ms = if matches!(args.first(), Some(&"config") | Some(&"ps")) {
        5_000
    } else {
        25_000
    };
    sub.output_limit = request.output_limit.min(8192);
    match prepared.with_args(argv) {
        Ok(p) => super::host::execute(p, &sub, uid).await,
        Err(_) => OperationResult::unknown(request, uid, "Compose executable unavailable"),
    }
}
fn wipe(result: &mut OperationResult) {
    result.stdout.zeroize();
    result.stderr.zeroize();
}
#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute(
    context: Context,
    prepared: PreparedCommand,
    request: &OperationRequest,
    uid: u32,
    verb: ComposeVerb,
    spec: &ComposeSpec,
    secret: Option<&SecretRecord>,
) -> OperationResult {
    let mut result = OperationResult::unknown(
        request,
        uid,
        "Compose effect or health unconfirmed; inspect required",
    );
    // RAII unlinks every operation file on success, error, unwind or cancellation.
    // No overwrite: Docker bind mounts may retain their runtime inode while containers run.
    let work = match tempfile::Builder::new()
        .prefix("operation-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(&context.policy.runtime_dir)
    {
        Ok(d) => d,
        Err(_) => return result,
    };
    let mut result = async {
        let setup = (|| -> Result<Vec<String>, ProtocolError> {
            let secret = secret.ok_or_else(|| denied("encrypted credential required"))?;
            let key = MasterKey::from_file(&context.policy.kek_file, &context.policy.key_id)
                .map_err(|_| denied("KEK unavailable"))?;
            let plain = decrypt_guarded(&key, &secret.purpose, &secret.name, &secret.sealed)
                .map_err(|_| denied("credential decryption failed"))?;
            if plain.is_empty()
                || plain.len() > 1024
                || plain.contains(&0)
                || plain.contains(&b'\n')
            {
                return Err(denied("invalid database credential"));
            }
            let secret_path = work.path().join("pg_password");
            let mut file = secure_fs::open(
                &secret_path,
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
                0o600,
            )
            .map_err(io_error)?;
            file.write_all(&plain).map_err(io_error)?;
            file.sync_all().map_err(io_error)?;
            drop(plain);
            let compose_path = work.path().join("compose.json");
            let mut file = secure_fs::open(
                &compose_path,
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
                0o600,
            )
            .map_err(io_error)?;
            serde_json::to_writer(
                &mut file,
                &spec.render(
                    secret_path
                        .to_str()
                        .ok_or_else(|| denied("non UTF-8 runtime path"))?,
                ),
            )
            .map_err(|_| denied("Compose render failed"))?;
            file.sync_all().map_err(io_error)?;
            Ok(vec![
                "compose".into(),
                "--project-name".into(),
                format!("rp-{}", context.project),
                "--project-directory".into(),
                work.path().to_string_lossy().into(),
                "--env-file".into(),
                "/dev/null".into(),
                "-f".into(),
                compose_path.to_string_lossy().into(),
            ])
        })();
        let base = match setup {
            Ok(v) => v,
            Err(error) => {
                result.state = OperationState::Failed;
                result.detail = format!(
                    "credential materialization rejected before Docker execution: {}",
                    error.message
                );
                return result;
            }
        };
        let started = std::time::Instant::now();
        let mut check = command(&prepared, request, uid, &base, &["config", "--quiet"]).await;
        let checked = check.state;
        wipe(&mut check);
        if checked != OperationState::Succeeded {
            result.state = checked;
            result.detail = "Compose validation unsuccessful; no deployment attempted".into();
            return result;
        }
        if !context
            .read()
            .is_ok_and(|bytes| Some(digest(&bytes)) == request.expected_revision)
        {
            return result;
        }
        if verb == ComposeVerb::Deploy || verb == ComposeVerb::Stop {
            let args = if verb == ComposeVerb::Deploy {
                vec![
                    "up",
                    "--detach",
                    "--force-recreate",
                    "--wait",
                    "--wait-timeout",
                    "20",
                    "--no-build",
                    "--pull",
                    "never",
                ]
            } else {
                vec!["stop", "--timeout", "10"]
            };
            let mut effect = command(&prepared, request, uid, &base, &args).await;
            let state = effect.state;
            wipe(&mut effect);
            if state != OperationState::Succeeded {
                return result;
            } // partial effects are unknown, never destroy volumes
        }
        if started.elapsed().as_secs() >= 55 {
            return result;
        }
        if verb != ComposeVerb::Validate {
            let mut health = command(
                &prepared,
                request,
                uid,
                &base,
                &["ps", "--all", "--format", "json"],
            )
            .await;
            let verified = health.state == OperationState::Succeeded
                && health_matches(&health.stdout, spec, verb == ComposeVerb::Stop);
            wipe(&mut health);
            if !verified {
                return result;
            }
        }
        let before = request.expected_revision.clone().expect("checked");
        let mut after = before.clone();
        if matches!(verb, ComposeVerb::Deploy | ComposeVerb::Stop) {
            let persist = (|| -> Result<String, ProtocolError> {
                if digest(&context.read()?) != before {
                    return Err(denied("Compose state drift"));
                }
                let bytes = serde_json::to_vec(&State {
                    spec: spec.clone(),
                    stopped: verb == ComposeVerb::Stop,
                })
                .expect("state");
                let mut file =
                    tempfile::NamedTempFile::new_in(&context.policy.state_dir).map_err(io_error)?;
                file.write_all(&bytes).map_err(io_error)?;
                file.as_file().sync_all().map_err(io_error)?;
                file.persist(context.path())
                    .map_err(|_| denied("state publication failed"))?;
                context._state.sync_all().map_err(io_error)?;
                Ok(digest(&bytes))
            })();
            match persist {
                Ok(hash) => after = hash,
                Err(_) => return result,
            }
        }
        result.state = OperationState::Succeeded;
        result.exit_code = Some(0);
        result.detail =
            "Compose policy, command and typed postconditions verified; volumes preserved".into();
        result.compose = Some(Box::new(ComposeEvidence {
            project: context.project.clone(),
            spec_hash: spec.hash(),
            before_hash: before,
            after_hash: after,
            verb,
            verified: true,
            volumes_preserved: true,
        }));
        result
    }
    .await;
    // Explicit cleanup failure remains unknown, even if Docker effects succeeded.
    if work.close().is_err() {
        result.state = OperationState::Unknown;
        result.detail = "operation file cleanup unconfirmed".into();
    }
    result
}
fn health_matches(output: &str, spec: &ComposeSpec, stopped: bool) -> bool {
    let rows: Vec<serde_json::Value> = match serde_json::from_str(output) {
        Ok(v) => v,
        Err(_) => match output
            .lines()
            .map(serde_json::from_str)
            .collect::<Result<Vec<_>, _>>()
        {
            Ok(v) => v,
            Err(_) => return false,
        },
    };
    if rows.len() != 2 {
        return false;
    }
    ["http", "postgres"].iter().all(|name| {
        let matching: Vec<_> = rows.iter().filter(|r| r["Service"] == *name).collect();
        matching.len() == 1
            && matching[0]["Image"] == spec.services[*name].image
            && if stopped {
                matching[0]["State"] == "exited"
            } else {
                matching[0]["State"] == "running" && matching[0]["Health"] == "healthy"
            }
    })
}
