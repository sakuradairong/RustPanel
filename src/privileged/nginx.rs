//! A bounded, server-owned Nginx transaction. No client paths, directives or argv.
use super::{
    policy::{PreparedCommand, RunnerPolicy},
    protocol::{
        digest, ErrorCode, NginxEvidence, NginxObservation, OperationRequest, OperationResult,
        OperationState, ProtocolError,
    },
    secure_fs,
};
use crate::models::webserver::nginx::{absolute_path, domain, site_id, NginxSpec};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::CString,
    fs::File,
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::MetadataExt,
    },
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

const MAX_CONFIG: usize = 32 * 1024;
const MAX_SITES: usize = 128;
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NginxPolicy {
    pub sites_dir: PathBuf,
    pub main_config: PathBuf,
    pub roots: BTreeSet<PathBuf>,
    pub listen_ports: BTreeSet<u16>,
    pub recovery_probes: BTreeMap<String, HttpProbe>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpProbe {
    pub port: u16,
    pub host: String,
    pub path: String,
    pub status: u16,
}
fn denied(e: impl std::fmt::Display) -> ProtocolError {
    ProtocolError::new(ErrorCode::PolicyDenied, e.to_string())
}
fn io(e: impl std::fmt::Display) -> ProtocolError {
    ProtocolError::new(ErrorCode::Transport, e.to_string())
}
fn drift() -> ProtocolError {
    ProtocolError::new(
        ErrorCode::Conflict,
        "Nginx drift: discover/observe then explicitly adopt before updating",
    )
}
fn cstring(s: &str) -> Result<CString, ProtocolError> {
    CString::new(s).map_err(denied)
}
fn safe_path(path: &Path) -> Result<(), ProtocolError> {
    if !path.to_str().is_some_and(absolute_path) {
        return Err(denied("Nginx policy requires literal absolute paths"));
    }
    Ok(())
}
fn directory(path: &Path) -> Result<File, ProtocolError> {
    safe_path(path)?;
    secure_fs::open(path, libc::O_RDONLY | libc::O_DIRECTORY, 0).map_err(denied)
}
fn read_file(mut file: File) -> Result<Vec<u8>, ProtocolError> {
    let meta = file.metadata().map_err(io)?;
    if !meta.is_file() || meta.nlink() != 1 || meta.len() > MAX_CONFIG as u64 {
        return Err(denied(
            "Nginx config must be bounded, regular and single-linked",
        ));
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take((MAX_CONFIG + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(io)?;
    if bytes.len() > MAX_CONFIG {
        return Err(denied("Nginx config too large"));
    }
    Ok(bytes)
}
fn read_at(dir: &File, name: &str) -> Result<Option<Vec<u8>>, ProtocolError> {
    let name = cstring(name)?;
    // SAFETY: valid directory descriptor and NUL-terminated leaf name.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        let e = std::io::Error::last_os_error();
        return if e.kind() == std::io::ErrorKind::NotFound {
            Ok(None)
        } else {
            Err(denied(e))
        };
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let meta = file.metadata().map_err(io)?;
    if (meta.uid() != 0 && meta.uid() != unsafe { libc::geteuid() }) || meta.mode() & 0o022 != 0 {
        return Err(denied(
            "Nginx files must be server-owned and not group/other writable",
        ));
    }
    read_file(file).map(Some)
}
fn hash(bytes: &Option<Vec<u8>>) -> String {
    bytes
        .as_ref()
        .map(|b| digest(b))
        .unwrap_or_else(|| digest(b"rustpanel:nginx:absent"))
}
/// Own only the inode created by this operation. A collision is never ours to clean.
struct Temporary<'a> {
    dir: &'a File,
    name: CString,
    file: File,
    keep: bool,
}
impl Drop for Temporary<'_> {
    fn drop(&mut self) {
        if self.keep {
            return;
        }
        let mut current = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: live dirfd, valid CString and writable stat storage; no symlink traversal.
        if unsafe {
            libc::fstatat(
                self.dir.as_raw_fd(),
                self.name.as_ptr(),
                current.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return;
        }
        let current = unsafe { current.assume_init() };
        if let Ok(owned) = self.file.metadata() {
            if (current.st_dev, current.st_ino) == (owned.dev(), owned.ino()) {
                // SAFETY: remove only our still-matching leaf in the pinned directory.
                unsafe {
                    libc::unlinkat(self.dir.as_raw_fd(), self.name.as_ptr(), 0);
                }
                let _ = self.dir.sync_all();
            }
        }
    }
}
fn write_at<'a>(dir: &'a File, name: &str, bytes: &[u8]) -> Result<Temporary<'a>, ProtocolError> {
    let name = cstring(name)?;
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(io(std::io::Error::last_os_error()));
    }
    // SAFETY: openat returned a new, exclusively owned file descriptor.
    let file = unsafe { File::from_raw_fd(fd) };
    let mut temporary = Temporary {
        dir,
        name,
        file,
        keep: false,
    };
    temporary.file.write_all(bytes).map_err(io)?;
    temporary.file.sync_all().map_err(io)?;
    dir.sync_all().map_err(io)?;
    Ok(temporary)
}
fn rename(dir: &File, from: &str, to: &str) -> Result<(), ProtocolError> {
    let (from, to) = (cstring(from)?, cstring(to)?);
    if unsafe { libc::renameat(dir.as_raw_fd(), from.as_ptr(), dir.as_raw_fd(), to.as_ptr()) } != 0
    {
        return Err(io(std::io::Error::last_os_error()));
    }
    dir.sync_all().map_err(io)
}
fn unlink(dir: &File, name: &str) -> Result<(), ProtocolError> {
    let name = cstring(name)?;
    if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) } != 0 {
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::NotFound {
            return Err(io(e));
        }
    }
    dir.sync_all().map_err(io)
}

pub(crate) struct Context {
    policy: NginxPolicy,
    dir: File,
    main_dir: File,
    main_name: String,
    main: Vec<u8>,
    sites: BTreeMap<String, Vec<u8>>,
    target: String,
    before: Option<Vec<u8>>,
}
impl Context {
    pub(crate) fn check_expected(&self, expected: Option<&str>) -> Result<(), ProtocolError> {
        if expected != Some(hash(&self.before).as_str()) {
            return Err(drift());
        }
        Ok(())
    }
    fn recovery_probe(&self, site: &str) -> Result<(HttpProbe, Option<String>), ProtocolError> {
        let original = self.before.as_deref().unwrap_or_default();
        if !original.starts_with(b"# RustPanel managed Nginx\n") {
            return Ok((self.policy.recovery_probes[site].clone(), None));
        }
        let text = std::str::from_utf8(original).map_err(denied)?;
        let field = |prefix: &str, suffix: &str| {
            text.lines().find_map(|l| {
                l.trim()
                    .strip_prefix(prefix)
                    .and_then(|s| s.strip_suffix(suffix))
            })
        };
        let port = field("listen ", ";")
            .and_then(|s| s.parse::<u16>().ok())
            .filter(|p| self.policy.listen_ports.contains(p))
            .ok_or_else(|| denied("invalid prior managed listen port"))?;
        let host = field("server_name ", ";")
            .filter(|s| domain(s))
            .ok_or_else(|| denied("invalid prior managed host"))?;
        let token = field("return 200 \"", "\";")
            .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| denied("invalid prior managed fingerprint"))?;
        Ok((
            HttpProbe {
                port,
                host: host.into(),
                path: "/.__rustpanel_health".into(),
                status: 200,
            },
            Some(token.into()),
        ))
    }
    fn surroundings_unchanged(&self) -> Result<(), ProtocolError> {
        // Also detect trusted administrators replacing an ancestor while nginx awaits.
        for (path, pinned) in [
            (self.policy.sites_dir.as_path(), &self.dir),
            (self.policy.main_config.parent().unwrap(), &self.main_dir),
        ] {
            let current = directory(path)?.metadata().map_err(io)?;
            let old = pinned.metadata().map_err(io)?;
            if (current.dev(), current.ino()) != (old.dev(), old.ino()) {
                return Err(drift());
            }
        }
        if read_at(&self.main_dir, &self.main_name)?.as_ref() != Some(&self.main) {
            return Err(drift());
        }
        if snapshot(&self.dir, &self.target)? != self.sites {
            return Err(drift());
        }
        Ok(())
    }
    fn unchanged(&self) -> Result<(), ProtocolError> {
        self.surroundings_unchanged()?;
        if read_at(&self.dir, &self.target)? != self.before {
            return Err(drift());
        }
        Ok(())
    }
}
fn snapshot(dir: &File, target: &str) -> Result<BTreeMap<String, Vec<u8>>, ProtocolError> {
    let mut sites = BTreeMap::new();
    let entries = std::fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd())).map_err(io)?;
    for (count, entry) in entries.enumerate() {
        if count >= MAX_SITES * 4 {
            return Err(denied("managed directory entry quota exceeded"));
        }
        let entry = entry.map_err(io)?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| denied("non UTF-8 site filename"))?;
        if !name.ends_with(".conf") || name == target {
            continue;
        }
        if !site_id(name.trim_end_matches(".conf")) || sites.len() >= MAX_SITES {
            return Err(denied("invalid site filename or site quota exceeded"));
        }
        sites.insert(name.clone(), read_at(dir, &name)?.ok_or_else(drift)?);
    }
    Ok(sites)
}
pub(crate) fn prepare(
    policy: &RunnerPolicy,
    site: &str,
    spec: Option<&NginxSpec>,
) -> Result<Context, ProtocolError> {
    if !site_id(site) || !policy.resources.contains(&format!("nginx:{site}")) {
        return Err(denied("Nginx site is not allowlisted"));
    }
    let p = policy
        .nginx
        .as_ref()
        .ok_or_else(|| denied("managed Nginx policy required"))?;
    let recovery = p
        .recovery_probes
        .get(site)
        .ok_or_else(|| denied("server-owned recovery probe required"))?;
    if recovery.port == 0
        || !domain(&recovery.host)
        || !(200..400).contains(&recovery.status)
        || !recovery.path.starts_with('/')
        || recovery.path.len() > 256
        || !recovery
            .path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
        || recovery.path.split('/').any(|p| p == ".." || p == ".")
    {
        return Err(denied("invalid loopback recovery probe"));
    }
    if let Some(spec) = spec {
        spec.validate().map_err(denied)?;
        if !p.listen_ports.contains(&spec.listen) {
            return Err(denied("listen port not allowlisted"));
        }
        if let Some(root) = &spec.root {
            if !p.roots.iter().any(|base| Path::new(root).starts_with(base)) {
                return Err(denied("static root not allowlisted"));
            }
            directory(Path::new(root))?;
        }
    }
    safe_path(&p.main_config)?;
    if p.main_config.parent() == Some(p.sites_dir.as_path()) {
        return Err(denied(
            "main config must be outside the managed include directory",
        ));
    }
    let dir = directory(&p.sites_dir)?;
    let main_dir = directory(
        p.main_config
            .parent()
            .ok_or_else(|| denied("main config parent required"))?,
    )?;
    let main_name = p
        .main_config
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| denied("main config leaf required"))?
        .to_owned();
    let main = read_at(&main_dir, &main_name)?.ok_or_else(|| denied("main config missing"))?;
    let anchor = format!("include {}/*.conf;", p.sites_dir.display());
    let text = std::str::from_utf8(&main).map_err(denied)?;
    if text.lines().filter(|l| l.trim() == anchor).count() != 1 {
        return Err(denied(
            "main config must contain exactly one dedicated managed include line",
        ));
    }
    let target = format!("{site}.conf");
    if p.main_config == p.sites_dir.join(&target) {
        return Err(denied("main config must not be the managed site"));
    }
    let before = read_at(&dir, &target)?;
    let sites = snapshot(&dir, &target)?;
    Ok(Context {
        policy: p.clone(),
        dir,
        main_dir,
        main_name,
        main,
        sites,
        target,
        before,
    })
}
pub(crate) fn observe(
    policy: &RunnerPolicy,
    site: &str,
    generation: u64,
) -> Result<NginxObservation, ProtocolError> {
    let ctx = prepare(policy, site, None)?;
    Ok(NginxObservation {
        site: site.into(),
        exists: ctx.before.is_some(),
        observed_hash: hash(&ctx.before),
        content: String::from_utf8(ctx.before.unwrap_or_default()).map_err(denied)?,
        source: ctx
            .policy
            .sites_dir
            .join(ctx.target)
            .to_string_lossy()
            .into(),
        generation,
    })
}

async fn probe_once(probe: &HttpProbe, expected_body: Option<&str>) -> bool {
    let result = tokio::time::timeout(Duration::from_millis(500), async {
        let mut stream = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, probe.port)).await?;
        stream
            .write_all(
                format!(
                    "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                    probe.path, probe.host
                )
                .as_bytes(),
            )
            .await?;
        let mut response = Vec::new();
        stream.take(8193).read_to_end(&mut response).await?;
        if response.len() > 8192 {
            return Ok::<bool, std::io::Error>(false);
        }
        let text = String::from_utf8_lossy(&response);
        let Some((head, body)) = text.split_once("\r\n\r\n") else {
            return Ok(false);
        };
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok());
        Ok(status == Some(probe.status) && expected_body.is_none_or(|expected| body == expected))
    })
    .await;
    matches!(result, Ok(Ok(true)))
}
async fn probe(probe: &HttpProbe, expected_body: Option<&str>) -> bool {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if probe_once(probe, expected_body).await {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap_or(false)
}
async fn command(
    exe: &PreparedCommand,
    args: Vec<String>,
    request: &OperationRequest,
    uid: u32,
) -> Result<(), OperationState> {
    let prepared = exe.with_args(args).map_err(|_| OperationState::Failed)?;
    let mut bounded = request.clone();
    bounded.timeout_ms = 5_000;
    bounded.output_limit = 4096.min(request.output_limit);
    let result = super::host::execute(prepared, &bounded, uid).await;
    if result.state == OperationState::Succeeded {
        Ok(())
    } else {
        Err(result.state)
    }
}

/// Called only after journal.accept has fsynced. Every result is journaled by Runner.
pub(crate) async fn publish(
    ctx: Context,
    exe: PreparedCommand,
    request: &OperationRequest,
    uid: u32,
    spec: &NginxSpec,
) -> OperationResult {
    let mut result = OperationResult::unknown(request, uid, "Nginx transaction interrupted");
    let candidate = format!(".rp-{}.candidate", request.operation_id);
    let validation = format!(".rp-{}.validate", request.operation_id);
    let backup = format!(".rp-{}.backup", request.operation_id);
    let bytes = spec
        .render()
        .expect("independently validated spec")
        .into_bytes();
    let after = digest(&bytes);
    let before = hash(&ctx.before);
    let mut evidence = NginxEvidence {
        site: request.resource.trim_start_matches("nginx:").into(),
        before_hash: before.clone(),
        after_hash: Some(before),
        spec_hash: spec.spec_hash(),
        stages: vec![],
        probe_verified: false,
        configuration_only: true,
    };
    let anchor = format!("include {}/*.conf;", ctx.policy.sites_dir.display());
    let includes = std::iter::once(candidate.as_str())
        .chain(ctx.sites.keys().map(String::as_str))
        .map(|name| format!("include {};", ctx.policy.sites_dir.join(name).display()))
        .collect::<Vec<_>>()
        .join("\n");
    let main = String::from_utf8_lossy(&ctx.main)
        .lines()
        .map(|line| {
            if line.trim() == anchor {
                includes.as_str()
            } else {
                line
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    let reload = vec![
        "-c".into(),
        ctx.policy.main_config.to_string_lossy().into(),
        "-s".into(),
        "reload".into(),
    ];
    let mut published = false;
    let mut candidate_file = None;
    let mut validation_file = None;
    let mut backup_file = None;
    let attempt = async {
        ctx.unchanged().map_err(|_| OperationState::Failed)?;
        candidate_file =
            Some(write_at(&ctx.dir, &candidate, &bytes).map_err(|_| OperationState::Failed)?);
        validation_file = Some(
            write_at(&ctx.main_dir, &validation, main.as_bytes())
                .map_err(|_| OperationState::Failed)?,
        );
        command(
            &exe,
            vec![
                "-t".into(),
                "-c".into(),
                ctx.policy
                    .main_config
                    .parent()
                    .unwrap()
                    .join(&validation)
                    .to_string_lossy()
                    .into(),
            ],
            request,
            uid,
        )
        .await?;
        evidence.stages.push("validate".into());
        ctx.unchanged().map_err(|_| OperationState::Failed)?;
        if let Some(old) = &ctx.before {
            backup_file =
                Some(write_at(&ctx.dir, &backup, old).map_err(|_| OperationState::Failed)?);
        }
        ctx.unchanged().map_err(|_| OperationState::Failed)?;
        if read_at(&ctx.dir, &candidate)
            .map_err(|_| OperationState::Failed)?
            .as_deref()
            != Some(bytes.as_slice())
        {
            return Err(OperationState::Failed);
        }
        // Set before rename: a directory fsync error may follow a successful rename.
        published = true;
        rename(&ctx.dir, &candidate, &ctx.target).map_err(|_| OperationState::NeedsAttention)?;
        evidence.stages.push("atomic_publish_fsync".into());
        ctx.surroundings_unchanged()
            .map_err(|_| OperationState::NeedsAttention)?;
        command(&exe, reload.clone(), request, uid).await?;
        evidence.stages.push("reload".into());
        let health = HttpProbe {
            port: spec.listen,
            host: spec.server_name.clone(),
            path: "/.__rustpanel_health".into(),
            status: 200,
        };
        if !probe(&health, Some(&spec.spec_hash())).await {
            return Err(OperationState::Failed);
        }
        evidence.stages.push("probe".into());
        ctx.surroundings_unchanged()
            .map_err(|_| OperationState::NeedsAttention)?;
        if hash(&read_at(&ctx.dir, &ctx.target).map_err(|_| OperationState::NeedsAttention)?)
            != after
        {
            return Err(OperationState::NeedsAttention);
        }
        evidence.after_hash = Some(after.clone());
        evidence.probe_verified = true;
        Ok(())
    }
    .await;
    match attempt {
        Ok(()) => {
            result.state = OperationState::Succeeded;
            result.exit_code = Some(0);
            result.detail =
                "Nginx validated, published, reloaded and fingerprint probe verified".into();
        }
        Err(state) if !published => {
            result.state = state;
            result.exit_code = Some(1);
            result.detail="Nginx candidate rejected; live configuration untouched (or external drift preserved)".into();
        }
        // Unknown command exit must not race an unconfirmed child with rollback/reload.
        Err(OperationState::Unknown) => {
            result.detail="Nginx command exit unconfirmed; configuration may be published; inspect/manual recovery required".into();
        }
        Err(_) => {
            evidence.stages.push("compensating".into());
            let restored = async {
                // Never clobber a third party's edit, even while compensating.
                ctx.surroundings_unchanged()?;
                if hash(&read_at(&ctx.dir, &ctx.target)?) != after {
                    return Err(drift());
                }
                if read_at(&ctx.dir, &backup)? != ctx.before {
                    return Err(drift());
                }
                if ctx.before.is_some() {
                    rename(&ctx.dir, &backup, &ctx.target)?;
                } else {
                    unlink(&ctx.dir, &ctx.target)?;
                }
                evidence.stages.push("restore_fsync".into());
                command(&exe, reload.clone(), request, uid)
                    .await
                    .map_err(|_| io("rollback reload failed"))?;
                evidence.stages.push("restore_reload".into());
                let (recovery, token) = ctx.recovery_probe(&evidence.site)?;
                if !probe(&recovery, token.as_deref()).await {
                    return Err(io("rollback probe failed"));
                }
                ctx.surroundings_unchanged()?;
                if hash(&read_at(&ctx.dir, &ctx.target)?) != evidence.before_hash {
                    return Err(drift());
                }
                evidence.stages.push("restore_probe".into());
                Ok::<(), ProtocolError>(())
            }
            .await;
            if restored.is_ok() {
                result.state = OperationState::Compensated;
                result.exit_code = Some(1);
                evidence.probe_verified = true;
                result.detail="configuration rolled back and reload/probe verified; application data is NOT rolled back".into();
            } else {
                result.state = OperationState::NeedsAttention;
                result.exit_code = Some(1);
                result.detail="configuration recovery unconfirmed; manual attention required; application data is NOT rolled back".into();
            }
        }
    }
    evidence.after_hash = directory(&ctx.policy.sites_dir)
        .and_then(|dir| read_at(&dir, &ctx.target))
        .ok()
        .map(|bytes| hash(&bytes));
    let confirmed_hash = match result.state {
        OperationState::Succeeded => Some(after.as_str()),
        OperationState::Compensated => Some(evidence.before_hash.as_str()),
        _ => None,
    };
    if confirmed_hash.is_some() && evidence.after_hash.as_deref() != confirmed_hash {
        result.state = OperationState::NeedsAttention;
        result.exit_code = Some(1);
        evidence.probe_verified = false;
        result.detail = "final Nginx disk state changed or unreadable; external drift preserved; manual attention required".into();
    }
    if matches!(
        result.state,
        OperationState::Unknown | OperationState::NeedsAttention
    ) {
        for temporary in [&mut candidate_file, &mut validation_file, &mut backup_file]
            .into_iter()
            .flatten()
        {
            temporary.keep = true;
        }
    }
    result.nginx = Some(Box::new(evidence));
    result
}
