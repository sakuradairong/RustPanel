//! Independent append-only fsynced evidence; accepts also advance resource fencing.
//! No compaction/automatic eviction: capacity exhaustion refuses new operations.
use super::{
    protocol::{
        digest, ErrorCode, OperationRequest, OperationResult, OperationState, ProtocolError,
        MAX_RESPONSE_BYTES,
    },
    secure_fs,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

pub const DEFAULT_JOURNAL_BYTES: u64 = 8 * 1024 * 1024;
pub const MAX_JOURNAL_BYTES: u64 = 256 * 1024 * 1024;

/// Retains the runner's exclusive directory lock throughout an offline restore.
/// Replay is read-only: absence, corruption, a running runner, or unresolved effects
/// cannot be turned into an empty/healthy journal by maintenance.
pub struct RestoreJournalGuard {
    _journal: Journal,
}
pub fn verify_for_restore(directory: &Path) -> Result<RestoreJournalGuard, ProtocolError> {
    let directory = crate::local_fs::Directory::open(directory).map_err(unavailable)?;
    let meta = directory.file.metadata().map_err(unavailable)?;
    if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o7777 != 0o700 {
        return Err(unavailable("runner journal must be owned by maintenance user with mode 0700"));
    }
    if unsafe { libc::flock(directory.file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(unavailable("runner journal locked; stop runner before restore"));
    }
    let file = directory.regular(std::ffi::OsStr::new("operations.log")).map_err(unavailable)?;
    let meta = file.metadata().map_err(unavailable)?;
    if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o7777 != 0o600 || meta.len() > MAX_JOURNAL_BYTES {
        return Err(unavailable("unsafe runner journal file"));
    }
    let mut journal = Journal {
        path: directory.path.join("operations.log"),
        _directory: directory.file, file, length: meta.len(), capacity: MAX_JOURNAL_BYTES,
        poisoned: false, results: BTreeMap::new(), generations: BTreeMap::new(),
    };
    journal.replay()?;
    if journal.results.values().any(|r| matches!(r.state, OperationState::Unknown | OperationState::NeedsAttention)) {
        return Err(unavailable("runner journal contains unknown/needs_attention operations; manual verification required before restore"));
    }
    Ok(RestoreJournalGuard { _journal: journal })
}
fn unavailable(e: impl std::fmt::Display) -> ProtocolError {
    ProtocolError::new(ErrorCode::JournalUnavailable, e.to_string())
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "record", rename_all = "snake_case", deny_unknown_fields)]
enum Record {
    Accept {
        request: OperationRequest,
        peer_uid: u32,
    },
    Complete {
        result: OperationResult,
    },
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    version: u16,
    checksum: String,
    payload: String,
}

pub(crate) struct Journal {
    _directory: File,
    file: File,
    path: PathBuf,
    length: u64,
    capacity: u64,
    poisoned: bool,
    results: BTreeMap<String, OperationResult>,
    generations: BTreeMap<String, u64>,
}
impl Journal {
    pub(crate) fn open(directory: &Path, capacity: u64) -> Result<Self, ProtocolError> {
        if capacity == 0 || capacity > MAX_JOURNAL_BYTES {
            return Err(unavailable("invalid journal capacity"));
        }
        let parent = directory
            .parent()
            .ok_or_else(|| unavailable("journal needs parent directory"))?;
        let parent_fd =
            secure_fs::open(parent, libc::O_RDONLY | libc::O_DIRECTORY, 0).map_err(unavailable)?;
        match fs::DirBuilder::new().mode(0o700).create(directory) {
            Ok(()) => parent_fd.sync_all().map_err(unavailable)?,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(unavailable(e)),
        }
        let directory_fd = secure_fs::open(directory, libc::O_RDONLY | libc::O_DIRECTORY, 0)
            .map_err(unavailable)?;
        let meta = directory_fd.metadata().map_err(unavailable)?;
        if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
            return Err(unavailable(
                "journal directory must be owned by runner with mode 0700",
            ));
        }
        // SAFETY: live directory FD. A second runner must not race replay or append.
        if unsafe { libc::flock(directory_fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(unavailable("journal is already locked"));
        }
        let path = directory.join("operations.log");
        // The parent is private and pinned for this runner's lifetime.
        let file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
            .map_err(unavailable)?;
        let meta = file.metadata().map_err(unavailable)?;
        if !meta.is_file()
            || meta.uid() != unsafe { libc::geteuid() }
            || meta.mode() & 0o077 != 0
            || meta.nlink() != 1
            || meta.len() > capacity
        {
            return Err(unavailable("unsafe or over-capacity journal file"));
        }
        file.sync_all().map_err(unavailable)?;
        directory_fd.sync_all().map_err(unavailable)?;
        let mut journal = Self {
            _directory: directory_fd,
            file,
            path,
            length: meta.len(),
            capacity,
            poisoned: false,
            results: BTreeMap::new(),
            generations: BTreeMap::new(),
        };
        journal.replay()?;
        Ok(journal)
    }
    fn replay(&mut self) -> Result<(), ProtocolError> {
        let mut reader = self.file.try_clone().map_err(unavailable)?;
        let mut remaining = self.length;
        while remaining != 0 {
            let mut header = [0u8; 4];
            reader.read_exact(&mut header).map_err(unavailable)?;
            let len = u32::from_be_bytes(header) as u64;
            if len == 0 || len > (MAX_RESPONSE_BYTES * 2) as u64 || len + 4 > remaining {
                return Err(unavailable(
                    "torn or oversized journal frame; manual recovery required",
                ));
            }
            let mut bytes = vec![0; len as usize];
            reader.read_exact(&mut bytes).map_err(unavailable)?;
            let envelope: Envelope = serde_json::from_slice(&bytes).map_err(unavailable)?;
            if envelope.version != 1 || envelope.checksum != digest(envelope.payload.as_bytes()) {
                return Err(unavailable("journal version/checksum mismatch"));
            }
            let record: Record = serde_json::from_str(&envelope.payload).map_err(unavailable)?;
            match record {
                Record::Accept { request, peer_uid } => {
                    request.check()?;
                    if self.results.contains_key(&request.operation_id)
                        || request.generation < self.generation(&request.resource)
                        || self.blocked(&request.resource)
                    {
                        return Err(unavailable("inconsistent journal accept"));
                    }
                    self.generations
                        .insert(request.resource.clone(), request.generation);
                    self.results.insert(
                        request.operation_id.clone(),
                        OperationResult::unknown(
                            &request,
                            peer_uid,
                            "accepted without durable completion; reconcile before new writes",
                        ),
                    );
                }
                Record::Complete { result } => {
                    let old = self
                        .results
                        .get(&result.operation_id)
                        .ok_or_else(|| unavailable("completion without accept"))?;
                    if old.state != OperationState::Unknown
                        || old.request_hash != result.request_hash
                        || old.resource != result.resource
                        || old.generation != result.generation
                        || old.peer_uid != result.peer_uid
                    {
                        return Err(unavailable("inconsistent journal completion"));
                    }
                    self.results.insert(result.operation_id.clone(), result);
                }
            }
            remaining -= len + 4;
        }
        Ok(())
    }
    pub(crate) fn inspect(&self, id: &str) -> Option<OperationResult> {
        self.results.get(id).cloned()
    }
    pub(crate) fn generation(&self, resource: &str) -> u64 {
        self.generations.get(resource).copied().unwrap_or(0)
    }
    pub(crate) fn blocked(&self, resource: &str) -> bool {
        self.results.values().any(|r| {
            (r.resource == resource
                || (resource.starts_with("nginx:") && r.resource.starts_with("nginx:")))
                && matches!(
                    r.state,
                    OperationState::Unknown | OperationState::NeedsAttention
                )
        })
    }
    fn encode(record: &Record) -> Result<Vec<u8>, ProtocolError> {
        let payload = serde_json::to_string(record).map_err(unavailable)?;
        let envelope = Envelope {
            version: 1,
            checksum: digest(payload.as_bytes()),
            payload,
        };
        let bytes = serde_json::to_vec(&envelope).map_err(unavailable)?;
        let mut frame = (bytes.len() as u32).to_be_bytes().to_vec();
        frame.extend(bytes);
        Ok(frame)
    }
    fn append(&mut self, bytes: &[u8]) -> Result<(), ProtocolError> {
        let result = (|| {
            if self.poisoned {
                return Err(unavailable(
                    "journal is poisoned; restart/manual recovery required",
                ));
            }
            let path_file = secure_fs::open(&self.path, libc::O_RDONLY | libc::O_NONBLOCK, 0)
                .map_err(unavailable)?;
            let path_meta = path_file.metadata().map_err(unavailable)?;
            let meta = self.file.metadata().map_err(unavailable)?;
            if meta.dev() != path_meta.dev()
                || meta.ino() != path_meta.ino()
                || meta.len() != self.length
                || meta.nlink() != 1
                || meta.mode() & 0o777 != 0o600
            {
                return Err(unavailable("journal was modified outside the runner"));
            }
            if self.length + bytes.len() as u64 > self.capacity {
                return Err(unavailable("journal capacity exhausted"));
            }
            self.file.write_all(bytes).map_err(unavailable)?;
            self.file.sync_all().map_err(unavailable)?;
            self.length += bytes.len() as u64;
            Ok(())
        })();
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
    pub(crate) fn accept(
        &mut self,
        request: &OperationRequest,
        peer_uid: u32,
    ) -> Result<(), ProtocolError> {
        let bytes = Self::encode(&Record::Accept {
            request: request.clone(),
            peer_uid,
        })?;
        // Envelope double escaping can use up to twelve bytes per raw output byte.
        let reserve = request.output_limit as u64 * 12 + 8192;
        if self.length + bytes.len() as u64 + reserve > self.capacity {
            return Err(unavailable("journal capacity cannot reserve a result"));
        }
        self.append(&bytes)?; // MUST precede any spawn.
        self.generations
            .insert(request.resource.clone(), request.generation);
        self.results.insert(
            request.operation_id.clone(),
            OperationResult::unknown(request, peer_uid, "accepted; result not yet durable"),
        );
        Ok(())
    }
    pub(crate) fn remember_unknown(&mut self, result: OperationResult) {
        debug_assert_eq!(result.state, OperationState::Unknown);
        self.results.insert(result.operation_id.clone(), result);
    }
    pub(crate) fn complete(&mut self, result: OperationResult) -> Result<(), ProtocolError> {
        let bytes = Self::encode(&Record::Complete {
            result: result.clone(),
        })?;
        self.append(&bytes)?; // MUST precede any success/failure response.
        self.results.insert(result.operation_id.clone(), result);
        Ok(())
    }
}

impl Drop for Journal {
    fn drop(&mut self) {
        // Explicit unlock matters in multithreaded callers: a concurrent fork may
        // briefly inherit CLOEXEC descriptors until exec. Closing our FD alone
        // would leave that inherited open-file description holding the lock.
        unsafe {
            libc::flock(self._directory.as_raw_fd(), libc::LOCK_UN);
        }
    }
}
