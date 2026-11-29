//! Local, versioned recovery points. SQLite is transactional; files are explicitly
//! non-quiesced snapshots. No HTTP, shell, KEK export, or production service startup.
mod manifest;
mod restore;
use crate::{
    local_fs::{absolute, Directory},
    maintenance::MaintenanceLock,
    repository::{
        backup::backup_database_file,
        migrations::{verify_database_file, EXPECTED_SCHEMA_VERSION},
    },
};
use crypto::{digest::Digest, sha2::Sha256};
use manifest::*;
pub use manifest::{BackupFile, Consistency, Manifest, Preconditions, Resource};
pub use restore::{restore, restore_drill, status, RestoreOptions, RestoreReport};
use serde::Serialize;
use std::{
    collections::BTreeSet,
    ffi::OsStr,
    fs::{self, File},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
fn fail<T>(message: impl Into<String>) -> Result<T> {
    Err(std::io::Error::other(message.into()).into())
}
fn now() -> String {
    chrono::Utc::now().to_rfc3339()
}
fn id(prefix: &str) -> String {
    format!("{prefix}-{:032x}", rand::random::<u128>())
}

pub struct CreateOptions<'a> {
    pub db: &'a Path,
    pub out: &'a Path,
    pub sites_dir: Option<&'a Path>,
    pub key_id: Option<&'a str>,
}
#[derive(Debug, Serialize)]
pub struct CheckReport {
    pub backup_id: String,
    pub schema_version: i64,
    pub files_verified: usize,
    pub sha256: &'static str,
    pub sqlite_integrity: &'static str,
    pub manifest: &'static str,
    pub secrets_decryption: &'static str,
}

/// Staging stays on the output filesystem. A NOREPLACE rename is the only publish.
struct Staging {
    dir: tempfile::TempDir,
    parent: Directory,
    name: std::ffi::OsString,
}
impl Staging {
    fn new(out: &Path) -> Result<Self> {
        let (parent, name) = Directory::parent(out)?;
        if parent.exists(&name)? {
            return fail("destination already exists; refusing overwrite");
        }
        let dir = tempfile::Builder::new()
            .prefix(".rp-stage-")
            .tempdir_in(parent.fd_path())?;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
        Ok(Self { dir, parent, name })
    }
    fn publish(self) -> Result<()> {
        sync_tree(self.dir.path())?;
        self.parent.rename(
            self.dir.path().file_name().unwrap(),
            &self.parent,
            &self.name,
            libc::RENAME_NOREPLACE,
        )?;
        // Disarm cleanup after rename: never remove a subsequently reused temp name.
        let _ = self.dir.keep();
        self.parent.sync()?;
        Ok(())
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}
fn private_dir(path: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}
fn sync_tree(path: &Path) -> Result<()> {
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            sync_tree(&entry.path())?;
        } else {
            File::open(entry.path())?.sync_all()?;
        }
    }
    File::open(path)?.sync_all()?;
    Ok(())
}
fn hash(file: &mut File, limit: u64) -> Result<(String, u64)> {
    file.seek(SeekFrom::Start(0))?;
    let mut digest = Sha256::new();
    let mut bytes = 0;
    let mut buffer = [0; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        bytes += count as u64;
        if bytes > limit {
            return fail("file exceeds backup size limit");
        }
        digest.input(&buffer[..count]);
    }
    Ok((digest.result_str(), bytes))
}
fn copy_file(
    source: &mut File,
    destination: &Path,
    relative: &str,
    limit: u64,
) -> Result<BackupFile> {
    let before = source.metadata()?;
    if before.len() > limit {
        return fail("file exceeds backup size limit");
    }
    source.seek(SeekFrom::Start(0))?;
    let mut output = fs::OpenOptions::new()
        .write(true)
        .read(true)
        .create_new(true)
        .mode(0o600)
        .open(destination)?;
    output.set_permissions(fs::Permissions::from_mode(0o600))?;
    let copied = std::io::copy(&mut (&mut *source).take(limit + 1), &mut output)?;
    let after = source.metadata()?;
    if copied != before.len()
        || copied > limit
        || before.mtime() != after.mtime()
        || before.mtime_nsec() != after.mtime_nsec()
        || before.ctime() != after.ctime()
        || before.ctime_nsec() != after.ctime_nsec()
    {
        return fail("source changed during snapshot; retry backup");
    }
    output.sync_all()?;
    let (sha256, bytes) = hash(&mut output, limit)?;
    Ok(BackupFile {
        path: relative.into(),
        sha256,
        bytes,
    })
}

// Directory iteration is through a pinned FD; every child is opened with NOFOLLOW.
fn collect(
    dir: &Directory,
    prefix: &str,
    output: &mut BTreeSet<String>,
    strict_modes: bool,
    depth: usize,
) -> Result<()> {
    if depth > 16 {
        return fail("backup directory nesting exceeds limit");
    }
    if strict_modes && dir.file.metadata()?.mode() & 0o7777 != 0o700 {
        return fail("backup directories must have mode 0700");
    }
    for entry in fs::read_dir(dir.fd_path())? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "non-UTF8 backup name")?;
        let path = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        if !relative(&path) {
            return fail("invalid backup path");
        }
        if entry.file_type()?.is_dir() {
            if !path.starts_with("sites/") && path != "sites" {
                return fail("unexpected backup directory");
            }
            collect(
                &dir.child(OsStr::new(&name))?,
                &path,
                output,
                strict_modes,
                depth + 1,
            )?;
        } else {
            let file = dir.regular(OsStr::new(&name))?;
            if strict_modes && file.metadata()?.mode() & 0o7777 != 0o600 {
                return fail("backup files must have mode 0600");
            }
            output.insert(path);
            if output.len() > MAX_FILES + 1 {
                return fail("too many backup files");
            }
        }
    }
    Ok(())
}
fn open_relative(root: &Directory, relative: &str) -> Result<File> {
    let path = Path::new(relative);
    // Open the parent starting at the pinned root, rather than re-resolving its pathname.
    let mut current = Directory {
        file: root.file.try_clone()?,
        path: root.path.clone(),
    };
    for part in path.parent().unwrap().components() {
        current = current.child(part.as_os_str())?;
    }
    Ok(current.regular(path.file_name().unwrap())?)
}
fn make_parents(root: &Path, relative: &str) -> Result<()> {
    let mut current = root.to_owned();
    for part in Path::new(relative).parent().unwrap().components() {
        current.push(part);
        if !current.exists() {
            private_dir(&current)?;
        }
    }
    Ok(())
}
fn sqlite_ro(path: &Path) -> Result<rusqlite::Connection> {
    // Private staging paths may be anchored at our own /proc dirfd. SQLite's
    // NOFOLLOW also rejects that kernel alias, so resolve only these internal paths.
    let path = if path.starts_with("/proc/self/fd") {
        path.canonicalize()?
    } else {
        path.to_owned()
    };
    Ok(rusqlite::Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?)
}
fn key_references(db: &Path) -> Result<(Vec<String>, u64)> {
    let conn = sqlite_ro(db)?;
    let mut query = conn.prepare("SELECT DISTINCT key_id FROM secrets ORDER BY key_id")?;
    let keys = query
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let count = conn.query_row("SELECT COUNT(*) FROM secrets", [], |r| r.get(0))?;
    Ok((keys, count))
}
fn verify_staged(manifest: &Manifest, root: &Path, expected: i64) -> Result<()> {
    manifest.validate(expected)?;
    for file in manifest.files() {
        let (sum, bytes) = hash(&mut File::open(root.join(&file.path))?, file.bytes)?;
        if sum != file.sha256 || bytes != file.bytes {
            return fail(format!("SHA-256/length mismatch: {}", file.path));
        }
    }
    let db = root.join(DB_FILE);
    if verify_database_file(&db)? != expected {
        return fail("SQLite schema mismatch");
    }
    let conn = sqlite_ro(&db)?;
    if conn
        .prepare("PRAGMA foreign_key_check")?
        .query([])?
        .next()?
        .is_some()
    {
        return fail("SQLite foreign key check failed");
    }
    let (keys, count) = key_references(&db)?;
    if keys.iter().any(|k| !manifest.key_references.contains(k))
        || (count > 0 && keys != manifest.key_references)
        || manifest.restore_preconditions.external_kek_required != (count > 0)
    {
        return fail("manifest key references/preconditions disagree with encrypted secrets");
    }
    Ok(())
}

pub fn create(options: CreateOptions<'_>) -> Result<Manifest> {
    measured(|| create_inner(options))
}
fn create_inner(options: CreateOptions<'_>) -> Result<Manifest> {
    let started = now();
    let db = absolute(options.db)?;
    let out = absolute(options.out)?;
    let (db_parent, db_name) = Directory::parent(&db)?;
    let _source = db_parent.regular(&db_name)?;
    let _lock = MaintenanceLock::shared(&db)?;
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sidecar = db_name.clone();
        sidecar.push(suffix);
        if db_parent.exists(&sidecar)? {
            db_parent.regular(&sidecar)?;
        }
    }
    if let Some(key) = options.key_id {
        validate_key_id(key)?;
    }
    let stage = Staging::new(&out)?;
    let root = stage.dir.path();
    // SQLite itself checks every source component with SQLITE_OPEN_NOFOLLOW.
    backup_database_file(&db, &root.join(DB_FILE))?;
    let (sha256, bytes) = hash(&mut File::open(root.join(DB_FILE))?, MAX_DATABASE_BYTES)?;
    let mut resources = vec![Resource {
        resource_id: "panel-control".into(),
        kind: "control_database".into(),
        source: db.to_str().ok_or("non-UTF8 database path")?.into(),
        files: vec![BackupFile {
            path: DB_FILE.into(),
            sha256,
            bytes,
        }],
    }];
    if let Some(sites) = options.sites_dir {
        let sites = Directory::open(sites)?;
        if out.starts_with(&sites.path) || sites.path.starts_with(&out) {
            return fail("backup destination overlaps source sites directory");
        }
        let mut files = BTreeSet::new();
        // Pretend the source directory is the package's sites root for the inventory.
        collect(&sites, "sites", &mut files, false, 0)?;
        private_dir(&root.join("sites"))?;
        let mut snapshots = Vec::new();
        for path in files {
            if !path.ends_with(".conf") {
                return fail("sites directory must contain only managed .conf files; KEK and other credentials must be stored separately");
            }
            make_parents(root, &path)?;
            let mut input = open_relative(&sites, path.strip_prefix("sites/").unwrap())?;
            snapshots.push(copy_file(
                &mut input,
                &root.join(&path),
                &path,
                MAX_CONFIG_BYTES,
            )?);
            let config = fs::read(root.join(&path))?;
            // A key accidentally given a .conf extension must not be exported either.
            let text = std::str::from_utf8(&config)
                .map_err(|_| "Nginx configuration must be UTF-8 text")?;
            if text.contains('\0')
                || (text.trim().len() == 64 && text.trim().bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return fail(
                    "configuration looks like key material; keep KEK outside snapshot sources",
                );
            }
        }
        resources.push(Resource {
            resource_id: "nginx-sites".into(),
            kind: "managed_nginx_configuration".into(),
            source: sites.path.to_str().ok_or("non-UTF8 sites path")?.into(),
            files: snapshots,
        });
    }
    let (mut keys, secrets) = key_references(&root.join(DB_FILE))?;
    if let Some(key) = options.key_id {
        if !keys.is_empty() && keys != [key] {
            return fail("--key-id does not match the snapshot's secret key references");
        }
        if keys.is_empty() {
            keys.push(key.into());
        }
    }
    let finished = now();
    let manifest = Manifest {
        format_version: FORMAT_VERSION,
        backup_id: id("backup"),
        created_at: now(),
        export_started_at: started,
        export_finished_at: finished,
        panel_version: env!("CARGO_PKG_VERSION").into(),
        expected_schema_version: EXPECTED_SCHEMA_VERSION,
        sqlite_version: rusqlite::version().into(),
        resources,
        key_references: keys,
        consistency: Consistency::default(),
        restore_preconditions: Preconditions {
            exact_schema_version: EXPECTED_SCHEMA_VERSION,
            external_kek_required: secrets > 0,
            stopped_panel_and_workers: true,
            verified_runner_journal: true,
            no_unfinished_jobs: true,
            drill_starts_no_services: true,
        },
    };
    verify_staged(&manifest, root, EXPECTED_SCHEMA_VERSION)?;
    // The recovery point does not exist until all exports and checks have succeeded.
    let encoded = serde_json::to_vec_pretty(&manifest)?;
    if encoded.len() as u64 > MAX_MANIFEST_BYTES {
        return fail("manifest exceeds size limit");
    }
    write_private(&root.join("manifest.json"), &encoded)?;
    stage.publish()?;
    Ok(manifest)
}

struct Verified {
    stage: tempfile::TempDir,
    manifest: Manifest,
}
impl Verified {
    fn load(backup: &Path, expected: i64) -> Result<Self> {
        let source = Directory::open(backup)?;
        let mut inventory = BTreeSet::new();
        collect(&source, "", &mut inventory, true, 0)?;
        let mut raw = Vec::new();
        source
            .regular(OsStr::new("manifest.json"))?
            .take(MAX_MANIFEST_BYTES + 1)
            .read_to_end(&mut raw)?;
        if raw.len() as u64 > MAX_MANIFEST_BYTES {
            return fail("manifest exceeds size limit");
        }
        let manifest: Manifest = serde_json::from_slice(&raw)?;
        manifest.validate(expected)?;
        let mut expected_files: BTreeSet<_> = manifest.files().map(|f| f.path.clone()).collect();
        expected_files.insert("manifest.json".into());
        if inventory != expected_files {
            return fail("backup inventory mismatch: missing or unexpected files");
        }
        let stage = tempfile::Builder::new().prefix("rp-verify-").tempdir()?;
        fs::set_permissions(stage.path(), fs::Permissions::from_mode(0o700))?;
        for file in manifest.files() {
            make_parents(stage.path(), &file.path)?;
            let copied = copy_file(
                &mut open_relative(&source, &file.path)?,
                &stage.path().join(&file.path),
                &file.path,
                file.bytes,
            )?;
            if copied.sha256 != file.sha256 || copied.bytes != file.bytes {
                return fail(format!("SHA-256/length mismatch: {}", file.path));
            }
        }
        verify_staged(&manifest, stage.path(), expected)?;
        Ok(Self { stage, manifest })
    }
    fn report(&self) -> CheckReport {
        CheckReport {
            backup_id: self.manifest.backup_id.clone(),
            schema_version: self.manifest.expected_schema_version,
            files_verified: self.manifest.files().count(),
            sha256: "passed",
            sqlite_integrity: "passed",
            manifest: "passed",
            secrets_decryption: "not_checked; use restore-drill",
        }
    }
}
pub fn check(backup: &Path, expected_schema: i64) -> Result<CheckReport> {
    measured(|| Ok(Verified::load(backup, expected_schema)?.report()))
}

fn measured<T>(operation: impl FnOnce() -> Result<T>) -> Result<T> {
    let result = operation();
    if result.is_err() { crate::limits::increment(&crate::limits::global().metrics.backup_failed_total); }
    result
}
