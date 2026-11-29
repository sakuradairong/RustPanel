use super::*;
use crate::{
    privileged::journal,
    secrets::{decrypt_guarded as decrypt, MasterKey, SealedSecret},
};
use serde_json::{json, Value};
use std::{os::fd::AsRawFd, time::Instant};

pub struct RestoreOptions<'a> {
    pub backup: &'a Path,
    pub db: &'a Path,
    pub runner_journal: &'a Path,
    pub kek_file: Option<&'a Path>,
}
#[derive(Debug, Serialize)]
pub struct RestoreReport {
    pub operation: &'static str,
    pub backup_id: String,
    pub recovery_point_started_at: String,
    pub recovery_point_finished_at: String,
    pub validation: CheckReport,
    pub secrets_verified: u64,
    pub elapsed_ms: u128,
    pub rto_ms: u128,
    pub target: PathBuf,
    pub original_target_backup: Option<PathBuf>,
    pub production_untouched: bool,
    pub services_started: bool,
    pub configuration_restored: bool,
    pub warnings: Value,
}

fn verify_secrets(verified: &Verified, kek_file: Option<&Path>) -> Result<u64> {
    let db = verified.stage.path().join(DB_FILE);
    let (_, count) = key_references(&db)?;
    if count == 0 {
        return Ok(0);
    }
    let key_file =
        kek_file.ok_or("encrypted secrets require --kek-file; no environment key fallback")?;
    if verified.manifest.key_references.len() != 1 {
        return fail("multiple KEKs required; rewrap secrets using matching keys before creating a restorable recovery point");
    }
    let (parent, name) = Directory::parent(key_file)?;
    let _pinned = parent.regular(&name)?;
    let key = MasterKey::from_file(
        &parent.fd_path().join(name),
        &verified.manifest.key_references[0],
    )
    .map_err(std::io::Error::other)?;
    let conn = sqlite_ro(&db)?;
    let mut statement = conn.prepare(
        "SELECT purpose,name,ciphertext,nonce,wrapped_dek,wrap_nonce,key_id FROM secrets",
    )?;
    let mut rows = statement.query([])?;
    let mut verified_count = 0;
    while let Some(row) = rows.next()? {
        let sealed = SealedSecret {
            ciphertext: row.get(2)?,
            nonce: row.get(3)?,
            wrapped_dek: row.get(4)?,
            wrap_nonce: row.get(5)?,
            key_id: row.get(6)?,
        };
        if sealed.key_id != key.key_id() {
            return fail("secret key reference mismatch");
        }
        let plaintext = decrypt(
            &key,
            &row.get::<_, String>(0)?,
            &row.get::<_, String>(1)?,
            &sealed,
        )
        .map_err(|_| {
            std::io::Error::other("KEK verification failed: wrong key or corrupt protected secret")
        })?;
        drop(plaintext);
        verified_count += 1;
    }
    Ok(verified_count)
}
fn warnings(conn: &rusqlite::Connection) -> Result<Value> {
    let mut query = conn.prepare("SELECT job_id,state,operation_id FROM jobs WHERE state NOT IN ('succeeded','failed','verified_success','compensated','cancelled') ORDER BY job_id")?;
    let jobs = query.query_map([], |r| Ok(json!({"job_id":r.get::<_, String>(0)?,"state":r.get::<_, String>(1)?,"operation_id":r.get::<_, String>(2)?})))?.collect::<std::result::Result<Vec<_>, _>>()?;
    let unknown: u64 = conn.query_row(
        "SELECT COUNT(*) FROM jobs WHERE state IN ('unknown','needs_attention')",
        [],
        |r| r.get(0),
    )?;
    let intents: u64 = conn.query_row(
        "SELECT COUNT(*) FROM audit_intents WHERE status IN ('pending','unknown')",
        [],
        |r| r.get(0),
    )?;
    let leases: u64 = conn.query_row(
        "SELECT COUNT(*) FROM resource_leases WHERE holder_job_id IS NOT NULL",
        [],
        |r| r.get(0),
    )?;
    Ok(
        json!({"unfinished_jobs":jobs,"unknown_jobs":unknown,"unresolved_audit_intents":intents,"held_resource_leases":leases}),
    )
}

/// No config, bootstrap, migration, lock creation, or network access.
pub fn status(db: &Path) -> Result<Value> {
    let (parent, name) = Directory::parent(db)?;
    let _file = parent.regular(&name)?;
    let lock_status = MaintenanceLock::status(db)?;
    if lock_status == "maintenance_exclusive" {
        // Do not race a rename/checkpoint during maintenance.
        return Ok(
            json!({"database":absolute(db)?,"schema_version":null,"expected_schema_version":EXPECTED_SCHEMA_VERSION,"maintenance_lock":lock_status,"warnings":"database not inspected during exclusive maintenance"}),
        );
    }
    let conn = sqlite_ro(&parent.path.join(&name))?;
    let version: i64 = conn.query_row(
        "SELECT COALESCE(MAX(version),0) FROM schema_migrations",
        [],
        |r| r.get(0),
    )?;
    let validation = verify_database_file(&parent.fd_path().join(name));
    Ok(
        json!({"database":absolute(db)?,"schema_version":version,"expected_schema_version":EXPECTED_SCHEMA_VERSION,"schema_compatible":validation.is_ok(),"schema_error":validation.err().map(|e| e.to_string()),"maintenance_lock":lock_status,"warnings":warnings(&conn)?}),
    )
}

fn report(
    verified: &Verified,
    operation: &'static str,
    target: PathBuf,
    secrets_verified: u64,
    started: Instant,
) -> Result<RestoreReport> {
    let elapsed = started.elapsed().as_millis();
    let mut validation = verified.report();
    validation.secrets_decryption = "passed";
    Ok(RestoreReport {
        operation,
        backup_id: verified.manifest.backup_id.clone(),
        recovery_point_started_at: verified.manifest.export_started_at.clone(),
        recovery_point_finished_at: verified.manifest.export_finished_at.clone(),
        validation,
        secrets_verified,
        elapsed_ms: elapsed,
        rto_ms: elapsed,
        target,
        original_target_backup: None,
        production_untouched: operation == "restore-drill",
        services_started: false,
        configuration_restored: operation == "restore-drill"
            && verified.manifest.resources.len() > 1,
        warnings: warnings(&sqlite_ro(&verified.stage.path().join(DB_FILE))?)?,
    })
}

/// A new, isolated directory only. No sockets, workers, Nginx reloads or application
/// processes are started, so restored jobs cannot send external callbacks.
pub fn restore_drill(
    backup: &Path,
    target: &Path,
    kek_file: Option<&Path>,
) -> Result<RestoreReport> {
    super::measured(|| restore_drill_inner(backup, target, kek_file))
}
fn restore_drill_inner(backup: &Path, target: &Path, kek_file: Option<&Path>) -> Result<RestoreReport> {
    let started = Instant::now();
    let verified = Verified::load(backup, EXPECTED_SCHEMA_VERSION)?;
    let secrets = verify_secrets(&verified, kek_file)?;
    let target = absolute(target)?;
    let backup = absolute(backup)?;
    if target.starts_with(&backup) || backup.starts_with(&target) {
        return fail("drill target overlaps backup");
    }
    for resource in &verified.manifest.resources {
        let source = Path::new(&resource.source);
        let production = if resource.kind == "control_database" {
            source.parent().unwrap()
        } else {
            source
        };
        if target.starts_with(production) || production.starts_with(&target) {
            return fail("drill target must be outside production source directories");
        }
    }
    let stage = Staging::new(&target)?;
    copy_verified(&verified, stage.dir.path())?;
    verify_staged(
        &verified.manifest,
        stage.dir.path(),
        EXPECTED_SCHEMA_VERSION,
    )?;
    let mut result = report(&verified, "restore-drill", target, secrets, started)?;
    write_private(
        &stage.dir.path().join("manifest.json"),
        &serde_json::to_vec_pretty(&verified.manifest)?,
    )?;
    write_private(
        &stage.dir.path().join("restore-report.json"),
        &serde_json::to_vec_pretty(&result)?,
    )?;
    stage.publish()?;
    result.elapsed_ms = started.elapsed().as_millis();
    result.rto_ms = result.elapsed_ms;
    Ok(result)
}
fn copy_verified(verified: &Verified, root: &Path) -> Result<()> {
    if verified.manifest.resources.len() > 1 {
        private_dir(&root.join("sites"))?;
    }
    for entry in verified.manifest.files() {
        make_parents(root, &entry.path)?;
        copy_file(
            &mut File::open(verified.stage.path().join(&entry.path))?,
            &root.join(&entry.path),
            &entry.path,
            entry.bytes,
        )?;
    }
    Ok(())
}

fn sidecars(name: &OsStr) -> Vec<std::ffi::OsString> {
    ["-wal", "-shm", "-journal"]
        .iter()
        .map(|suffix| {
            let mut n = name.to_owned();
            n.push(suffix);
            n
        })
        .collect()
}

/// Preserve *all* former bytes, including crash/WAL evidence, before any checkpoint
/// or replacement. This rescue directory is not falsely registered as a good backup.
fn preserve_original(parent: &Directory, name: &OsStr) -> Result<Option<PathBuf>> {
    if !parent.exists(name)? {
        for sidecar in sidecars(name) {
            if parent.exists(&sidecar)? {
                return fail("orphaned SQLite sidecar; manual verification required");
            }
        }
        return Ok(None);
    }
    let destination = parent.path.join(id("before-restore"));
    let stage = Staging::new(&destination)?;
    let mut files = Vec::new();
    for original in std::iter::once(name.to_owned()).chain(sidecars(name)) {
        if parent.exists(&original)? {
            let saved = if original == name {
                "original.db3".to_owned()
            } else {
                format!(
                    "original.db3{}",
                    original
                        .to_str()
                        .ok_or("non-UTF8 database path")?
                        .strip_prefix(name.to_str().ok_or("non-UTF8 database path")?)
                        .ok_or("invalid sidecar")?
                )
            };
            files.push(copy_file(
                &mut parent.regular(&original)?,
                &stage.dir.path().join(&saved),
                &saved,
                MAX_DATABASE_BYTES,
            )?);
        }
    }
    write_private(
        &stage.dir.path().join("original-target.json"),
        &serde_json::to_vec_pretty(
            &json!({"kind":"original_target_evidence","source":parent.path.join(name),"created_at":now(),"files":files,"verified_recovery_point":false}),
        )?,
    )?;
    stage.publish()?;
    Ok(Some(destination))
}

fn checkpoint_original(parent: &Directory, name: &OsStr) -> Result<()> {
    let sidecars = sidecars(name);
    if !sidecars.iter().try_fold(false, |found, n| {
        parent.exists(n).map(|exists| found || exists)
    })? {
        return Ok(());
    }
    for sidecar in &sidecars {
        if parent.exists(sidecar)? {
            parent.regular(sidecar)?;
        }
    }
    // This occurs only after backup/key/journal verification AND byte-for-byte rescue.
    let conn = rusqlite::Connection::open_with_flags(
        parent.path.join(name),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    conn.busy_timeout(std::time::Duration::from_secs(1))?;
    let (busy, _, _): (i64, i64, i64) =
        conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?;
    if busy != 0 {
        return fail("target SQLite is still busy; stop all database writers");
    }
    let mode: String = conn.query_row("PRAGMA journal_mode=DELETE", [], |r| r.get(0))?;
    if mode != "delete" {
        return fail("could not clear target WAL mode");
    }
    drop(conn);
    // Never combine a restored main file with any old WAL/rollback journal.
    for sidecar in &sidecars {
        if parent.exists(sidecar)? {
            return fail("target SQLite sidecars remain; manual verification required (original evidence preserved)");
        }
    }
    parent.sync()?;
    Ok(())
}

pub fn restore(options: RestoreOptions<'_>) -> Result<RestoreReport> {
    super::measured(|| restore_inner(options))
}
fn restore_inner(options: RestoreOptions<'_>) -> Result<RestoreReport> {
    let started = Instant::now();
    if unsafe { libc::geteuid() } != 0 {
        return fail("production restore requires the local root maintenance entry");
    }
    let db = absolute(options.db)?;
    let backup = absolute(options.backup)?;
    let journal_path = absolute(options.runner_journal)?;
    if db.starts_with(&backup) || db.starts_with(&journal_path) {
        return fail("target database overlaps backup or runner journal");
    }
    let (parent, name) = Directory::parent(&db)?;
    let _lock = MaintenanceLock::exclusive(&db)?;
    let _runner = journal::verify_for_restore(&journal_path)?;
    let verified = Verified::load(&backup, EXPECTED_SCHEMA_VERSION)?;
    let secrets = verify_secrets(&verified, options.kek_file)?;
    let pending = warnings(&sqlite_ro(&verified.stage.path().join(DB_FILE))?)?;
    if pending["unfinished_jobs"]
        .as_array()
        .is_some_and(|j| !j.is_empty())
        || pending["unresolved_audit_intents"] != 0
        || pending["held_resource_leases"] != 0
    {
        return fail("recovery point contains unfinished jobs/intents/leases; run an isolated drill and reconcile manually before production restore");
    }
    let original = if parent.exists(&name)? {
        Some(parent.regular(&name)?.metadata()?)
    } else {
        None
    };
    let stage = tempfile::Builder::new()
        .prefix(".rp-restore-")
        .tempdir_in(parent.fd_path())?;
    fs::set_permissions(stage.path(), fs::Permissions::from_mode(0o700))?;
    let candidate = stage.path().join(DB_FILE);
    copy_file(
        &mut File::open(verified.stage.path().join(DB_FILE))?,
        &candidate,
        DB_FILE,
        MAX_DATABASE_BYTES,
    )?;
    verify_database_file(&candidate)?;
    let candidate_file = File::open(&candidate)?;
    let owner = original.clone().unwrap_or(parent.file.metadata()?);
    if unsafe { libc::fchown(candidate_file.as_raw_fd(), owner.uid(), owner.gid()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    candidate_file.sync_all()?;
    let mut result = report(&verified, "restore", db.clone(), secrets, started)?;
    result.original_target_backup = preserve_original(&parent, &name)?;
    checkpoint_original(&parent, &name)?;
    if let Some(old) = &original {
        let current = parent.regular(&name)?.metadata()?;
        if old.ino() != current.ino() || old.dev() != current.dev() {
            return fail("target changed during restore; original evidence preserved");
        }
    } else if parent.exists(&name)? {
        return fail("target appeared during restore");
    }
    let staging_dir = Directory {
        file: File::open(stage.path())?,
        path: stage.path().into(),
    };
    parent.sync()?;
    staging_dir.rename(
        OsStr::new(DB_FILE),
        &parent,
        &name,
        if original.is_some() {
            libc::RENAME_EXCHANGE
        } else {
            libc::RENAME_NOREPLACE
        },
    )?;
    // The original inode remains in staging until post-publication verification.
    let validation = (|| -> Result<()> {
        parent.sync()?;
        verify_database_file(&parent.fd_path().join(&name))?;
        Ok(())
    })();
    if let Err(error) = validation {
        if original.is_some() {
            staging_dir.rename(OsStr::new(DB_FILE), &parent, &name, libc::RENAME_EXCHANGE)?;
        } else {
            parent.rename(
                &name,
                &staging_dir,
                OsStr::new(DB_FILE),
                libc::RENAME_NOREPLACE,
            )?;
        }
        parent.sync()?;
        return fail(format!(
            "post-restore verification failed; former target reinstated; {error}"
        ));
    }
    result.elapsed_ms = started.elapsed().as_millis();
    result.rto_ms = result.elapsed_ms;
    Ok(result)
}
