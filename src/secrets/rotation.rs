//! Explicit offline KEK rotation. Never initializes panel globals or reads env keys.
use super::{decrypt_guarded, rewrap, MasterKey, SealedSecret};
use crate::{backup::Result, local_fs::Directory, maintenance::MaintenanceLock};
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde::Serialize;
use std::{
    ffi::OsString,
    fs,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
};

pub struct RotateOptions<'a> {
    pub db: &'a Path,
    pub old_kek: &'a Path,
    pub old_key_id: &'a str,
    pub new_kek: &'a Path,
    pub new_key_id: &'a str,
    pub dry_run: bool,
}
#[derive(Serialize)]
pub struct RotationReport {
    pub dry_run: bool,
    pub schema_version: i64,
    pub secrets_verified: usize,
    pub secrets_rotated: usize,
}
struct Record {
    id: i64,
    name: String,
    purpose: String,
    sealed: SealedSecret,
}
fn next(conn: &Connection, after: Option<i64>) -> Result<Option<Record>> {
    // No sentinel id: even SQLite's minimum INTEGER primary key must be visited.
    let sql = if after.is_some() {
        "SELECT id,name,purpose,ciphertext,nonce,wrapped_dek,wrap_nonce,key_id FROM secrets WHERE id>? ORDER BY id LIMIT 1"
    } else {
        "SELECT id,name,purpose,ciphertext,nonce,wrapped_dek,wrap_nonce,key_id FROM secrets ORDER BY id LIMIT 1"
    };
    Ok(conn
        .query_row(sql, rusqlite::params_from_iter(after), |r| {
            Ok(Record {
                id: r.get(0)?,
                name: r.get(1)?,
                purpose: r.get(2)?,
                sealed: SealedSecret {
                    ciphertext: r.get(3)?,
                    nonce: r.get(4)?,
                    wrapped_dek: r.get(5)?,
                    wrap_nonce: r.get(6)?,
                    key_id: r.get(7)?,
                },
            })
        })
        .optional()?)
}
fn validate(conn: &Connection, old: &MasterKey, new: &MasterKey) -> Result<usize> {
    let unfinished: i64 = conn.query_row(
        "SELECT COUNT(*) FROM jobs WHERE finished_at IS NULL",
        [],
        |r| r.get(0),
    )?;
    if unfinished != 0 {
        return Err("finish or reconcile all jobs before rotating KEK".into());
    }
    let reused: i64 = conn.query_row(
        "SELECT COUNT(*) FROM secret_keys WHERE key_id=?",
        [new.key_id()],
        |r| r.get(0),
    )?;
    if reused != 0 {
        return Err("new key id must be unused".into());
    }
    let mut after = None;
    let mut count = 0;
    while let Some(record) = next(conn, after)? {
        // Authenticate the payload as well as the wrapped DEK. Rewrap alone cannot
        // detect corrupt ciphertext/AAD. The transient plaintext is zeroized here.
        drop(decrypt_guarded(
            old,
            &record.purpose,
            &record.name,
            &record.sealed,
        )?);
        // Exercise the complete wrapping path even in dry-run; never persist it.
        rewrap(old, new, &record.sealed)?;
        after = Some(record.id);
        count += 1;
    }
    Ok(count)
}

pub fn rotate_kek(options: RotateOptions<'_>) -> Result<RotationReport> {
    // All errors are deliberately independent of secret values and supplied paths.
    rotate_inner(options).map_err(|_| "KEK rotation refused: check maintenance lock, schema, unfinished jobs, key files/ids and secret integrity".into())
}
fn rotate_inner(o: RotateOptions<'_>) -> Result<RotationReport> {
    let valid_id = |id: &str| {
        !id.is_empty()
            && id.len() <= 128
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    };
    if !valid_id(o.old_key_id) || !valid_id(o.new_key_id) || o.old_key_id == o.new_key_id {
        return Err("invalid rotation ids".into());
    }
    let _lock = MaintenanceLock::exclusive(o.db)?;
    let old = MasterKey::from_file(o.old_kek, o.old_key_id)?;
    let new = MasterKey::from_file(o.new_kek, o.new_key_id)?;
    use subtle::ConstantTimeEq;
    if bool::from(old.bytes().ct_eq(new.bytes())) {
        return Err("rotation requires different key material".into());
    }
    let (parent, name) = Directory::parent(o.db)?;
    // Copy raw main/WAL/journal under the exclusive lock. Opening only this private
    // copy during preflight avoids touching original WAL/SHM even on invalid input.
    let staging = tempfile::tempdir()?;
    fs::set_permissions(staging.path(), fs::Permissions::from_mode(0o700))?;
    let staged = staging.path().join("control.db");
    for suffix in ["", "-wal", "-journal"] {
        let mut source = OsString::from(&name);
        source.push(suffix);
        if suffix.is_empty() || parent.exists(&source)? {
            let mut input = parent.regular(&source)?;
            let mut output = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(staging.path().join(format!("control.db{suffix}")))?;
            output.set_permissions(fs::Permissions::from_mode(0o600))?;
            std::io::copy(&mut input, &mut output)?;
        }
    }
    let schema = crate::repository::migrations::verify_database_file(&staged)?;
    if schema != crate::repository::migrations::EXPECTED_SCHEMA_VERSION {
        return Err("schema mismatch".into());
    }
    let staged_conn = Connection::open_with_flags(
        &staged,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    let verified = validate(&staged_conn, &old, &new)?;
    drop(staged_conn);
    if o.dry_run {
        return Ok(RotationReport {
            dry_run: true,
            schema_version: schema,
            secrets_verified: verified,
            secrets_rotated: 0,
        });
    }
    // Validate every existing sidecar before SQLite may open it.
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut side = OsString::from(&name);
        side.push(suffix);
        if parent.exists(&side)? {
            parent.regular(&side)?;
        }
    }
    let _pinned = parent.regular(&name)?;
    let mut conn = Connection::open_with_flags(
        parent.path.join(&name),
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    conn.busy_timeout(std::time::Duration::from_secs(1))?;
    conn.execute_batch("PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL;")?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    // Revalidate the whole table inside the actual write transaction, before any
    // insert/update; a mixed old key id or corrupt last row cannot partially rotate.
    let count = validate(&tx, &old, &new)?;
    let ts = chrono::Utc::now()
        .format("%Y-%m-%d %H:%M:%S%.3f")
        .to_string();
    tx.execute(
        "INSERT INTO secret_keys(key_id,created_at,retired_at) VALUES(?,?,NULL)",
        rusqlite::params![new.key_id(), ts],
    )?;
    let mut after = None;
    while let Some(record) = next(&tx, after)? {
        let rotated = rewrap(&old, &new, &record.sealed)?;
        tx.execute(
            "UPDATE secrets SET wrapped_dek=?,wrap_nonce=?,key_id=?,updated_at=? WHERE id=?",
            rusqlite::params![
                rotated.wrapped_dek,
                rotated.wrap_nonce,
                new.key_id(),
                ts,
                record.id
            ],
        )?;
        after = Some(record.id);
    }
    tx.execute(
        "UPDATE secret_keys SET retired_at=? WHERE key_id=?",
        rusqlite::params![ts, old.key_id()],
    )?;
    tx.commit()?;
    Ok(RotationReport {
        dry_run: false,
        schema_version: schema,
        secrets_verified: count,
        secrets_rotated: count,
    })
}
