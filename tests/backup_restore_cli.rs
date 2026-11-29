#![cfg(target_os = "linux")]
//! Exercise the shipped offline binary, real SQLite/WAL, AES-GCM, flock and journal frames.
use diesel::{connection::SimpleConnection, r2d2::ConnectionManager, SqliteConnection};
use rust_panel::{
    backup::{self, CreateOptions},
    changes::Changes,
    maintenance::MaintenanceLock,
    privileged::{
        journal, protocol::OperationRequest, socket::RunnerClient, Action, SystemctlVerb,
    },
    repository::migrations::{self, EXPECTED_SCHEMA_VERSION},
    secrets::{self, MasterKey},
    service::db::DBPool,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::{symlink, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Output},
    time::Duration,
};

struct Fixture {
    dir: tempfile::TempDir,
    db: PathBuf,
    backup: PathBuf,
    journal: PathBuf,
    target: PathBuf,
}
fn digest(bytes: &[u8]) -> String {
    use crypto::{digest::Digest, sha2::Sha256};
    let mut hash = Sha256::new();
    hash.input(bytes);
    hash.result_str()
}
fn mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}
fn pool(db: &Path) -> DBPool {
    DBPool::builder()
        .max_size(1)
        .connection_timeout(Duration::from_secs(1))
        .build(ConnectionManager::<SqliteConnection>::new(
            db.to_str().unwrap(),
        ))
        .unwrap()
}
fn rp(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rp"))
        .args(args)
        .env_remove("RP_MASTER_KEY")
        .env_remove("RP_MASTER_KEY_FILE")
        .env_remove("RP_MASTER_KEY_ID")
        .env_remove("RP_SECRET_KEY")
        .env_remove("RP_SESSION_KEY")
        .output()
        .unwrap()
}
fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}
fn ok(output: Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}
fn error(output: Output) -> String {
    assert!(
        !output.status.success(),
        "unexpected success: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    let value: Value = serde_json::from_slice(&output.stderr).unwrap();
    value["error"].as_str().unwrap().to_owned()
}
fn tree(path: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn visit(root: &Path, path: &Path, all: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for entry in fs::read_dir(path).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                visit(root, &entry.path(), all);
            } else {
                all.insert(
                    entry.path().strip_prefix(root).unwrap().into(),
                    fs::read(entry.path()).unwrap(),
                );
            }
        }
    }
    let mut all = BTreeMap::new();
    visit(path, path, &mut all);
    all
}
impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let prod = dir.path().join("production");
        fs::create_dir(&prod).unwrap();
        mode(&prod, 0o700);
        let db = prod.join("data.db3");
        let p = pool(&db);
        migrations::migrate(&p).unwrap();
        p.get().unwrap().batch_execute("CREATE TABLE restore_marker(value TEXT); INSERT INTO restore_marker VALUES('recovery-point');").unwrap();
        drop(p);
        mode(&db, 0o600);
        let journal = dir.path().join("journal");
        fs::create_dir(&journal).unwrap();
        mode(&journal, 0o700);
        fs::write(journal.join("operations.log"), b"").unwrap();
        mode(&journal.join("operations.log"), 0o600);
        let target_dir = dir.path().join("target");
        fs::create_dir(&target_dir).unwrap();
        mode(&target_dir, 0o700);
        let target = target_dir.join("control.db3");
        fs::write(&target, b"original damaged database: preserve every byte").unwrap();
        mode(&target, 0o600);
        let backup = dir.path().join("backup");
        Self {
            dir,
            db,
            backup,
            journal,
            target,
        }
    }
    fn create(&self) -> Value {
        ok(rp(&[
            "backup",
            "create",
            "--db",
            text(&self.db),
            "--out",
            text(&self.backup),
        ]))
    }
    fn check(&self) -> Output {
        rp(&["backup", "check", "--backup", text(&self.backup)])
    }
    fn restore(&self) -> Output {
        rp(&[
            "restore",
            "--backup",
            text(&self.backup),
            "--db",
            text(&self.target),
            "--runner-journal",
            text(&self.journal),
        ])
    }
    fn drill(&self, target: &Path, key: Option<&Path>) -> Output {
        let mut args = vec![
            "backup",
            "restore-drill",
            "--backup",
            text(&self.backup),
            "--target",
            text(target),
        ];
        if let Some(key) = key {
            args.extend(["--kek-file", text(key)]);
        }
        rp(&args)
    }
    fn manifest(&self) -> Value {
        serde_json::from_slice(&fs::read(self.backup.join("manifest.json")).unwrap()).unwrap()
    }
    fn write_manifest(&self, v: &Value) {
        fs::write(
            self.backup.join("manifest.json"),
            serde_json::to_vec(v).unwrap(),
        )
        .unwrap();
    }
    fn reject_preserving_target(&self) {
        let before = fs::read(&self.target).unwrap();
        error(self.check());
        error(self.restore());
        assert_eq!(fs::read(&self.target).unwrap(), before);
        let drill = self.dir.path().join("rejected-drill");
        error(self.drill(&drill, None));
        assert!(!drill.exists());
    }
    fn secret(&self) -> PathBuf {
        let p = pool(&self.db);
        secrets::put_secret(
            &mut p.get().unwrap(),
            &MasterKey::from_bytes([0x97; 32], "custody-v1"),
            "database",
            "postgres.root",
            b"private-secret-never-print-this",
        )
        .unwrap();
        let key = self.dir.path().join("master.key");
        fs::write(&key, [0x97; 32]).unwrap();
        mode(&key, 0o600);
        key
    }
}

#[test]
fn manifest_exports_all_hashes_private_permissions_and_references_without_kek() {
    use std::os::unix::process::CommandExt;
    let f = Fixture::new();
    let key = f.secret();
    let sites = f.db.parent().unwrap().join("sites");
    fs::create_dir(&sites).unwrap();
    mode(&sites, 0o700);
    fs::write(sites.join("app.conf"), "server { listen 8080; }\n").unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_rp"));
    // Even an unusually restrictive caller umask must produce a checkable package.
    // SAFETY: only the async-signal-safe umask syscall runs between fork and exec.
    unsafe {
        command.pre_exec(|| {
            libc::umask(0o777);
            Ok(())
        });
    }
    let manifest = ok(command
        .args([
            "backup",
            "create",
            "--db",
            text(&f.db),
            "--out",
            text(&f.backup),
            "--sites-dir",
            text(&sites),
            "--key-id",
            "custody-v1",
        ])
        .output()
        .unwrap());
    assert_eq!(manifest["expected_schema_version"], migrations::EXPECTED_SCHEMA_VERSION);
    assert_eq!(manifest["key_references"], json!(["custody-v1"]));
    assert_eq!(manifest["consistency"]["cross_resource_atomic"], false);
    assert_eq!(fs::metadata(&f.backup).unwrap().mode() & 0o777, 0o700);
    let key_bytes = fs::read(key).unwrap();
    let mut files = 0;
    for resource in manifest["resources"].as_array().unwrap() {
        for entry in resource["files"].as_array().unwrap() {
            let path = f.backup.join(entry["path"].as_str().unwrap());
            let bytes = fs::read(&path).unwrap();
            assert_eq!(entry["sha256"], digest(&bytes));
            assert_eq!(entry["bytes"], bytes.len());
            files += 1;
        }
    }
    assert_eq!(files, 2);
    for (path, bytes) in tree(&f.backup) {
        assert_eq!(
            fs::metadata(f.backup.join(path)).unwrap().mode() & 0o777,
            0o600
        );
        assert!(!bytes.windows(key_bytes.len()).any(|v| v == key_bytes));
        assert!(!bytes
            .windows(b"private-secret-never-print-this".len())
            .any(|v| v == b"private-secret-never-print-this"));
    }
    assert_eq!(ok(f.check())["files_verified"], 2);
}

#[test]
fn hot_backup_includes_committed_wal_without_uncommitted_writes() {
    let f = Fixture::new();
    let writer = rusqlite::Connection::open(&f.db).unwrap();
    writer.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; INSERT INTO restore_marker VALUES('committed-wal'); BEGIN; INSERT INTO restore_marker VALUES('uncommitted');").unwrap();
    assert!(f.db.with_file_name("data.db3-wal").exists());
    f.create();
    ok(f.check());
    let snapshot = rusqlite::Connection::open(f.backup.join("control.db3")).unwrap();
    let count: i64 = snapshot
        .query_row("SELECT COUNT(*) FROM restore_marker", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 2);
    assert!(!f.backup.join("control.db3-wal").exists());
    writer.execute_batch("ROLLBACK").unwrap();
}

#[test]
fn tampered_sqlite_and_truncated_sqlite_fail_closed() {
    for truncated in [false, true] {
        let f = Fixture::new();
        f.create();
        let path = f.backup.join("control.db3");
        if truncated {
            fs::OpenOptions::new()
                .write(true)
                .open(path)
                .unwrap()
                .set_len(73)
                .unwrap();
        } else {
            let mut bytes = fs::read(&path).unwrap();
            bytes[400] ^= 0x5a;
            fs::write(path, bytes).unwrap();
        }
        f.reject_preserving_target();
    }
}
#[test]
fn sqlite_integrity_is_checked_even_after_file_hash_is_recomputed() {
    let f = Fixture::new();
    f.create();
    let path = f.backup.join("control.db3");
    fs::write(&path, b"not a SQLite database").unwrap();
    let mut manifest = f.manifest();
    manifest["resources"][0]["files"][0]["sha256"] = digest(&fs::read(&path).unwrap()).into();
    manifest["resources"][0]["files"][0]["bytes"] = fs::metadata(path).unwrap().len().into();
    f.write_manifest(&manifest);
    f.reject_preserving_target();
}
#[test]
fn missing_file_and_corrupt_manifest_fail_closed() {
    for missing in [false, true] {
        let f = Fixture::new();
        f.create();
        if missing {
            fs::remove_file(f.backup.join("control.db3")).unwrap();
        } else {
            fs::write(f.backup.join("manifest.json"), b"{\"format_version\":").unwrap();
        }
        f.reject_preserving_target();
    }
}
#[test]
fn configuration_tampering_is_checked_before_database_restore() {
    let f = Fixture::new();
    let sites = f.dir.path().join("sites");
    fs::create_dir(&sites).unwrap();
    mode(&sites, 0o700);
    fs::write(sites.join("a.conf"), "server {}\n").unwrap();
    backup::create(CreateOptions {
        db: &f.db,
        out: &f.backup,
        sites_dir: Some(&sites),
        key_id: None,
    })
    .unwrap();
    fs::write(f.backup.join("sites/a.conf"), b"changed config").unwrap();
    f.reject_preserving_target();
}
#[test]
fn manifest_rejects_unknown_fields_duplicates_traversal_empty_resources_and_false_consistency() {
    let mutations: [fn(&mut Value); 8] = [
        |m| m["plaintext_kek"] = "forbidden".into(),
        |m| m["resources"][0]["files"][0]["path"] = "../control.db3".into(),
        |m| {
            let r = m["resources"][0].clone();
            m["resources"].as_array_mut().unwrap().push(r);
        },
        |m| m["resources"] = json!([]),
        |m| m["consistency"]["cross_resource_atomic"] = true.into(),
        |m| m["restore_preconditions"]["verified_runner_journal"] = false.into(),
        |m| m["created_at"] = "nonsense".into(),
        |m| m["resources"][0]["source"] = "/".into(),
    ];
    for mutate in mutations {
        let f = Fixture::new();
        f.create();
        let mut m = f.manifest();
        mutate(&mut m);
        f.write_manifest(&m);
        f.reject_preserving_target();
    }
    let f = Fixture::new();
    f.create();
    let raw = fs::read_to_string(f.backup.join("manifest.json")).unwrap();
    fs::write(
        f.backup.join("manifest.json"),
        raw.replacen('{', "{\"format_version\":1,", 1),
    )
    .unwrap();
    f.reject_preserving_target();
}
#[test]
fn wrong_schema_cannot_be_overridden_by_check_flag_or_false_manifest() {
    let f = Fixture::new();
    f.create();
    assert!(error(rp(&[
        "backup",
        "check",
        "--backup",
        text(&f.backup),
        "--expected-schema",
        "9"
    ]))
    .contains("schema mismatch"));
    let mut manifest = f.manifest();
    manifest["expected_schema_version"] = 9.into();
    f.write_manifest(&manifest);
    f.reject_preserving_target();
    manifest["expected_schema_version"] = migrations::EXPECTED_SCHEMA_VERSION.into();
    let conn = rusqlite::Connection::open(f.backup.join("control.db3")).unwrap();
    conn.execute("DELETE FROM schema_migrations WHERE version=10", [])
        .unwrap();
    drop(conn);
    let bytes = fs::read(f.backup.join("control.db3")).unwrap();
    manifest["resources"][0]["files"][0]["sha256"] = digest(&bytes).into();
    f.write_manifest(&manifest);
    f.reject_preserving_target();
}
#[test]
fn secrets_require_explicit_correct_kek_and_validate_every_protected_record() {
    let f = Fixture::new();
    let key = f.secret();
    f.create();
    ok(f.check());
    let target = f.dir.path().join("drill");
    assert!(error(f.drill(&target, None)).contains("--kek-file"));
    assert!(!target.exists());
    let wrong = f.dir.path().join("wrong.key");
    fs::write(&wrong, [0x86; 32]).unwrap();
    mode(&wrong, 0o600);
    assert!(error(f.drill(&target, Some(&wrong))).contains("KEK verification failed"));
    assert!(!target.exists());
    let before = fs::read(&f.target).unwrap();
    error(rp(&[
        "restore",
        "--backup",
        text(&f.backup),
        "--db",
        text(&f.target),
        "--runner-journal",
        text(&f.journal),
        "--kek-file",
        text(&wrong),
    ]));
    assert_eq!(fs::read(&f.target).unwrap(), before);
    let report = ok(f.drill(&target, Some(&key)));
    assert_eq!(report["secrets_verified"], 1);
    assert_eq!(report["validation"]["secrets_decryption"], "passed");
    assert!(!tree(&target)
        .values()
        .any(|b| b.windows(32).any(|v| v == [0x97; 32])));
}
#[test]
fn key_reference_cannot_be_removed_to_skip_decryption() {
    let f = Fixture::new();
    f.secret();
    f.create();
    let mut m = f.manifest();
    m["key_references"] = json!([]);
    m["restore_preconditions"]["external_kek_required"] = false.into();
    f.write_manifest(&m);
    f.reject_preserving_target();
}
#[test]
fn kek_symlinks_and_insecure_permissions_are_rejected() {
    let f = Fixture::new();
    let key = f.secret();
    f.create();
    let target = f.dir.path().join("drill");
    let link = f.dir.path().join("key-link");
    symlink(&key, &link).unwrap();
    error(f.drill(&target, Some(&link)));
    mode(&key, 0o644);
    error(f.drill(&target, Some(&key)));
    assert!(!target.exists());
}
#[test]
fn isolated_drill_reports_recovery_point_and_never_touches_source_or_production() {
    let f = Fixture::new();
    f.create();
    let source_before = tree(f.db.parent().unwrap());
    let package_before = tree(&f.backup);
    let target_before = tree(f.target.parent().unwrap());
    let target = f.dir.path().join("drill");
    let result = ok(f.drill(&target, None));
    assert_eq!(result["production_untouched"], true);
    assert_eq!(result["services_started"], false);
    assert_eq!(result["backup_id"], f.manifest()["backup_id"]);
    assert!(result["rto_ms"].is_u64());
    assert!(target.join("restore-report.json").is_file());
    assert_eq!(tree(f.db.parent().unwrap()), source_before);
    assert_eq!(tree(&f.backup), package_before);
    assert_eq!(tree(f.target.parent().unwrap()), target_before);
    assert_eq!(
        migrations::verify_database_file(&target.join("control.db3")).unwrap(),
        EXPECTED_SCHEMA_VERSION
    );
    error(f.drill(f.db.parent().unwrap(), None));
    error(f.drill(&f.db.parent().unwrap().join("nested"), None));
}
#[test]
fn bad_drill_package_never_modifies_existing_target_directory() {
    let f = Fixture::new();
    f.create();
    let target = f.dir.path().join("occupied-drill");
    fs::create_dir(&target).unwrap();
    fs::write(target.join("sentinel"), b"keep").unwrap();
    let before = tree(&target);
    fs::write(f.backup.join("manifest.json"), b"bad").unwrap();
    error(f.drill(&target, None));
    assert_eq!(tree(&target), before);
}
#[test]
fn offline_restore_preserves_former_target_and_is_usable_without_panel() {
    let f = Fixture::new();
    f.create();
    let old = fs::read(&f.target).unwrap();
    let journal_before = tree(&f.journal);
    if unsafe { libc::geteuid() } != 0 {
        assert!(error(f.restore()).contains("root"));
        return;
    }
    let result = ok(f.restore());
    let previous = Path::new(result["original_target_backup"].as_str().unwrap());
    assert_eq!(fs::read(previous.join("original.db3")).unwrap(), old);
    assert_eq!(
        fs::read(&f.target).unwrap(),
        fs::read(f.backup.join("control.db3")).unwrap()
    );
    assert_eq!(fs::metadata(&f.target).unwrap().mode() & 0o777, 0o600);
    assert_eq!(tree(&f.journal), journal_before);
    assert_eq!(result["services_started"], false);
    let conn = rusqlite::Connection::open(&f.target).unwrap();
    assert_eq!(
        conn.query_row("SELECT value FROM restore_marker", [], |r| r
            .get::<_, String>(0))
            .unwrap(),
        "recovery-point"
    );
    let report = ok(rp(&["status", "--db", text(&f.target)]));
    assert_eq!(report["schema_version"], migrations::EXPECTED_SCHEMA_VERSION);
    assert_eq!(report["maintenance_lock"], "unlocked");
}
#[test]
fn offline_restore_can_create_a_missing_target_database() {
    let f = Fixture::new();
    f.create();
    fs::remove_file(&f.target).unwrap();
    if unsafe { libc::geteuid() } != 0 {
        error(f.restore());
        assert!(!f.target.exists());
        return;
    }
    let report = ok(f.restore());
    assert!(report["original_target_backup"].is_null());
    assert!(f.target.is_file());
}
fn accepted_frame() -> Vec<u8> {
    let request = OperationRequest::new(
        "unknown-before-crash".into(),
        1,
        Action::Systemctl {
            verb: SystemctlVerb::Restart,
            unit: Some("demo.service".into()),
        },
    );
    let payload = serde_json::to_string(
        &json!({"record":"accept","request":request,"peer_uid":unsafe{libc::geteuid()}}),
    )
    .unwrap();
    let envelope = serde_json::to_vec(
        &json!({"version":1,"checksum":digest(payload.as_bytes()),"payload":payload}),
    )
    .unwrap();
    let mut frame = (envelope.len() as u32).to_be_bytes().to_vec();
    frame.extend(envelope);
    frame
}
#[test]
fn unknown_corrupt_and_missing_runner_journal_prevent_blind_restore() {
    for kind in ["unknown", "corrupt", "missing"] {
        let f = Fixture::new();
        f.create();
        let before = fs::read(&f.target).unwrap();
        match kind {
            "unknown" => fs::write(f.journal.join("operations.log"), accepted_frame()).unwrap(),
            "corrupt" => fs::write(f.journal.join("operations.log"), [0, 0, 0, 7, b'{']).unwrap(),
            _ => fs::remove_file(f.journal.join("operations.log")).unwrap(),
        }
        let journal_before = tree(&f.journal);
        let err = error(f.restore());
        if kind == "unknown" && unsafe { libc::geteuid() } == 0 {
            assert!(err.contains("unknown"), "{err}");
        }
        assert_eq!(fs::read(&f.target).unwrap(), before);
        assert_eq!(tree(&f.journal), journal_before);
    }
}
#[test]
fn maintenance_and_runner_locks_block_restore_and_hot_backup_respects_exclusive_lock() {
    let f = Fixture::new();
    f.create();
    let before = fs::read(&f.target).unwrap();
    let shared = MaintenanceLock::shared(&f.target).unwrap();
    error(f.restore());
    drop(shared);
    let exclusive = MaintenanceLock::exclusive(&f.target).unwrap();
    error(f.restore());
    assert_eq!(
        ok(rp(&["status", "--db", text(&f.target)]))["maintenance_lock"],
        "maintenance_exclusive"
    );
    drop(exclusive);
    let runner = journal::verify_for_restore(&f.journal).unwrap();
    error(f.restore());
    drop(runner);
    assert_eq!(fs::read(&f.target).unwrap(), before);
    let exclusive = MaintenanceLock::exclusive(&f.db).unwrap();
    let out = f.dir.path().join("blocked-backup");
    error(rp(&[
        "backup",
        "create",
        "--db",
        text(&f.db),
        "--out",
        text(&out),
    ]));
    assert!(!out.exists());
    drop(exclusive);
}
#[test]
fn changes_engine_and_all_clones_hold_the_shared_maintenance_lock() {
    let f = Fixture::new();
    let pool = pool(&f.db);
    let runner = RunnerClient::new(f.dir.path().join("absent.sock"));
    let exclusive = MaintenanceLock::exclusive(&f.db).unwrap();
    assert!(Changes::new(pool.clone(), runner.clone()).is_err());
    drop(exclusive);
    let engine = Changes::new(pool, runner).unwrap();
    let worker = engine.clone();
    drop(engine);
    assert!(MaintenanceLock::exclusive(&f.db).is_err());
    drop(worker);
    assert!(MaintenanceLock::exclusive(&f.db).is_ok());
}
#[test]
fn panel_startup_honors_lock_before_bootstrap_or_database_writes() {
    let f = Fixture::new();
    let root = f.db.parent().unwrap();
    fs::create_dir(root.join("config")).unwrap();
    let config = include_str!("../config/conf.yaml.example").replace("port: 8080", "port: 0");
    fs::write(root.join("config/conf.yaml"), config).unwrap();
    let lock = MaintenanceLock::exclusive(&f.db).unwrap();
    let before = fs::read(&f.db).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_panel"))
        .current_dir(root)
        .env(
            "RP_SECRET_KEY",
            "startup-test-signing-key-at-least-32-bytes",
        )
        .env(
            "RP_SESSION_KEY",
            "startup-test-session-key-at-least-64-bytes-and-independent-of-signing-xx",
        )
        .env(
            "RP_MASTER_KEY",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        .env_remove("RP_RUNNER_REQUIRED")
        .env_remove("RP_RUNNER_SOCKET")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("maintenance.lock"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::read(&f.db).unwrap(), before);
    assert!(!root.join("runtime/bootstrap-admin.txt").exists());
    drop(lock);
}
#[test]
fn status_is_read_only_and_reports_unknown_jobs() {
    let f = Fixture::new();
    let p = pool(&f.db);
    p.get().unwrap().batch_execute("INSERT INTO audit_intents(operation_id,action,created_at,status) VALUES('op','test','now','unknown');
        INSERT INTO change_plans VALUES('p','c','systemd_unit','demo.service','start','rev','hash','[]','{}','none',0,'applied',1,0);
        INSERT INTO changes VALUES('c','p','hash','idempotency','unknown',1,0);
        INSERT INTO jobs(job_id,change_id,operation_id,resource_key,lease_generation,state,detail,request_json,audit_intent_id,created_at,updated_at) VALUES('j','c','op','service:demo.service',1,'unknown','unknown','{}',1,0,0);").unwrap();
    drop(p);
    let before = tree(f.db.parent().unwrap());
    let report = ok(rp(&["status", "--db", text(&f.db)]));
    assert_eq!(report["warnings"]["unknown_jobs"], 1);
    assert_eq!(report["warnings"]["unfinished_jobs"][0]["job_id"], "j");
    assert_eq!(tree(f.db.parent().unwrap()), before);
    f.create();
    let original = fs::read(&f.target).unwrap();
    error(f.restore());
    assert_eq!(fs::read(&f.target).unwrap(), original);
    let drill = f.dir.path().join("drill");
    assert_eq!(ok(f.drill(&drill, None))["warnings"]["unknown_jobs"], 1);
}
#[test]
fn symlinks_and_hardlinks_in_backup_and_target_are_rejected() {
    for name in ["manifest.json", "control.db3"] {
        let f = Fixture::new();
        f.create();
        let real = f.dir.path().join("outside");
        fs::rename(f.backup.join(name), &real).unwrap();
        symlink(&real, f.backup.join(name)).unwrap();
        f.reject_preserving_target();
    }
    let f = Fixture::new();
    f.create();
    let outside = f.dir.path().join("outside-db");
    fs::rename(&f.target, &outside).unwrap();
    symlink(&outside, &f.target).unwrap();
    let before = fs::read(&outside).unwrap();
    error(f.restore());
    assert_eq!(fs::read(&outside).unwrap(), before);
    fs::remove_file(&f.target).unwrap();
    fs::hard_link(&outside, &f.target).unwrap();
    error(f.restore());
    assert_eq!(fs::read(&outside).unwrap(), before);
    let linked = f.dir.path().join("backup-link");
    symlink(&f.backup, &linked).unwrap();
    error(rp(&["backup", "check", "--backup", text(&linked)]));
}
#[test]
fn creation_rejects_symlink_ancestors_existing_outputs_missing_sources_and_key_files() {
    let f = Fixture::new();
    let alias = f.dir.path().join("alias");
    symlink(f.db.parent().unwrap(), &alias).unwrap();
    error(rp(&[
        "backup",
        "create",
        "--db",
        text(&alias.join("data.db3")),
        "--out",
        text(&f.backup),
    ]));
    assert!(!f.backup.exists());
    error(rp(&[
        "backup",
        "create",
        "--db",
        text(&f.dir.path().join("missing.db")),
        "--out",
        text(&f.backup),
    ]));
    assert!(!f.dir.path().join("missing.db").exists());
    let sites = f.dir.path().join("sites");
    fs::create_dir(&sites).unwrap();
    mode(&sites, 0o700);
    fs::write(sites.join("master.key"), [0x97; 32]).unwrap();
    error(rp(&[
        "backup",
        "create",
        "--db",
        text(&f.db),
        "--out",
        text(&f.backup),
        "--sites-dir",
        text(&sites),
    ]));
    assert!(!f.backup.exists());
    assert!(!fs::read_dir(f.dir.path()).unwrap().any(|e| e
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with(".rp-stage-")));
    f.create();
    let before = tree(&f.backup);
    error(rp(&[
        "backup",
        "create",
        "--db",
        text(&f.db),
        "--out",
        text(&f.backup),
    ]));
    assert_eq!(tree(&f.backup), before);
}
#[test]
fn unknown_files_or_public_backup_permissions_fail_closed() {
    let f = Fixture::new();
    f.create();
    let extra = f.backup.join("master.key");
    fs::write(&extra, [1; 32]).unwrap();
    mode(&extra, 0o600);
    f.reject_preserving_target();
    fs::remove_file(extra).unwrap();
    mode(&f.backup.join("control.db3"), 0o644);
    f.reject_preserving_target();
}

#[test]
fn crash_wal_target_is_preserved_before_checkpoint_and_atomic_replacement() {
    let f = Fixture::new();
    f.create();
    fs::remove_file(&f.target).unwrap();
    // Deliberately terminate without sqlite close: this is a real committed WAL.
    let child=Command::new("python3").arg("-c").arg("import sqlite3,sys,os; c=sqlite3.connect(sys.argv[1]); c.execute('pragma journal_mode=wal'); c.execute('create table original_data(value)'); c.execute(\"insert into original_data values('committed-before-crash')\"); c.commit(); os._exit(0)").arg(&f.target).status().unwrap();
    assert!(child.success());
    let wal = f.target.with_file_name("control.db3-wal");
    let original_wal = fs::read(&wal).unwrap();
    assert!(!original_wal.is_empty());
    let original_main = fs::read(&f.target).unwrap();
    if unsafe { libc::geteuid() } != 0 {
        error(f.restore());
        assert_eq!(fs::read(wal).unwrap(), original_wal);
        return;
    }
    let result = ok(f.restore());
    let rescue = Path::new(result["original_target_backup"].as_str().unwrap());
    assert_eq!(
        fs::read(rescue.join("original.db3")).unwrap(),
        original_main
    );
    assert_eq!(
        fs::read(rescue.join("original.db3-wal")).unwrap(),
        original_wal
    );
    assert!(!wal.exists());
    assert!(!f.target.with_file_name("control.db3-shm").exists());
    let restored = rusqlite::Connection::open(&f.target).unwrap();
    assert_eq!(
        restored
            .query_row("SELECT value FROM restore_marker", [], |r| r
                .get::<_, String>(0))
            .unwrap(),
        "recovery-point"
    );
}
#[test]
fn a_corrupt_second_secret_fails_decryption_even_with_the_correct_key() {
    let f = Fixture::new();
    let key = f.secret();
    let p = pool(&f.db);
    secrets::put_secret(
        &mut p.get().unwrap(),
        &MasterKey::from_bytes([0x97; 32], "custody-v1"),
        "s3",
        "second-secret",
        b"another-sensitive-value",
    )
    .unwrap();
    p.get()
        .unwrap()
        .batch_execute("UPDATE secrets SET ciphertext=x'01020304' WHERE name='second-secret'")
        .unwrap();
    drop(p);
    f.create();
    ok(f.check());
    let target = f.dir.path().join("drill");
    assert!(error(f.drill(&target, Some(&key))).contains("KEK verification failed"));
    assert!(!target.exists());
}
#[test]
fn restore_with_encrypted_secrets_requires_and_accepts_the_explicit_custody_key() {
    let f = Fixture::new();
    let key = f.secret();
    f.create();
    let old = fs::read(&f.target).unwrap();
    error(f.restore());
    assert_eq!(fs::read(&f.target).unwrap(), old);
    let output = rp(&[
        "restore",
        "--backup",
        text(&f.backup),
        "--db",
        text(&f.target),
        "--runner-journal",
        text(&f.journal),
        "--kek-file",
        text(&key),
    ]);
    if unsafe { libc::geteuid() } != 0 {
        error(output);
        return;
    }
    assert_eq!(ok(output)["secrets_verified"], 1);
    let p = pool(&f.target);
    assert_eq!(
        secrets::get_secret(
            &mut p.get().unwrap(),
            &MasterKey::from_bytes([0x97; 32], "custody-v1"),
            "postgres.root"
        )
        .unwrap(),
        b"private-secret-never-print-this"
    );
}
#[test]
fn symlink_output_ancestor_and_configuration_entries_never_publish_a_backup() {
    let f = Fixture::new();
    let outside = f.dir.path().join("outside");
    fs::create_dir(&outside).unwrap();
    mode(&outside, 0o700);
    let alias = f.dir.path().join("output-alias");
    symlink(&outside, &alias).unwrap();
    error(rp(&[
        "backup",
        "create",
        "--db",
        text(&f.db),
        "--out",
        text(&alias.join("backup")),
    ]));
    assert!(tree(&outside).is_empty());
    let sites = f.dir.path().join("sites");
    fs::create_dir(&sites).unwrap();
    mode(&sites, 0o700);
    symlink(&f.db, sites.join("bad.conf")).unwrap();
    error(rp(&[
        "backup",
        "create",
        "--db",
        text(&f.db),
        "--out",
        text(&f.backup),
        "--sites-dir",
        text(&sites),
    ]));
    assert!(!f.backup.exists());
}
