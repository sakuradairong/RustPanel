//! Offline maintenance entry. Deliberately does not initialize panel globals/HTTP.
#[cfg(target_os = "linux")]
fn run() -> rust_panel::backup::Result<serde_json::Value> {
    use rust_panel::{backup, repository::migrations::EXPECTED_SCHEMA_VERSION};
    use std::{
        collections::BTreeMap,
        ffi::OsString,
        path::{Path, PathBuf},
    };
    let mut args = std::env::args_os().skip(1);
    let command = args.next().ok_or("missing command; use rp --help")?;
    let action = if command == "backup" || command == "secrets" || command == "release" {
        args.next().ok_or("missing action")?
    } else {
        command.clone()
    };
    let allowed: &[&str] = match (command.to_str(), action.to_str()) {
        (Some("status"), _) => &["--db"],
        (Some("release"), Some("verify")) => &["--manifest", "--root", "--pubkey", "--sig"],
        (Some("secrets"), Some("rotate-kek")) => &[
            "--db",
            "--old-kek",
            "--old-key-id",
            "--new-kek",
            "--new-key-id",
            "--dry-run",
        ],
        (Some("backup"), Some("create")) => &["--db", "--out", "--sites-dir", "--key-id"],
        (Some("backup"), Some("check")) => &["--backup", "--expected-schema"],
        (Some("backup"), Some("restore-drill")) => &["--backup", "--target", "--kek-file"],
        (Some("restore"), _) => &["--backup", "--db", "--runner-journal", "--kek-file"],
        _ => return Err("unknown command; use rp --help".into()),
    };
    let mut flags = BTreeMap::<String, OsString>::new();
    let mut dry_run = false;
    while let Some(flag) = args.next() {
        let flag = flag.to_str().ok_or("non-UTF8 option")?;
        if !allowed.contains(&flag) {
            return Err("unknown option; use rp --help".into());
        }
        if flag == "--dry-run" {
            if dry_run {
                return Err("duplicate --dry-run".into());
            }
            dry_run = true;
            continue;
        }
        let value = args
            .next()
            .ok_or_else(|| format!("missing value for {flag}"))?;
        if value.is_empty() || value.to_string_lossy().starts_with("--") {
            return Err(format!("missing value for {flag}").into());
        }
        if flags.insert(flag.into(), value).is_some() {
            return Err(format!("duplicate option: {flag}").into());
        }
    }
    let required = |name: &str| -> backup::Result<&Path> {
        flags
            .get(name)
            .map(Path::new)
            .ok_or_else(|| format!("required option: {name}").into())
    };
    let optional = |name: &str| flags.get(name).map(Path::new);
    match (command.to_str(), action.to_str()) {
        (Some("release"), Some("verify")) => {
            Ok(serde_json::to_value(rust_panel::release_manifest::verify(
                required("--manifest")?,
                required("--root")?,
                required("--pubkey")?,
                optional("--sig"),
            )?)?)
        }
        (Some("secrets"), Some("rotate-kek")) => {
            let id = |name: &str| -> backup::Result<&str> {
                flags
                    .get(name)
                    .and_then(|v| v.to_str())
                    .ok_or_else(|| "required key id missing or invalid".into())
            };
            Ok(serde_json::to_value(
                rust_panel::secrets::rotation::rotate_kek(
                    rust_panel::secrets::rotation::RotateOptions {
                        db: required("--db")?,
                        old_kek: required("--old-kek")?,
                        old_key_id: id("--old-key-id")?,
                        new_kek: required("--new-kek")?,
                        new_key_id: id("--new-key-id")?,
                        dry_run,
                    },
                )?,
            )?)
        }
        (Some("status"), _) => {
            if let Some(db) = optional("--db") {
                return backup::status(db);
            }
            let default_db = if Path::new("config/conf.yaml").is_file() {
                let config: serde_yaml::Value =
                    serde_yaml::from_slice(&std::fs::read("config/conf.yaml")?)?;
                PathBuf::from(
                    config["database"]["path"]
                        .as_str()
                        .ok_or("config missing database.path; specify --db")?,
                )
            } else {
                PathBuf::from("data.db3")
            };
            backup::status(optional("--db").unwrap_or(&default_db))
        }
        (Some("backup"), Some("create")) => Ok(serde_json::to_value(backup::create(
            backup::CreateOptions {
                db: required("--db")?,
                out: required("--out")?,
                sites_dir: optional("--sites-dir"),
                key_id: flags
                    .get("--key-id")
                    .map(|v| v.to_str().ok_or("non-UTF8 key-id"))
                    .transpose()?,
            },
        )?)?),
        (Some("backup"), Some("check")) => {
            let expected = flags
                .get("--expected-schema")
                .map(|v| {
                    v.to_str()
                        .ok_or("invalid schema")?
                        .parse::<i64>()
                        .map_err(|_| "invalid schema")
                })
                .transpose()?
                .unwrap_or(EXPECTED_SCHEMA_VERSION);
            Ok(serde_json::to_value(backup::check(
                required("--backup")?,
                expected,
            )?)?)
        }
        (Some("backup"), Some("restore-drill")) => {
            Ok(serde_json::to_value(backup::restore_drill(
                required("--backup")?,
                required("--target")?,
                optional("--kek-file"),
            )?)?)
        }
        (Some("restore"), _) => Ok(serde_json::to_value(backup::restore(
            backup::RestoreOptions {
                backup: required("--backup")?,
                db: required("--db")?,
                runner_journal: optional("--runner-journal")
                    .unwrap_or(Path::new("/var/lib/rustpanel-runner")),
                kek_file: optional("--kek-file"),
            },
        )?)?),
        _ => unreachable!(),
    }
}
fn main() {
    if std::env::args_os().any(|a| a == "--help" || a == "-h") {
        println!("rp release verify --manifest PATH --root DIR --pubkey PEM [--sig PATH]\nDetached Ed25519 signature defaults to MANIFEST.sig; public key must be independently trusted.\nrp secrets rotate-kek --db PATH --old-kek PATH --old-key-id ID --new-kek PATH --new-key-id ID [--dry-run]\nKEY arguments are protected 0600 files, never inline key material. Stop panel/workers and finish/reconcile jobs first.\nrp status [--db PATH]\nrp backup create --db PATH --out NEW_DIR [--sites-dir DIR] [--key-id ID]\nrp backup check --backup DIR [--expected-schema N]\nrp backup restore-drill --backup DIR --target NEW_ISOLATED_DIR [--kek-file PATH]\nrp restore --backup DIR --db TARGET_DB [--runner-journal DIR] [--kek-file PATH]\n\nAll operations are offline; JSON on stdout, JSON errors on stderr. Restore requires local root, stopped panel/workers and runner, and a verified journal. The default journal is /var/lib/rustpanel-runner (rp-runner default); pass the installed journal path explicitly when different. KEK is never read from environment or exported. Restore replaces only the control database; configuration snapshots are recovered by restore-drill for reviewed deployment.");
        return;
    }
    #[cfg(target_os = "linux")]
    match run() {
        Ok(value) => println!(
            "{}",
            serde_json::to_string_pretty(&value).expect("JSON value")
        ),
        Err(error) => {
            eprintln!(
                "{}",
                serde_json::json!({"status":"error","error":error.to_string()})
            );
            std::process::exit(1);
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("rp offline maintenance requires Linux");
        std::process::exit(1);
    }
}
