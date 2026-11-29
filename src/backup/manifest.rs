use super::{fail, Result};
use crate::repository::migrations::EXPECTED_SCHEMA_VERSION;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    path::{Component, Path},
};

pub const FORMAT_VERSION: u32 = 1;
pub const DB_FILE: &str = "control.db3";
pub const MAX_FILES: usize = 4096;
pub const MAX_MANIFEST_BYTES: u64 = 2 * 1024 * 1024;
pub const MAX_CONFIG_BYTES: u64 = 8 * 1024 * 1024;
pub const MAX_DATABASE_BYTES: u64 = 64 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format_version: u32,
    pub backup_id: String,
    pub created_at: String,
    pub export_started_at: String,
    pub export_finished_at: String,
    pub panel_version: String,
    pub expected_schema_version: i64,
    pub sqlite_version: String,
    pub resources: Vec<Resource>,
    /// References only. No KEK material is ever loaded by backup creation.
    pub key_references: Vec<String>,
    pub consistency: Consistency,
    pub restore_preconditions: Preconditions,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resource {
    pub resource_id: String,
    pub kind: String,
    pub source: String,
    pub files: Vec<BackupFile>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupFile {
    pub path: String,
    pub sha256: String,
    pub bytes: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Consistency {
    pub control_database: String,
    pub managed_configuration: String,
    pub cross_resource_atomic: bool,
    pub quiesce: String,
}
impl Default for Consistency {
    fn default() -> Self {
        Self {
            control_database: "sqlite_vacuum_into".into(),
            managed_configuration: "file_copy_not_quiesced".into(),
            cross_resource_atomic: false,
            quiesce: "none".into(),
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Preconditions {
    pub exact_schema_version: i64,
    pub external_kek_required: bool,
    pub stopped_panel_and_workers: bool,
    pub verified_runner_journal: bool,
    pub no_unfinished_jobs: bool,
    pub drill_starts_no_services: bool,
}

fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
}
pub(super) fn validate_key_id(value: &str) -> Result<()> {
    if !identifier(value) {
        return fail("invalid key_id reference");
    }
    Ok(())
}
pub(super) fn relative(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 1024
        && !value.contains(['\\', '\0'])
        && value
            .split('/')
            .all(|p| !p.is_empty() && p != "." && p != "..")
        && Path::new(value)
            .components()
            .all(|p| matches!(p, Component::Normal(_)))
}
impl Manifest {
    pub(super) fn validate(&self, expected: i64) -> Result<()> {
        if expected != EXPECTED_SCHEMA_VERSION || self.expected_schema_version != expected {
            return fail(format!("schema mismatch: backup {}, requested {expected}, binary {EXPECTED_SCHEMA_VERSION}; use the matching binary", self.expected_schema_version));
        }
        if self.format_version != FORMAT_VERSION
            || !self.backup_id.starts_with("backup-")
            || !identifier(&self.backup_id)
        {
            return fail("invalid manifest version/backup_id");
        }
        let started = chrono::DateTime::parse_from_rfc3339(&self.export_started_at)?;
        let finished = chrono::DateTime::parse_from_rfc3339(&self.export_finished_at)?;
        let created = chrono::DateTime::parse_from_rfc3339(&self.created_at)?;
        if started > finished
            || finished > created
            || self.panel_version.is_empty()
            || self.panel_version.len() > 64
            || self.sqlite_version.is_empty()
            || self.sqlite_version.len() > 64
        {
            return fail("invalid manifest times/tool versions");
        }
        let c = &self.consistency;
        if c.control_database != "sqlite_vacuum_into"
            || c.managed_configuration != "file_copy_not_quiesced"
            || c.cross_resource_atomic
            || c.quiesce != "none"
        {
            return fail("unsupported consistency declaration");
        }
        let p = &self.restore_preconditions;
        if p.exact_schema_version != expected
            || !p.stopped_panel_and_workers
            || !p.verified_runner_journal
            || !p.no_unfinished_jobs
            || !p.drill_starts_no_services
        {
            return fail("invalid restore preconditions");
        }
        let mut keys = BTreeSet::new();
        for key in &self.key_references {
            validate_key_id(key)?;
            if !keys.insert(key) {
                return fail("duplicate key reference");
            }
        }
        if self.key_references.len() > 128 {
            return fail("too many key references");
        }
        let mut resources = BTreeSet::new();
        let mut paths = BTreeSet::new();
        for resource in &self.resources {
            if !resources.insert(resource.kind.as_str())
                || !Path::new(&resource.source).is_absolute()
                || crate::local_fs::absolute(Path::new(&resource.source))?.to_str()
                    != Some(&resource.source)
            {
                return fail("invalid resource identity/source");
            }
            match resource.kind.as_str() {
                "control_database"
                    if resource.resource_id == "panel-control"
                        && resource.files.len() == 1
                        && resource.files[0].path == DB_FILE
                        && Path::new(&resource.source).file_name().is_some() => {}
                "managed_nginx_configuration" if resource.resource_id == "nginx-sites" => (),
                _ => return fail("unsupported or invalid manifest resource"),
            }
            for file in &resource.files {
                if !relative(&file.path)
                    || !paths.insert(file.path.as_str())
                    || file.sha256.len() != 64
                    || !file
                        .sha256
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                {
                    return fail("invalid manifest file path/checksum or duplicate file");
                }
                let limit = if resource.kind == "control_database" {
                    MAX_DATABASE_BYTES
                } else {
                    if !file.path.starts_with("sites/") || !file.path.ends_with(".conf") {
                        return fail("only managed .conf snapshots are supported");
                    }
                    MAX_CONFIG_BYTES
                };
                if file.bytes > limit {
                    return fail("backup file exceeds size limit");
                }
            }
        }
        if !resources.contains("control_database") || paths.len() > MAX_FILES {
            return fail("missing database or too many backup files");
        }
        Ok(())
    }
    pub(super) fn files(&self) -> impl Iterator<Item = &BackupFile> {
        self.resources.iter().flat_map(|r| &r.files)
    }
}
