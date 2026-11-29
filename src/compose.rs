//! Deliberately finite Compose dialect for the HTTP + PostgreSQL 16 golden path.
//! Parse into this model at BOTH trust boundaries; never forward caller YAML to Docker.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeSpec {
    pub services: BTreeMap<String, Service>,
    pub volumes: BTreeMap<String, Empty>,
    pub secrets: BTreeMap<String, SecretRef>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Empty {}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretRef {
    pub secret_ref: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub image: String,
    pub platform: String,
    #[serde(default)]
    pub ports: Vec<String>,
    #[serde(default)]
    pub volumes: Vec<String>,
    pub secrets: Vec<String>,
    pub environment: BTreeMap<String, String>,
    pub healthcheck: Healthcheck,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Healthcheck {
    pub test: Vec<String>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComposeVerb {
    Validate,
    Deploy,
    Stop,
    HealthCheck,
}
impl ComposeVerb {
    pub fn parse(action: &str) -> Result<Self, String> {
        match action {
            "compose_validate" => Ok(Self::Validate),
            "compose_deploy" => Ok(Self::Deploy),
            "compose_stop" => Ok(Self::Stop),
            "compose_health_check" => Ok(Self::HealthCheck),
            _ => Err("unsupported Compose action (volume deletion is never allowed)".into()),
        }
    }
}
pub fn project_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 48
        && value.as_bytes()[0].is_ascii_lowercase()
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
pub fn pinned_image(value: &str) -> bool {
    let Some((name, digest)) = value.split_once("@sha256:") else {
        return false;
    };
    !name.is_empty()
        && name.len() <= 160
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._:-".contains(&b))
        && digest.len() == 64
        && digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
impl ComposeSpec {
    pub fn parse(value: &Value) -> Result<Self, String> {
        // Never include serde errors, input values or unknown field names in logs/responses.
        let spec: Self =
            serde_json::from_value(value.clone()).map_err(|_| "unsupported Compose structure")?;
        spec.validate()?;
        Ok(spec)
    }
    pub fn secret_ref(&self) -> &str {
        &self.secrets["pg_password"].secret_ref
    }
    pub fn port(&self) -> u16 {
        self.services["http"].ports[0]
            .split(':')
            .nth(1)
            .unwrap()
            .parse()
            .unwrap()
    }
    pub fn hash(&self) -> String {
        crate::privileged::protocol::digest(&serde_json::to_vec(self).expect("Compose spec"))
    }
    pub fn validate(&self) -> Result<(), String> {
        let invalid =
            || "Compose policy requires the restricted HTTP + PostgreSQL 16 template".to_owned();
        if self.services.len() != 2
            || !self.services.contains_key("http")
            || !self.services.contains_key("postgres")
            || self.volumes.len() != 1
            || !self.volumes.contains_key("pg_data")
            || self.secrets.len() != 1
            || !self.secrets.contains_key("pg_password")
        {
            return Err(invalid());
        }
        let reference = self.secret_ref();
        if reference.len() > 128
            || !reference.starts_with("compose/")
            || !reference
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/-_".contains(&b))
        {
            return Err(invalid());
        }
        let http = &self.services["http"];
        let pg = &self.services["postgres"];
        for service in [http, pg] {
            if !pinned_image(&service.image)
                || service.platform != "linux/amd64"
                || service.secrets != ["pg_password"]
            {
                return Err(invalid());
            }
        }
        if !pg.image.starts_with("postgres:16@sha256:")
            || !pg.ports.is_empty()
            || pg.volumes != ["pg_data:/var/lib/postgresql/data"]
            || !http.volumes.is_empty()
            || http.ports.len() != 1
        {
            return Err(invalid());
        }
        let parts: Vec<_> = http.ports[0].split(':').collect();
        if parts.len() != 3
            || parts[0] != "127.0.0.1"
            || parts[2] != "8080"
            || !parts[1]
                .parse::<u16>()
                .is_ok_and(|p| p >= 1024 && p.to_string() == parts[1])
        {
            return Err(invalid());
        }
        if serde_json::to_value(&pg.environment).unwrap()
            != json!({"POSTGRES_USER":"app","POSTGRES_DB":"app","POSTGRES_PASSWORD_FILE":"/run/secrets/pg_password"})
            || serde_json::to_value(&http.environment).unwrap()
                != json!({"PGHOST":"postgres","PGUSER":"app","PGDATABASE":"app","PGPASSWORD_FILE":"/run/secrets/pg_password"})
            || pg.healthcheck.test != ["CMD", "pg_isready", "-U", "app", "-d", "app"]
            || http.healthcheck.test != ["CMD", "/usr/local/bin/healthcheck"]
        {
            return Err(invalid());
        }
        Ok(())
    }
    /// Only the runner chooses the host path. No user-defined mounts/commands/env expansion.
    pub(crate) fn render(&self, secret_path: &str) -> Value {
        let mut value = serde_json::to_value(self).expect("Compose spec");
        value["secrets"] = json!({"pg_password":{"file":secret_path}});
        for name in ["http", "postgres"] {
            value["services"][name]["security_opt"] = json!(["no-new-privileges:true"]);
            value["services"][name]["healthcheck"]["interval"] = json!("1s");
            value["services"][name]["healthcheck"]["timeout"] = json!("2s");
            value["services"][name]["healthcheck"]["retries"] = json!(20);
            value["services"][name]["labels"] = json!({"io.rustpanel.spec":self.hash()});
        }
        value["services"]["http"]["depends_on"] =
            json!({"postgres":{"condition":"service_healthy"}});
        value
    }
}
