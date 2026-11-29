//! Compose plans contain secret references; only queued requests carry encrypted envelopes.
use super::{
    model::{id, now},
    store, Changes, Error, Job, Plan,
};
use crate::{
    compose::{ComposeSpec, ComposeVerb},
    privileged::{
        protocol::{digest, HostOperations, OperationRequest},
        Action,
    },
    secrets::{load_record, SecretRecord},
};
use diesel::{
    sql_query,
    sql_types::{BigInt, Integer, Text},
    RunQueryDsl, SqliteConnection,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposePreview {
    pub resource_id: String,
    pub action_kind: String,
    pub compose: Value,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Preconditions {
    pub spec: ComposeSpec,
    pub revision: i64,
    pub secret_hash: String,
}
fn resource_id(project: &str) -> String {
    format!("compose/{project}")
}
fn secret(c: &mut SqliteConnection, spec: &ComposeSpec) -> Result<SecretRecord, Error> {
    let record = load_record(c, spec.secret_ref())
        .map_err(|_| Error::new(400, "encrypted project credential required"))?;
    if record.purpose != "postgres" {
        return Err(Error::new(400, "PostgreSQL credential required"));
    }
    Ok(record)
}
fn secret_hash(record: &SecretRecord) -> String {
    digest(&serde_json::to_vec(record).expect("sealed record"))
}
pub(crate) fn check_baseline(c: &mut SqliteConnection, p: &Plan) -> Result<(), Error> {
    if p.resource_kind != "compose_project" {
        return Ok(());
    }
    let pre: Preconditions = serde_json::from_str(&p.preconditions_json)
        .map_err(|_| Error::new(503, "invalid Compose plan"))?;
    let baseline = super::nginx::baseline(c, &resource_id(&p.resource_id))?;
    if baseline.as_ref().map(|r| r.revision).unwrap_or(0) != pre.revision
        || baseline
            .as_ref()
            .map(|r| r.observed_hash.clone())
            .unwrap_or_else(|| digest(b""))
            != p.expected_revision
        || secret_hash(&secret(c, &pre.spec)?) != pre.secret_hash
    {
        return Err(Error::conflict(
            "Compose baseline or credential changed; preview again",
        ));
    }
    Ok(())
}
pub(crate) fn attach_secret(c: &mut SqliteConnection, action: &mut Action) -> Result<(), Error> {
    if let Action::Compose {
        spec,
        secret: payload,
        ..
    } = action
    {
        *payload = Some(secret(c, spec)?);
    }
    Ok(())
}
impl Changes {
    pub async fn preview_compose(&self, actor: i32, input: ComposePreview) -> Result<Plan, Error> {
        self.db(move |c| store::authorize_kind(c, actor, "compose_project"))
            .await?;
        if !crate::compose::project_id(&input.resource_id) {
            return Err(Error::new(400, "invalid Compose project"));
        }
        let verb = ComposeVerb::parse(&input.action_kind).map_err(|e| Error::new(400, e))?;
        let spec = ComposeSpec::parse(&input.compose).map_err(|e| Error::new(400, e))?;
        let observation = self.runner.observe_compose(&input.resource_id).await?;
        let project = input.resource_id.clone();
        let read = spec.clone();
        let (baseline, secret) = self
            .db(move |c| {
                Ok((
                    super::nginx::baseline(c, &resource_id(&project))?,
                    secret(c, &read)?,
                ))
            })
            .await?;
        if baseline
            .as_ref()
            .map(|r| r.observed_hash.clone())
            .unwrap_or_else(|| digest(b""))
            != observation.revision
        {
            return Err(Error::conflict(
                "Compose runner/control baseline drift; restore matching control evidence",
            ));
        }
        let mut check = OperationRequest::new(
            id("validate"),
            observation
                .generation
                .checked_add(1)
                .ok_or_else(|| Error::conflict("generation exhausted"))?,
            Action::Compose {
                project: input.resource_id.clone(),
                verb,
                spec: spec.clone(),
                secret: Some(secret.clone()),
            },
        );
        check.expected_revision = Some(observation.revision.clone());
        check.request_hash = check.compute_hash();
        self.runner.validate(check).await?;
        let mut plan=Plan{plan_id:id("plan"),change_id:id("change"),resource_kind:"compose_project".into(),resource_id:input.resource_id,action_kind:input.action_kind,
            expected_revision:observation.revision,plan_hash:String::new(),
            redacted_steps_json:json!([{"action":verb,"credentials":"operation-scoped file from encrypted secret_ref","health":"both services must report healthy (stop requires exited)","volumes":"preserved","backup":false,"downtime":"possible","data_upgrade":"PG image/credential changes refused","automatic_data_rollback":false}]).to_string(),
            preconditions_json:serde_json::to_string(&Preconditions{spec,revision:baseline.map(|r|r.revision).unwrap_or(0),secret_hash:secret_hash(&secret)}).expect("preconditions"),
            rollback_kind:"none".into(),expires_at:now()+300,status:"previewed".into(),created_by:actor,created_at:now()};
        plan.plan_hash = plan.hash();
        let saved = plan.clone();
        self.db(move |c| store::save_plan(c, &saved)).await?;
        Ok(plan)
    }
    pub(super) async fn compose_generation(&self, p: &Plan) -> Result<i64, Error> {
        let observed = self.runner.observe_compose(&p.resource_id).await?;
        let plan = p.clone();
        self.db(move |c| check_baseline(c, &plan)).await?;
        if observed.revision != p.expected_revision {
            return Err(Error::conflict("Compose drift since preview"));
        }
        i64::try_from(observed.generation).map_err(|_| Error::conflict("generation exhausted"))
    }
}
pub(crate) fn commit(c: &mut SqliteConnection, j: &Job) -> Result<(), Error> {
    if !j.resource_key.starts_with("compose:") {
        return Ok(());
    }
    let request: OperationRequest = serde_json::from_str(&j.request_json)
        .map_err(|_| Error::new(503, "invalid Compose request"))?;
    let Action::Compose {
        project,
        verb,
        spec,
        ..
    } = request.action
    else {
        return Err(Error::new(503, "invalid Compose action"));
    };
    if !matches!(verb, ComposeVerb::Deploy | ComposeVerb::Stop) {
        return Ok(());
    }
    let plan: Plan = sql_query(
        "SELECT p.* FROM change_plans p JOIN changes c ON c.plan_id=p.plan_id WHERE c.change_id=?",
    )
    .bind::<Text, _>(&j.change_id)
    .get_result(c)?;
    check_baseline(c, &plan)?;
    let rid = resource_id(&project);
    let revision = super::nginx::baseline(c, &rid)?
        .map(|r| r.revision)
        .unwrap_or(0)
        .checked_add(1)
        .ok_or_else(|| Error::conflict("revision exhausted"))?;
    let hash = crate::privileged::compose::after_revision(&spec, verb, &plan.expected_revision);
    let spec_json = serde_json::to_string(&spec).expect("spec");
    sql_query("INSERT INTO managed_resources(resource_id,kind,owner,controller,revision,spec_hash,observed_hash,spec_json,external_id,provenance,original_config,adopted_by,updated_at) VALUES(?,'compose_project','managed','rustpanel',?,?,?,?,?,'managed_compose','',?,?) ON CONFLICT(resource_id) DO UPDATE SET revision=excluded.revision,spec_hash=excluded.spec_hash,observed_hash=excluded.observed_hash,spec_json=excluded.spec_json,updated_at=excluded.updated_at")
        .bind::<Text,_>(&rid).bind::<BigInt,_>(revision).bind::<Text,_>(spec.hash()).bind::<Text,_>(&hash).bind::<Text,_>(&spec_json).bind::<Text,_>(format!("rp-{project}")).bind::<Integer,_>(plan.created_by).bind::<BigInt,_>(now()).execute(c)?;
    sql_query("INSERT INTO managed_config_versions(resource_id,revision,observed_hash,spec_hash,config,provenance,operation_id,created_at) VALUES(?,?,?,?,?,'managed_compose',?,?)")
        .bind::<Text,_>(&rid).bind::<BigInt,_>(revision).bind::<Text,_>(hash).bind::<Text,_>(spec.hash()).bind::<Text,_>(spec_json).bind::<Text,_>(&request.operation_id).bind::<BigInt,_>(now()).execute(c)?;
    Ok(())
}
