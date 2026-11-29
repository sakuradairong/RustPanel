//! Managed resource baselines, explicit adoption, and transactional configuration commits.
use super::{
    model::{id, now},
    store, Changes, Error, Job, Plan,
};
use crate::{
    models::webserver::nginx::NginxSpec,
    privileged::{
        protocol::{digest, HostOperations, NginxObservation, OperationRequest},
        Action,
    },
};
use diesel::{
    sql_query,
    sql_types::{BigInt, Integer, Nullable, Text},
    OptionalExtension, QueryableByName, RunQueryDsl, SqliteConnection,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NginxPreview {
    pub resource_id: String,
    pub action_kind: String,
    pub spec: NginxSpec,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdoptInput {
    pub observed_hash: String,
}
#[derive(Debug, Clone, Serialize, QueryableByName)]
pub struct Resource {
    #[diesel(sql_type=Text)]
    pub resource_id: String,
    #[diesel(sql_type=Text)]
    pub kind: String,
    #[diesel(sql_type=Text)]
    pub owner: String,
    #[diesel(sql_type=Text)]
    pub controller: String,
    #[diesel(sql_type=BigInt)]
    pub revision: i64,
    #[diesel(sql_type=Nullable<Text>)]
    pub spec_hash: Option<String>,
    #[diesel(sql_type=Text)]
    pub observed_hash: String,
    #[diesel(sql_type=Text)]
    pub external_id: String,
    #[diesel(sql_type=Text)]
    pub provenance: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Preconditions {
    pub revision: i64,
    pub spec: NginxSpec,
    pub observation_hash: String,
    pub source: String,
}
pub(crate) fn baseline(c: &mut SqliteConnection, site: &str) -> Result<Option<Resource>, Error> {
    Ok(
        sql_query("SELECT * FROM managed_resources WHERE resource_id=?")
            .bind::<Text, _>(site)
            .get_result(c)
            .optional()?,
    )
}
pub(crate) fn check_baseline(c: &mut SqliteConnection, p: &Plan) -> Result<(), Error> {
    if p.resource_kind != "nginx_site" {
        return Ok(());
    }
    let pre: Preconditions = serde_json::from_str(&p.preconditions_json)
        .map_err(|_| Error::new(503, "invalid Nginx preconditions"))?;
    let resource = baseline(c, &p.resource_id)?
        .ok_or_else(|| Error::conflict("discover and explicitly adopt Nginx site first"))?;
    if resource.owner != "managed"
        || resource.revision != pre.revision
        || resource.observed_hash != p.expected_revision
        || resource.external_id != pre.source
    {
        return Err(Error::conflict(
            "Nginx baseline changed; preview again after explicit adopt",
        ));
    }
    Ok(())
}
fn check_observation(resource: &Resource, observed: &NginxObservation) -> Result<(), Error> {
    if resource.owner != "managed"
        || resource.observed_hash != observed.observed_hash
        || resource.external_id != observed.source
    {
        return Err(Error::conflict("Nginx drift: discover/observe then explicitly adopt; external changes will not be overwritten"));
    }
    Ok(())
}
impl Changes {
    pub async fn discover_nginx(&self, actor: i32, site: String) -> Result<Value, Error> {
        self.db(move |c| store::authorize_kind(c, actor, "nginx_site"))
            .await?;
        let observation = self.runner.observe_nginx(&site).await?;
        let resource = self.db(move |c| baseline(c, &site)).await?;
        let mut value = serde_json::to_value(&observation).expect("observation");
        value["owner"] = json!(resource
            .as_ref()
            .map(|r| r.owner.as_str())
            .unwrap_or("observed"));
        value["revision"] = json!(resource.as_ref().map(|r| r.revision).unwrap_or(0));
        value["spec_hash"] = json!(resource.as_ref().and_then(|r| r.spec_hash.as_ref()));
        value["drift"] =
            json!(resource
                .as_ref()
                .is_some_and(|r| check_observation(r, &observation).is_err()));
        value["baseline"] = serde_json::to_value(resource).expect("resource");
        Ok(value)
    }
    /// Adoption changes control data only. The caller explicitly binds to observed bytes.
    pub async fn adopt_nginx(
        &self,
        actor: i32,
        site: String,
        input: AdoptInput,
    ) -> Result<Resource, Error> {
        self.db(move |c| store::authorize_kind(c, actor, "nginx_site"))
            .await?;
        let observed = self.runner.observe_nginx(&site).await?;
        if observed.observed_hash != input.observed_hash {
            return Err(Error::conflict(
                "Nginx drift since discovery; observe again before adopt",
            ));
        }
        self.db(move|c|c.immediate_transaction(|c|{
            store::authorize_kind(c,actor,"nginx_site")?;
            #[derive(QueryableByName)] struct Count {#[diesel(sql_type=BigInt)] n:i64}
            let busy:Count=sql_query("SELECT COUNT(*) AS n FROM resource_leases WHERE holder_job_id IS NOT NULL AND resource_key='host:mutating'").get_result(c)?;
            if busy.n!=0 {return Err(Error::conflict("host job unresolved; reconcile before adopt"));}
            let previous=baseline(c,&site)?;
            let revision=previous.map(|r|r.revision).unwrap_or(0).checked_add(1).ok_or_else(||Error::conflict("revision exhausted"))?;
            sql_query("INSERT INTO managed_resources(resource_id,kind,owner,controller,revision,spec_hash,observed_hash,spec_json,external_id,provenance,original_config,adopted_by,updated_at) VALUES(?,'nginx_site','managed','rustpanel',?,NULL,?,NULL,?,'explicit_adopt',?,?,?) ON CONFLICT(resource_id) DO UPDATE SET owner='managed',revision=excluded.revision,spec_hash=NULL,observed_hash=excluded.observed_hash,spec_json=NULL,external_id=excluded.external_id,provenance=excluded.provenance,original_config=excluded.original_config,adopted_by=excluded.adopted_by,updated_at=excluded.updated_at")
                .bind::<Text,_>(&site).bind::<BigInt,_>(revision).bind::<Text,_>(&observed.observed_hash).bind::<Text,_>(&observed.source).bind::<Text,_>(&observed.content).bind::<Integer,_>(actor).bind::<BigInt,_>(now()).execute(c)?;
            version(c,&site,revision,&observed.observed_hash,None,&observed.content,"explicit_adopt",None)?;
            let intent=crate::audit::begin_intent_conn(c,crate::audit::IntentSpec{operation_id:id("adopt"),actor_id:Some(actor),request_id:None,action:"nginx.adopt".into(),resource:Some(format!("nginx:{site}")),params:json!({"observed_hash":observed.observed_hash,"revision":revision}),ip:None})?;
            crate::audit::complete_intent_conn(c,&intent,crate::audit::Outcome::Success,None,json!({"configuration_written":false}),None)?;
            baseline(c,&site)?.ok_or_else(||Error::new(503,"resource missing after adopt"))
        })).await
    }
    pub async fn preview_nginx(&self, actor: i32, input: NginxPreview) -> Result<Plan, Error> {
        self.db(move |c| store::authorize_kind(c, actor, "nginx_site"))
            .await?;
        if input.action_kind != "nginx_publish" {
            return Err(Error::new(400, "expected nginx_publish action"));
        }
        input.spec.validate().map_err(|e| Error::new(400, e))?;
        let observed = self.runner.observe_nginx(&input.resource_id).await?;
        let site = input.resource_id.clone();
        let resource = self
            .db(move |c| {
                baseline(c, &site)?.ok_or_else(|| {
                    Error::conflict("discover and explicitly adopt Nginx site first")
                })
            })
            .await?;
        check_observation(&resource, &observed)?;
        let mut check = OperationRequest::new(
            id("validate"),
            observed
                .generation
                .checked_add(1)
                .ok_or_else(|| Error::conflict("generation exhausted"))?,
            Action::NginxPublish {
                site: input.resource_id.clone(),
                spec: input.spec.clone(),
            },
        );
        check.expected_revision = Some(observed.observed_hash.clone());
        check.request_hash = check.compute_hash();
        self.runner.validate(check).await?;
        let mut plan=Plan{plan_id:id("plan"),change_id:id("change"),resource_kind:"nginx_site".into(),resource_id:input.resource_id,action_kind:input.action_kind,expected_revision:observed.observed_hash.clone(),plan_hash:String::new(),
            redacted_steps_json:json!([{"action":"validate → atomic publish + fsync → reload → probe → commit","backup":"previous configuration","downtime":"reload transition possible","rollback":"configuration only; application data is NOT automatically rolled back"}]).to_string(),
            preconditions_json:serde_json::to_string(&Preconditions{revision:resource.revision,spec:input.spec,observation_hash:observed.observed_hash,source:observed.source}).expect("preconditions"),rollback_kind:"configuration_only".into(),expires_at:now()+300,status:"previewed".into(),created_by:actor,created_at:now()};
        plan.plan_hash = plan.hash();
        let saved = plan.clone();
        self.db(move |c| store::save_plan(c, &saved)).await?;
        Ok(plan)
    }
    pub(super) async fn nginx_generation(&self, plan: &Plan) -> Result<i64, Error> {
        let observed = self.runner.observe_nginx(&plan.resource_id).await?;
        let p = plan.clone();
        let observation = observed.clone();
        self.db(move |c| {
            check_baseline(c, &p)?;
            let r = baseline(c, &p.resource_id)?.unwrap();
            check_observation(&r, &observation)
        })
        .await?;
        if observed.observed_hash != plan.expected_revision {
            return Err(Error::conflict(
                "Nginx drift: discover then explicitly adopt",
            ));
        }
        i64::try_from(observed.generation).map_err(|_| Error::conflict("generation exhausted"))
    }
}
#[allow(clippy::too_many_arguments)]
fn version(
    c: &mut SqliteConnection,
    site: &str,
    revision: i64,
    hash: &str,
    spec_hash: Option<&str>,
    config: &str,
    provenance: &str,
    operation: Option<&str>,
) -> Result<(), Error> {
    sql_query("INSERT INTO managed_config_versions(resource_id,revision,observed_hash,spec_hash,config,provenance,operation_id,created_at) VALUES(?,?,?,?,?,?,?,?)")
        .bind::<Text,_>(site).bind::<BigInt,_>(revision).bind::<Text,_>(hash).bind::<Nullable<Text>,_>(spec_hash).bind::<Text,_>(config).bind::<Text,_>(provenance).bind::<Nullable<Text>,_>(operation).bind::<BigInt,_>(now()).execute(c)?;
    Ok(())
}
/// Runs inside the same short transaction as job success, audit and lease release.
pub(crate) fn commit(c: &mut SqliteConnection, j: &Job) -> Result<(), Error> {
    if !j.resource_key.starts_with("nginx:") {
        return Ok(());
    }
    let request: OperationRequest = serde_json::from_str(&j.request_json)
        .map_err(|_| Error::new(503, "invalid stored Nginx request"))?;
    let Action::NginxPublish { site, spec } = request.action else {
        return Err(Error::new(503, "Nginx action mismatch"));
    };
    let p: Plan = sql_query(
        "SELECT p.* FROM change_plans p JOIN changes c ON c.plan_id=p.plan_id WHERE c.change_id=?",
    )
    .bind::<Text, _>(&j.change_id)
    .get_result(c)?;
    check_baseline(c, &p)?;
    let resource = baseline(c, &site)?.unwrap();
    let revision = resource
        .revision
        .checked_add(1)
        .ok_or_else(|| Error::conflict("revision exhausted"))?;
    let config = spec.render().map_err(|e| Error::new(503, e))?;
    let hash = digest(config.as_bytes());
    let spec_hash = spec.spec_hash();
    sql_query("UPDATE managed_resources SET revision=?,spec_hash=?,observed_hash=?,spec_json=?,provenance='managed_publish',updated_at=? WHERE resource_id=?")
        .bind::<BigInt,_>(revision).bind::<Text,_>(&spec_hash).bind::<Text,_>(&hash).bind::<Text,_>(serde_json::to_string(&spec).expect("spec")).bind::<BigInt,_>(now()).bind::<Text,_>(&site).execute(c)?;
    version(
        c,
        &site,
        revision,
        &hash,
        Some(&spec_hash),
        &config,
        "managed_publish",
        Some(&request.operation_id),
    )
}
