//! Managed systemd and Nginx changes, with durable queueing and inspect-only recovery.
//! No DB connection, lock or transaction crosses a runner await.
mod model;
pub mod nginx;
pub mod compose;
pub(crate) mod store;
use crate::{
    privileged::{
        protocol::{ErrorCode, HostOperations, OperationRequest, OperationResult, OperationState},
        socket::RunnerClient,
    },
    service::db::DBPool,
};
use diesel::{sql_query, sql_types::Text, RunQueryDsl, SqliteConnection};
use model::{id, now};
pub use model::{ApplyInput, Error, Job, Plan, PreviewInput};
use serde_json::{json, Value};

#[derive(Clone)]
pub struct Changes {
    pool: DBPool,
    runner: RunnerClient,
    runtime: std::sync::Arc<crate::limits::Runtime>,
    // Includes every clone and worker: no submission or host await can outlive this lock.
    _maintenance: std::sync::Arc<crate::maintenance::MaintenanceLock>,
}
impl Changes {
    pub fn new(pool: DBPool, runner: RunnerClient) -> Result<Self, Error> {
        Self::with_runtime(pool, runner, crate::limits::global())
    }
    pub fn with_runtime(pool: DBPool, runner: RunnerClient, runtime: std::sync::Arc<crate::limits::Runtime>) -> Result<Self, Error> {
        // Durable opt-in also protects compatibility routes after an engine restart.
        // Legacy installations without a Jobs engine retain their existing contract.
        let mut conn = pool
            .get()
            .map_err(|_| Error::new(503, "control pool unavailable"))?;
        #[derive(diesel::QueryableByName)]
        struct DatabasePath { #[diesel(sql_type = Text)] file: String }
        let path: DatabasePath = sql_query("SELECT file FROM pragma_database_list WHERE name='main'")
            .get_result(&mut conn)?;
        if path.file.is_empty() { return Err(Error::new(503, "Changes requires an on-disk control database")); }
        let maintenance = crate::maintenance::MaintenanceLock::shared(std::path::Path::new(&path.file))
            .map_err(|e| Error::new(503, e.to_string()))?;
        sql_query("INSERT OR IGNORE INTO resource_leases(resource_key,generation,holder_job_id,lease_expires_at) VALUES('host:mutating',1,NULL,0)").execute(&mut conn)?;
        drop(conn);
        Ok(Self { pool, runner: runner.with_runtime(runtime.clone()), runtime, _maintenance: std::sync::Arc::new(maintenance) })
    }
    pub fn from_env(pool: DBPool) -> Result<Option<Self>, Error> {
        use crate::privileged::dispatch::ExecutionMode;
        match ExecutionMode::from_env().map_err(|e| Error::new(503, e.message()))? {
            ExecutionMode::Socket {
                path, server_uid, ..
            } => Ok(Some(Self::new(
                pool,
                RunnerClient::new(path).with_server_uid(server_uid),
            )?)),
            ExecutionMode::Local => Ok(None),
        }
    }
    async fn db<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut SqliteConnection) -> Result<T, Error> + Send + 'static,
    ) -> Result<T, Error> {
        let pool = self.pool.clone();
        let maintenance = self._maintenance.clone();
        tokio::task::spawn_blocking(move || {
            let _maintenance = maintenance;
            let mut conn = pool
                .get()
                .map_err(|_| Error::new(503, "control pool unavailable"))?;
            f(&mut conn)
        })
        .await
        .map_err(|_| Error::new(503, "control worker unavailable"))?
    }
    pub async fn preview(&self, actor: i32, input: PreviewInput) -> Result<Plan, Error> {
        self.db(move |c| store::authorize(c, actor)).await?;
        let action = input.action()?;
        let observed = self.runner.observe_unit(&input.resource_id).await?;
        if !matches!(
            observed.active_state.as_str(),
            "active" | "inactive" | "failed"
        ) {
            return Err(Error::conflict(
                "unit is transitioning; observe again before planning",
            ));
        }
        let mut check = OperationRequest::new(
            id("validate"),
            observed
                .generation
                .checked_add(1)
                .ok_or_else(|| Error::conflict("generation exhausted"))?,
            action,
        );
        check.expected_revision = Some(observed.revision.clone());
        check.request_hash = check.compute_hash();
        self.runner.validate(check).await?;
        let mut plan=Plan {
            plan_id:id("plan"),change_id:id("change"),resource_kind:"systemd_unit".into(),resource_id:input.resource_id,
            action_kind:input.action_kind.clone(),expected_revision:observed.revision.clone(),plan_hash:String::new(),
            redacted_steps_json:json!([{"action":"systemctl","verb":&input.action_kind,"impact":"service availability; application data may be affected","backup":false,"downtime":"possible","automatic_rollback":false}]).to_string(),
            preconditions_json:serde_json::to_string(&observed).expect("observation"),rollback_kind:"none".into(),
            expires_at:now()+300,status:"previewed".into(),created_by:actor,created_at:now(),
        };
        plan.plan_hash = plan.hash();
        let saved = plan.clone();
        self.db(move |c| store::save_plan(c, &saved)).await?;
        Ok(plan)
    }
    pub async fn apply(&self, actor: i32, input: ApplyInput) -> Result<Job, Error> {
        crate::privileged::protocol::check_id(&input.idempotency_key).map_err(Error::from)?;
        let read = input.clone();
        let existing = self.db(move |c| store::existing(c, actor, &read)).await?;
        if let Some(job) = existing {
            return Ok(job);
        }
        let read = input.clone();
        let plan = self
            .db(move |c| {
                let p = store::plan(c, &read.plan_id)?;
                store::authorize_kind(c, actor, &p.resource_kind)?;
                store::check_plan(&p, actor, &read)?;
                Ok(p)
            })
            .await?;
        let generation = if plan.resource_kind == "nginx_site" {
            self.nginx_generation(&plan).await?
        } else if plan.resource_kind == "compose_project" {
            self.compose_generation(&plan).await?
        } else {
            let observed = self.runner.observe_unit(&plan.resource_id).await?;
            if observed.revision != plan.expected_revision {
                return Err(Error::conflict("unit drifted; preview again"));
            }
            i64::try_from(observed.generation)
                .map_err(|_| Error::conflict("generation exhausted"))?
        };
        let runtime = self.runtime.clone();
        self.db(move |c| store::enqueue(c, actor, &input, generation, &runtime))
            .await
    }
    pub async fn get_job(&self, actor: i32, id: String) -> Result<Value, Error> {
        self.db(move |c| {
            store::authorize_job(c, actor, &id)?;
            let job = store::job(c, &id)?;
            let mut value = serde_json::to_value(&job).expect("job");
            value["result"] = job
                .result_json
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or(Value::Null);
            value.as_object_mut().unwrap().remove("result_json");
            value["events"] = serde_json::to_value(store::events(c, &id)?).expect("events");
            Ok(value)
        })
        .await
    }
    pub async fn get_change(&self, actor: i32, id: String) -> Result<Value, Error> {
        self.db(move|c| {
            store::authorize_any(c,actor)?;
            let p:Plan=sql_query("SELECT p.* FROM change_plans p JOIN changes c ON c.plan_id=p.plan_id WHERE c.change_id=?")
                .bind::<Text,_>(&id).get_result(c)?;
            store::authorize_kind(c,actor,&p.resource_kind)?;
            let j:Job=sql_query("SELECT * FROM jobs WHERE change_id=?").bind::<Text,_>(&id).get_result(c)?;
            Ok(json!({"change_id":id,"status":j.state,"plan":p.view(),"jobs":[j]}))
        }).await
    }
    pub async fn cancel(&self, actor: i32, id: String) -> Result<Job, Error> {
        self.db(move |c| {
            store::authorize_job(c, actor, &id)?;
            store::cancel(c, &id)
        })
        .await
    }
    async fn advance(
        &self,
        j: &Job,
        to: &str,
        detail: &str,
        result: Option<&OperationResult>,
    ) -> Result<Job, Error> {
        // Persist only bounded typed evidence, never arbitrary command stdout/stderr.
        let result=result.map(|r|json!({"operation_id":r.operation_id,"request_hash":r.request_hash,"resource":r.resource,
            "generation":r.generation,"state":r.state,"exit_code":r.exit_code,"unit_state":r.unit_state,"nginx":r.nginx,"compose":r.compose}).to_string());
        let (id, from, to, detail) = (
            j.job_id.clone(),
            j.state.clone(),
            to.to_owned(),
            detail.to_owned(),
        );
        self.db(move |c| store::transition(c, &id, &from, &to, &detail, result.as_deref()))
            .await
    }
    fn request(j: &Job) -> Result<OperationRequest, Error> {
        let request: OperationRequest = serde_json::from_str(&j.request_json)
            .map_err(|_| Error::new(503, "stored request invalid"))?;
        request.check()?;
        if request.operation_id != j.operation_id
            || request.resource != j.resource_key
            || request.generation != j.lease_generation as u64
            || request.expected_revision.is_none()
        {
            return Err(Error::new(503, "stored request correlation invalid"));
        }
        Ok(request)
    }
    fn correlated(request: &OperationRequest, result: &OperationResult) -> bool {
        result.operation_id == request.operation_id
            && result.request_hash == request.request_hash
            && result.resource == request.resource
            && result.generation == request.generation
            && ((result.state == OperationState::Succeeded) == (result.exit_code == Some(0))
                || result.state == OperationState::Unknown)
    }
    async fn finish(
        &self,
        j: Job,
        request: &OperationRequest,
        result: OperationResult,
        recovery: bool,
    ) -> Result<Job, Error> {
        if !Self::correlated(request, &result) || result.state == OperationState::Unknown {
            return self
                .advance(
                    &j,
                    if recovery {
                        "needs_attention"
                    } else {
                        "unknown"
                    },
                    "runner outcome unconfirmed; lease retained",
                    Some(&result),
                )
                .await;
        }
        if let crate::privileged::Action::Compose {
            project,
            verb,
            spec,
            ..
        } = &request.action
        {
            if result.state == OperationState::Failed {
                return self
                    .advance(
                        &j,
                        "failed",
                        "Compose rejected before deployment",
                        Some(&result),
                    )
                    .await;
            }
            let verified = result.compose.as_ref().is_some_and(|e| {
                e.project == *project
                    && e.verb == *verb
                    && e.spec_hash == spec.hash()
                    && Some(&e.before_hash) == request.expected_revision.as_ref()
                    && e.after_hash
                        == crate::privileged::compose::after_revision(spec, *verb, &e.before_hash)
                    && e.verified
                    && e.volumes_preserved
            });
            if !verified || result.state != OperationState::Succeeded {
                return self
                    .advance(
                        &j,
                        if recovery {
                            "needs_attention"
                        } else {
                            "unknown"
                        },
                        "Compose postcondition unconfirmed; lease retained",
                        Some(&result),
                    )
                    .await;
            }
            let j = if recovery {
                j
            } else {
                self.advance(
                    &j,
                    "verifying",
                    "verifying durable Compose health and volume-preservation evidence",
                    Some(&result),
                )
                .await?
            };
            return self
                .advance(
                    &j,
                    if recovery {
                        "verified_success"
                    } else {
                        "succeeded"
                    },
                    "Compose postconditions verified; data is not automatically rolled back",
                    Some(&result),
                )
                .await;
        }
        if let crate::privileged::Action::NginxPublish { site, spec } = &request.action {
            if result.state == OperationState::NeedsAttention {
                return self
                    .advance(
                        &j,
                        "needs_attention",
                        "Nginx recovery unconfirmed; lease retained; data is not rolled back",
                        Some(&result),
                    )
                    .await;
            }
            if result.state != OperationState::Failed {
                let expected_hash = crate::privileged::protocol::digest(
                    spec.render().map_err(|e| Error::new(503, e))?.as_bytes(),
                );
                let verified = result.nginx.as_ref().is_some_and(|e| {
                    e.site == *site
                        && e.spec_hash == spec.spec_hash()
                        && Some(&e.before_hash) == request.expected_revision.as_ref()
                        && e.probe_verified
                        && e.configuration_only
                        && e.after_hash.as_deref()
                            == Some(if result.state == OperationState::Compensated {
                                e.before_hash.as_str()
                            } else {
                                expected_hash.as_str()
                            })
                });
                if !verified {
                    return self
                        .advance(
                            &j,
                            if recovery {
                                "needs_attention"
                            } else {
                                "unknown"
                            },
                            "Nginx postcondition evidence invalid; lease retained",
                            Some(&result),
                        )
                        .await;
                }
                if result.state == OperationState::Compensated {
                    let j = self
                        .advance(
                            &j,
                            "compensating",
                            "runner compensated configuration; verifying durable recovery evidence",
                            Some(&result),
                        )
                        .await?;
                    return self.advance(&j,"compensated","configuration rollback + reload + probe verified; application data is NOT automatically rolled back",Some(&result)).await;
                }
                let j = if recovery {
                    j
                } else {
                    self.advance(&j,"verifying","runner candidate validation, atomic publish, reload and fingerprint probe verified",Some(&result)).await?
                };
                return self
                    .advance(
                        &j,
                        if recovery {
                            "verified_success"
                        } else {
                            "succeeded"
                        },
                        "configuration version committed; application data is not part of rollback",
                        Some(&result),
                    )
                    .await;
            }
        } else if !matches!(
            result.state,
            OperationState::Succeeded | OperationState::Failed
        ) {
            return self
                .advance(
                    &j,
                    if recovery {
                        "needs_attention"
                    } else {
                        "unknown"
                    },
                    "unexpected runner result",
                    Some(&result),
                )
                .await;
        }
        if result.state == OperationState::Failed {
            return self
                .advance(
                    &j,
                    "failed",
                    "runner confirmed failure; partial effects may exist",
                    Some(&result),
                )
                .await;
        }
        let j = if recovery {
            j
        } else {
            self.advance(
                &j,
                "verifying",
                "verifying durable unit postcondition",
                Some(&result),
            )
            .await?
        };
        match &result.unit_state {
            Some(observation) if observation.generation==request.generation && observation.satisfies(&request.action) =>
                self.advance(&j,if recovery {"verified_success"} else {"succeeded"},"runner exit and unit postcondition verified",Some(&result)).await,
            Some(observation) if observation.generation==request.generation && request.resource==format!("service:{}",observation.unit) && observation.load_state=="loaded" && matches!(observation.active_state.as_str(),"active"|"inactive"|"failed") =>
                self.advance(&j,"failed","command exited but target unit state was not reached; partial effects may exist",Some(&result)).await,
            _ => self.advance(&j,if recovery {"needs_attention"} else {"unknown"},"unit postcondition not confirmed; lease retained",Some(&result)).await,
        }
    }
    /// Durable polling queue: one bounded worker; no request creates a detached host task.
    pub async fn run_one(&self) -> Result<bool, Error> {
        let Some(j) = self.db(store::claim).await? else {
            return Ok(false);
        };
        let id = j.change_id.clone();
        let auth=self.db(move|c| {
            let p:Plan=sql_query("SELECT p.* FROM change_plans p JOIN changes c ON c.plan_id=p.plan_id WHERE c.change_id=?").bind::<Text,_>(id).get_result(c)?;
            store::authorize_kind(c,p.created_by,&p.resource_kind)?;
            nginx::check_baseline(c,&p)?;
            compose::check_baseline(c,&p)?;
            if p.expires_at<=now() {return Err(Error::conflict("plan expired before dispatch"));}
            Ok(())
        }).await;
        if let Err(error) = auth {
            self.advance(&j, "failed", &format!("not dispatched: {error}"), None)
                .await?;
            return Ok(true);
        }
        let request = Self::request(&j)?;
        let j = self
            .advance(
                &j,
                "running",
                "dispatching stable operation_id to runner",
                None,
            )
            .await?;
        match self.runner.apply(request.clone()).await {
            Ok(result) => {
                self.finish(j, &request, result, false).await?;
            }
            Err(error) => {
                let uncertain = matches!(error.code, ErrorCode::Transport | ErrorCode::Deadline);
                self.advance(
                    &j,
                    if uncertain { "unknown" } else { "failed" },
                    if uncertain {
                        "runner acknowledgement unavailable; inspect required"
                    } else {
                        "runner rejected before execution"
                    },
                    None,
                )
                .await?;
            }
        }
        Ok(true)
    }
    pub async fn reconcile(&self, actor: i32, id: String) -> Result<Job, Error> {
        let runtime = self.runtime.clone();
        let j = self
            .db(move |c| {
                store::authorize_job(c, actor, &id)?;
                store::recover_expired(c, &runtime)?;
                let j = store::job(c, &id)?;
                store::transition(
                    c,
                    &id,
                    &j.state,
                    "reconciling",
                    "inspecting original operation; never reapply",
                    None,
                )
            })
            .await?;
        let request = Self::request(&j)?;
        match self.runner.inspect(&j.operation_id).await {
            Ok(Some(result)) => self.finish(j, &request, result, true).await,
            Ok(None) | Err(_) => {
                self.advance(
                    &j,
                    "needs_attention",
                    "journal evidence unavailable; lease retained",
                    None,
                )
                .await
            }
        }
    }
    pub async fn recover_expired(&self) -> Result<(), Error> {
        let runtime = self.runtime.clone();
        self.db(move |c| store::recover_expired(c, &runtime)).await
    }
    pub async fn run_forever(self) {
        loop {
            if let Err(e) = self.recover_expired().await {
                log::error!("job recovery: {e}");
            }
            if let Err(e) = self.run_one().await {
                log::error!("job worker: {e}");
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
    }
}
