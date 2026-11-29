#![cfg(target_os = "linux")]
//! Real Actix authentication + SQLite + RunnerClient/Server + fsynced Journal.
//! Only the server-owned systemctl executable is a harmless, stateful fixture.
use actix_web::{http::StatusCode, test as http, web, App};
use diesel::{
    connection::SimpleConnection, r2d2::ConnectionManager, sql_query, sql_types::Text, RunQueryDsl,
    SqliteConnection,
};
use rust_panel::{
    api::{self, auth::generate_jwt},
    changes::{ApplyInput, Changes, Plan, PreviewInput},
    privileged::{
        journal::DEFAULT_JOURNAL_BYTES,
        policy::RunnerPolicy,
        protocol::{self, ErrorCode, HostOperations, OperationRequest},
        socket::{RunnerClient, RunnerServer},
        Action, SystemctlVerb,
    },
    repository::migrations,
    service::{db::DBPool, sessions},
};
use serde_json::{json, Value};
use std::{fs, os::unix::fs::PermissionsExt, sync::Once, time::Duration};
use tokio::{
    net::{UnixListener, UnixStream},
    sync::oneshot,
    task::JoinHandle,
};

struct Fixture {
    dir: tempfile::TempDir,
    pool: DBPool,
    admin: String,
    viewer: String,
    policy: RunnerPolicy,
}
impl Fixture {
    fn new(after_effect: &str) -> Self {
        static KEYS: Once = Once::new();
        KEYS.call_once(|| {
            std::env::set_var(
                "RP_SECRET_KEY",
                "changes-jobs-test-signing-key-at-least-32-bytes",
            );
            std::env::set_var(
                "RP_SESSION_KEY",
                "changes-jobs-session-key-at-least-64-bytes-and-independent-value-xx",
            );
            std::env::set_var(
                "RP_MASTER_KEY",
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            );
        });
        let dir = tempfile::tempdir().unwrap();
        // One connection makes holding a connection across host awaits observable.
        let pool = DBPool::builder()
            .max_size(1)
            .connection_timeout(Duration::from_millis(300))
            .build(ConnectionManager::<SqliteConnection>::new(
                dir.path().join("control.db").to_str().unwrap(),
            ))
            .unwrap();
        assert_eq!(migrations::migrate(&pool).unwrap(), migrations::EXPECTED_SCHEMA_VERSION);
        pool.get().unwrap().batch_execute("INSERT INTO rp_users (id,username,password,salt,authority,error_count,status,created_at,updated_at,password_algo,must_change_password,token_version) VALUES
            (1,'admin','hash','','admin',0,0,'2026-11-29 00:00:00','2026-11-29 00:00:00','argon2id',0,0),
            (2,'viewer','hash','','user',0,0,'2026-11-29 00:00:00','2026-11-29 00:00:00','argon2id',0,0);
            INSERT INTO user_roles VALUES(1,1),(2,3);").unwrap();
        let token = |id| {
            let session =
                sessions::create_session(&mut pool.get().unwrap(), id, 3600, None, None).unwrap();
            generate_jwt(id, &session.jti, 0, chrono::Utc::now().timestamp() + 3600).unwrap()
        };
        let admin = token(1);
        let viewer = token(2);
        fs::write(dir.path().join("state"), "inactive").unwrap();
        let exe = dir.path().join("systemctl-fixture");
        fs::write(&exe,format!(r#"#!/bin/sh
state='{root}/state'
effects='{root}/effects'
if [ "$1" = show ]; then
  active=$(/usr/bin/cat "$state")
  printf 'Id=demo.service\nLoadState=loaded\nActiveState=%s\nSubState=%s\nInvocationID=fixture\nStateChangeTimestampMonotonic=%s\nFragmentPath=/fixture/demo.service\nUnitFileState=enabled\nNeedDaemonReload=no\n' "$active" "$active" "$active"
  exit 0
fi
echo effect >> "$effects"
case "$1" in
 start|restart) echo active > "$state";;
 stop) echo inactive > "$state";;
 *) exit 99;;
esac
{after_effect}
"#,root=dir.path().display())).unwrap();
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o700)).unwrap();
        let policy = RunnerPolicy {
            nginx: None,
            compose: None,
            allowed_uids: [unsafe { libc::geteuid() }].into(),
            executables: ["start", "stop", "restart", "status"]
                .into_iter()
                .map(|a| (format!("systemctl.{a}"), exe.clone()))
                .collect(),
            resources: ["service:demo.service".into()].into(),
            known_units: ["demo.service".into()].into(),
        };
        Self {
            dir,
            pool,
            admin,
            viewer,
            policy,
        }
    }
    fn client(&self) -> RunnerClient {
        RunnerClient::new(self.dir.path().join("runner.sock"))
            .with_server_uid(unsafe { libc::geteuid() })
    }
    fn engine(&self) -> Changes {
        Changes::new(self.pool.clone(), self.client()).unwrap()
    }
    fn serve(&self) -> (oneshot::Sender<()>, JoinHandle<()>) {
        let server = RunnerServer::bind(
            &self.dir.path().join("runner.sock"),
            self.policy.clone(),
            &self.dir.path().join("journal"),
            DEFAULT_JOURNAL_BYTES,
            None,
        )
        .unwrap();
        let (tx, rx) = oneshot::channel();
        (
            tx,
            tokio::spawn(async move {
                server
                    .serve(async {
                        let _ = rx.await;
                    })
                    .await
                    .unwrap()
            }),
        )
    }
    fn effects(&self) -> usize {
        fs::read_to_string(self.dir.path().join("effects"))
            .unwrap_or_default()
            .lines()
            .count()
    }
    fn mutate(&self, sql: &str) {
        self.pool.get().unwrap().batch_execute(sql).unwrap()
    }
    async fn plan(&self, engine: &Changes) -> Plan {
        engine
            .preview(
                1,
                PreviewInput {
                    resource_id: "demo.service".into(),
                    action_kind: "restart".into(),
                },
            )
            .await
            .unwrap()
    }
    fn input(p: &Plan, key: &str) -> ApplyInput {
        ApplyInput {
            plan_id: p.plan_id.clone(),
            plan_hash: p.plan_hash.clone(),
            idempotency_key: key.into(),
        }
    }
    fn request(&self, id: &str) -> OperationRequest {
        #[derive(diesel::QueryableByName)]
        struct Row {
            #[diesel(sql_type=Text)]
            request_json: String,
        }
        let row: Row = sql_query("SELECT request_json FROM jobs WHERE job_id=?")
            .bind::<Text, _>(id)
            .get_result(&mut self.pool.get().unwrap())
            .unwrap();
        serde_json::from_str(&row.request_json).unwrap()
    }
}
macro_rules! app {
    ($f:expr,$e:expr) => {
        http::init_service(
            App::new()
                .app_data(web::Data::new($f.pool.clone()))
                .app_data(web::Data::new($e.clone()))
                .service(api::route::v1()),
        )
        .await
    };
}
macro_rules! call {
    ($app:expr,$token:expr,$method:expr,$path:expr,$body:expr) => {{
        let response = http::call_service(
            &$app,
            http::TestRequest::default()
                .method($method.parse().unwrap())
                .uri(&$path)
                .insert_header(("Authorization", format!("Bearer {}", $token)))
                .set_json($body)
                .to_request(),
        )
        .await;
        let status = response.status();
        let body: Value = http::read_body_json(response).await;
        (status, body)
    }};
}
fn states(job: &Value) -> Vec<&str> {
    job["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["state"].as_str().unwrap())
        .collect()
}
async fn stop(tx: oneshot::Sender<()>, task: JoinHandle<()>) {
    tx.send(()).unwrap();
    task.await.unwrap();
}

#[actix_web::test]
async fn preview_is_read_only_hash_expiry_and_unit_policy_are_enforced() {
    let f = Fixture::new("");
    let (tx, task) = f.serve();
    let e = f.engine();
    let app = app!(f, e);
    let (status, p) = call!(
        app,
        f.admin,
        "POST",
        "/api/v1/changes/preview",
        json!({"resource_id":"demo.service","action_kind":"restart"})
    );
    assert_eq!(status, StatusCode::OK);
    assert_eq!(f.effects(), 0);
    assert_eq!(
        fs::metadata(f.dir.path().join("journal/operations.log"))
            .unwrap()
            .len(),
        0
    );
    assert_eq!(p["rollback_kind"], "none");
    assert!(p["redacted_steps"].is_array());
    let (status, _) = call!(
        app,
        f.admin,
        "POST",
        "/api/v1/changes/apply",
        json!({"plan_id":p["plan_id"],"plan_hash":"tampered","idempotency_key":"tampered"})
    );
    assert_eq!(status, StatusCode::CONFLICT);
    let mut expired = f.plan(&e).await;
    expired.expires_at = 0;
    expired.plan_hash = expired.hash();
    sql_query("UPDATE change_plans SET expires_at=0,plan_hash=? WHERE plan_id=?")
        .bind::<Text, _>(&expired.plan_hash)
        .bind::<Text, _>(&expired.plan_id)
        .execute(&mut f.pool.get().unwrap())
        .unwrap();
    let (status, body) = call!(
        app,
        f.admin,
        "POST",
        "/api/v1/changes/apply",
        json!({"plan_id":expired.plan_id,"plan_hash":expired.plan_hash,"idempotency_key":"expired"})
    );
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["message"], "plan expired");
    for unit in ["other.service", "demo.service;touch-x", "../demo.service"] {
        let (status, _) = call!(
            app,
            f.admin,
            "POST",
            "/api/v1/changes/preview",
            json!({"resource_id":unit,"action_kind":"restart"})
        );
        assert!(status.is_client_error());
    }
    assert_eq!(f.effects(), 0);
    stop(tx, task).await;
}

#[actix_web::test]
async fn http_202_durable_state_chain_idempotency_and_worker_restart() {
    let f = Fixture::new("");
    let (tx, task) = f.serve();
    let e = f.engine();
    let app = app!(f, e);
    let p = f.plan(&e).await;
    let body = json!({"plan_id":p.plan_id,"plan_hash":p.plan_hash,"idempotency_key":"first"});
    let (status, j) = call!(app, f.admin, "POST", "/api/v1/changes/apply", body.clone());
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(j["state"], "queued");
    assert_eq!(f.effects(), 0);
    assert_ne!(j["operation_id"], j["job_id"]);
    assert_ne!(j["change_id"], j["job_id"]);
    let (_, reused) = call!(app, f.admin, "POST", "/api/v1/changes/apply", body.clone());
    assert_eq!(j["job_id"], reused["job_id"]);
    // A fresh engine reads the persisted queue; no in-memory task is needed.
    assert!(f.engine().run_one().await.unwrap());
    let id = j["job_id"].as_str().unwrap();
    let (status, job) = call!(app, f.admin, "GET", format!("/api/v1/jobs/{id}"), json!({}));
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        states(&job),
        ["queued", "claimed", "running", "verifying", "succeeded"]
    );
    assert_eq!(job["result"]["unit_state"]["active_state"], "active");
    let (status, change) = call!(
        app,
        f.admin,
        "GET",
        format!("/api/v1/changes/{}", j["change_id"].as_str().unwrap()),
        json!({})
    );
    assert_eq!(status, StatusCode::OK);
    assert_eq!(change["status"], "succeeded");
    let (_, reused) = call!(app, f.admin, "POST", "/api/v1/changes/apply", body);
    assert_eq!(reused["job_id"], j["job_id"]);
    let p2 = f.plan(&e).await;
    let (status, _) = call!(
        app,
        f.admin,
        "POST",
        "/api/v1/changes/apply",
        json!({"plan_id":p2.plan_id,"plan_hash":p2.plan_hash,"idempotency_key":"first"})
    );
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(f.effects(), 1);
    stop(tx, task).await;
}

// Drop the actual server's apply ack after it has fsynced the real result. All
// other frames, including observe/validate/inspect, traverse both real sockets.
async fn lost_ack_proxy(f: &Fixture, corrupt: bool) -> (RunnerClient, JoinHandle<Vec<String>>) {
    let path = f.dir.path().join("proxy.sock");
    let target = f.dir.path().join("runner.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let task = tokio::spawn(async move {
        let mut methods = Vec::new();
        loop {
            let (mut front, _) = listener.accept().await.unwrap();
            let mut back = UnixStream::connect(&target).await.unwrap();
            let hello: protocol::Hello =
                protocol::read_frame(&mut front, protocol::MAX_REQUEST_BYTES)
                    .await
                    .unwrap();
            protocol::write_frame(&mut back, &hello, protocol::MAX_REQUEST_BYTES)
                .await
                .unwrap();
            let hello: protocol::Response =
                protocol::read_frame(&mut back, protocol::MAX_RESPONSE_BYTES)
                    .await
                    .unwrap();
            protocol::write_frame(&mut front, &hello, protocol::MAX_RESPONSE_BYTES)
                .await
                .unwrap();
            let request: protocol::Request =
                protocol::read_frame(&mut front, protocol::MAX_REQUEST_BYTES)
                    .await
                    .unwrap();
            let method = match &request.command {
                protocol::Command::Apply(_) => "apply",
                protocol::Command::Inspect { .. } => "inspect",
                _ => "read",
            };
            methods.push(method.into());
            protocol::write_frame(&mut back, &request, protocol::MAX_REQUEST_BYTES)
                .await
                .unwrap();
            let response: protocol::Response =
                protocol::read_frame(&mut back, protocol::MAX_RESPONSE_BYTES)
                    .await
                    .unwrap();
            if method == "apply" && corrupt {
                protocol::write_frame(
                    &mut front,
                    &json!({"not":"a valid result"}),
                    protocol::MAX_RESPONSE_BYTES,
                )
                .await
                .unwrap();
            }
            if method != "apply" {
                protocol::write_frame(&mut front, &response, protocol::MAX_RESPONSE_BYTES)
                    .await
                    .unwrap();
            }
            if method == "inspect" {
                return methods;
            }
        }
    });
    (
        RunnerClient::new(path).with_server_uid(unsafe { libc::geteuid() }),
        task,
    )
}
#[actix_web::test]
async fn lost_ack_reconciles_using_only_inspect_after_runner_restart_one_effect() {
    let f = Fixture::new("");
    let (tx, task) = f.serve();
    let (client, proxy) = lost_ack_proxy(&f, false).await;
    let e = Changes::new(f.pool.clone(), client).unwrap();
    let app = app!(f, e);
    let p = f.plan(&e).await;
    let j = e.apply(1, Fixture::input(&p, "lost-ack")).await.unwrap();
    e.run_one().await.unwrap();
    assert_eq!(
        e.get_job(1, j.job_id.clone()).await.unwrap()["state"],
        "unknown"
    );
    assert_eq!(f.effects(), 1);
    stop(tx, task).await;
    let (tx, task) = f.serve();
    let (status, job) = call!(
        app,
        f.admin,
        "POST",
        format!("/api/v1/jobs/{}/reconcile", j.job_id),
        json!({})
    );
    assert_eq!(status, StatusCode::OK);
    assert_eq!(job["state"], "verified_success");
    let methods = proxy.await.unwrap();
    assert_eq!(methods.iter().filter(|s| *s == "apply").count(), 1);
    assert_eq!(methods.iter().filter(|s| *s == "inspect").count(), 1);
    assert_eq!(
        states(&e.get_job(1, j.job_id.clone()).await.unwrap()),
        [
            "queued",
            "claimed",
            "running",
            "unknown",
            "reconciling",
            "verified_success"
        ]
    );
    assert_eq!(f.effects(), 1);
    stop(tx, task).await;
}

#[actix_web::test]
async fn runner_unknown_needs_attention_keeps_expired_lease_and_never_reapplies() {
    let f = Fixture::new("/usr/bin/head -c 70000 /dev/zero");
    let (tx, task) = f.serve();
    let e = f.engine();
    let app = app!(f, e);
    let p = f.plan(&e).await;
    let j = e.apply(1, Fixture::input(&p, "unknown")).await.unwrap();
    e.run_one().await.unwrap();
    assert_eq!(
        e.get_job(1, j.job_id.clone()).await.unwrap()["state"],
        "unknown"
    );
    f.mutate("UPDATE resource_leases SET lease_expires_at=0");
    let (status, job) = call!(
        app,
        f.admin,
        "POST",
        format!("/api/v1/jobs/{}/reconcile", j.job_id),
        json!({})
    );
    assert_eq!(status, StatusCode::OK);
    assert_eq!(job["state"], "needs_attention");
    let next = OperationRequest::new(
        "new-operation".into(),
        j.lease_generation as u64 + 1,
        Action::Systemctl {
            verb: SystemctlVerb::Start,
            unit: Some("demo.service".into()),
        },
    );
    assert_eq!(
        f.client().apply(next).await.unwrap_err().code,
        ErrorCode::ResourceBlocked
    );
    assert_eq!(
        e.reconcile(1, j.job_id.clone()).await.unwrap().state,
        "needs_attention"
    );
    assert_eq!(f.effects(), 1);
    let observed = f.client().observe_unit("demo.service").await.unwrap();
    assert_eq!(observed.generation, j.lease_generation as u64);
    assert!(e
        .preview(
            1,
            PreviewInput {
                resource_id: "demo.service".into(),
                action_kind: "stop".into()
            }
        )
        .await
        .is_err());
    stop(tx, task).await;
}

#[actix_web::test]
async fn queued_cancel_has_no_effect_and_generation_never_rewinds() {
    let f = Fixture::new("");
    let (tx, task) = f.serve();
    let e = f.engine();
    let app = app!(f, e);
    let p = f.plan(&e).await;
    let j = e
        .apply(1, Fixture::input(&p, "cancel-queued"))
        .await
        .unwrap();
    let (status, cancelled) = call!(
        app,
        f.admin,
        "POST",
        format!("/api/v1/jobs/{}/cancel", j.job_id),
        json!({})
    );
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cancelled["state"], "cancelled");
    assert!(!e.run_one().await.unwrap());
    assert_eq!(
        states(&e.get_job(1, j.job_id).await.unwrap()),
        ["queued", "cancelled"]
    );
    assert_eq!(f.effects(), 0);
    let p = f.plan(&e).await;
    let j2 = e.apply(1, Fixture::input(&p, "next")).await.unwrap();
    assert!(j2.lease_generation > j.lease_generation);
    e.run_one().await.unwrap();
    stop(tx, task).await;
    // Fencing survives reconstructing the runner from its independent journal.
    let (tx, task) = f.serve();
    let stale = OperationRequest::new(
        "stale".into(),
        j.lease_generation as u64,
        Action::Systemctl {
            verb: SystemctlVerb::Restart,
            unit: Some("demo.service".into()),
        },
    );
    assert_eq!(
        f.client().apply(stale).await.unwrap_err().code,
        ErrorCode::StaleGeneration
    );
    assert_eq!(f.effects(), 1);
    stop(tx, task).await;
}

#[actix_web::test]
async fn running_cancel_waits_for_exit_and_db_remains_available() {
    let f = Fixture::new("");
    let exe = f.dir.path().join("systemctl-fixture");
    let gate = f.dir.path().join("release");
    let body = fs::read_to_string(&exe).unwrap()
        + &format!(
            "while [ ! -f '{}' ]; do /usr/bin/sleep 0.01; done\n",
            gate.display()
        );
    fs::write(&exe, body).unwrap();
    let (tx, task) = f.serve();
    let e = f.engine();
    let app = app!(f, e);
    let p = f.plan(&e).await;
    let j = e
        .apply(1, Fixture::input(&p, "running-cancel"))
        .await
        .unwrap();
    let worker = tokio::spawn({
        let e = e.clone();
        async move { e.run_one().await.unwrap() }
    });
    tokio::time::timeout(Duration::from_secs(3), async {
        while f.effects() == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let (status, cancel) = call!(
        app,
        f.admin,
        "POST",
        format!("/api/v1/jobs/{}/cancel", j.job_id),
        json!({})
    );
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(cancel["state"], "running");
    assert_eq!(cancel["cancel_requested"], 1);
    // Same pool has only one connection; this must finish while the host is blocked.
    f.mutate("CREATE TABLE control_write_during_host_wait(id INTEGER)");
    fs::write(gate, "release").unwrap();
    worker.await.unwrap();
    let job = e.get_job(1, j.job_id).await.unwrap();
    assert_eq!(job["state"], "succeeded");
    assert_eq!(job["cancel_requested"], 1);
    assert_eq!(f.effects(), 1);
    stop(tx, task).await;
}

#[actix_web::test]
async fn viewer_is_denied_on_all_six_routes_and_permissions_are_rechecked() {
    let f = Fixture::new("");
    let (tx, task) = f.serve();
    let e = f.engine();
    let app = app!(f, e);
    for (method, path, body) in [
        (
            "POST",
            "/api/v1/changes/preview",
            json!({"resource_id":"demo.service","action_kind":"restart"}),
        ),
        (
            "POST",
            "/api/v1/changes/apply",
            json!({"plan_id":"no-plan","plan_hash":"no-hash","idempotency_key":"key"}),
        ),
        ("GET", "/api/v1/changes/no-change", json!({})),
        ("GET", "/api/v1/jobs/no-job", json!({})),
        ("POST", "/api/v1/jobs/no-job/reconcile", json!({})),
        ("POST", "/api/v1/jobs/no-job/cancel", json!({})),
    ] {
        let (status, _) = call!(app, f.viewer, method, path, body);
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
    }
    let p = f.plan(&e).await;
    f.mutate("DELETE FROM user_roles WHERE user_id=1");
    assert_eq!(
        e.apply(1, Fixture::input(&p, "revoked"))
            .await
            .unwrap_err()
            .status,
        403
    );
    assert_eq!(f.effects(), 0);
    stop(tx, task).await;
}

#[actix_web::test]
async fn drift_is_rejected_at_apply_and_again_inside_runner_before_effect() {
    let f = Fixture::new("");
    let (tx, task) = f.serve();
    let e = f.engine();
    let p = f.plan(&e).await;
    fs::write(f.dir.path().join("state"), "active").unwrap();
    assert_eq!(
        e.apply(1, Fixture::input(&p, "drift-at-apply"))
            .await
            .unwrap_err()
            .status,
        409
    );
    let p = f.plan(&e).await;
    let j = e
        .apply(1, Fixture::input(&p, "drift-at-dispatch"))
        .await
        .unwrap();
    fs::write(f.dir.path().join("state"), "inactive").unwrap();
    e.run_one().await.unwrap();
    assert_eq!(e.get_job(1, j.job_id).await.unwrap()["state"], "failed");
    assert_eq!(f.effects(), 0);
    stop(tx, task).await;
}

#[actix_web::test]
async fn confirmed_failure_and_exit_zero_with_wrong_postcondition_are_not_success() {
    for body in ["exit 17", "echo inactive > \"$state\""] {
        let f = Fixture::new(body);
        let (tx, task) = f.serve();
        let e = f.engine();
        let p = f.plan(&e).await;
        let j = e.apply(1, Fixture::input(&p, "failure")).await.unwrap();
        e.run_one().await.unwrap();
        let job = e.get_job(1, j.job_id).await.unwrap();
        assert_eq!(job["state"], "failed");
        assert_eq!(f.effects(), 1);
        if body.contains("inactive") {
            assert!(states(&job).contains(&"verifying"));
        }
        stop(tx, task).await;
    }
}

#[actix_web::test]
async fn audit_intent_failure_rolls_back_job_and_leases_before_dispatch() {
    let f = Fixture::new("");
    let (tx, task) = f.serve();
    let e = f.engine();
    let p = f.plan(&e).await;
    f.mutate("CREATE TRIGGER reject_intent BEFORE INSERT ON audit_intents BEGIN SELECT RAISE(ABORT,'fault'); END");
    assert_eq!(
        e.apply(1, Fixture::input(&p, "intent-failure"))
            .await
            .unwrap_err()
            .status,
        503
    );
    assert!(!e.run_one().await.unwrap());
    assert_eq!(f.effects(), 0);
    f.mutate("DROP TRIGGER reject_intent");
    let j = e
        .apply(1, Fixture::input(&p, "intent-failure"))
        .await
        .unwrap();
    assert_eq!(j.lease_generation, 1);
    stop(tx, task).await;
}

#[actix_web::test]
async fn result_transaction_failure_recovers_from_journal_without_second_effect() {
    let f = Fixture::new("");
    let (tx, task) = f.serve();
    let e = f.engine();
    let p = f.plan(&e).await;
    let j = e
        .apply(1, Fixture::input(&p, "result-failure"))
        .await
        .unwrap();
    f.mutate("CREATE TRIGGER reject_result BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'fault'); END");
    assert!(e.run_one().await.is_err());
    assert_eq!(
        e.get_job(1, j.job_id.clone()).await.unwrap()["state"],
        "verifying"
    );
    assert_eq!(f.effects(), 1);
    f.mutate("DROP TRIGGER reject_result; UPDATE resource_leases SET lease_expires_at=0");
    // Process restart/expired lease: do not re-dispatch the accepted operation.
    let restarted = f.engine();
    restarted.recover_expired().await.unwrap();
    assert!(!restarted.run_one().await.unwrap());
    assert_eq!(
        restarted.get_job(1, j.job_id.clone()).await.unwrap()["state"],
        "unknown"
    );
    assert_eq!(
        restarted.reconcile(1, j.job_id).await.unwrap().state,
        "verified_success"
    );
    assert_eq!(f.effects(), 1);
    stop(tx, task).await;
}

#[actix_web::test]
async fn concurrent_submission_has_one_job_and_conflicting_plan_is_locked() {
    let f = Fixture::new("");
    let (tx, task) = f.serve();
    let e = f.engine();
    let p = f.plan(&e).await;
    let p2 = f.plan(&e).await;
    let (first, replay) = tokio::join!(
        e.apply(1, Fixture::input(&p, "race")),
        e.apply(1, Fixture::input(&p, "race"))
    );
    assert_eq!(first.unwrap().job_id, replay.unwrap().job_id);
    assert_eq!(
        e.apply(1, Fixture::input(&p2, "different"))
            .await
            .unwrap_err()
            .status,
        409
    );
    assert_eq!(f.effects(), 0);
    e.run_one().await.unwrap();
    assert_eq!(f.effects(), 1);
    stop(tx, task).await;
}

#[actix_web::test]
async fn expired_running_job_without_journal_evidence_requires_attention() {
    let f = Fixture::new("");
    let (tx, task) = f.serve();
    let e = f.engine();
    let p = f.plan(&e).await;
    let j = e
        .apply(1, Fixture::input(&p, "crash-before-send"))
        .await
        .unwrap();
    f.mutate("UPDATE jobs SET state='running'; UPDATE resource_leases SET lease_expires_at=0");
    e.recover_expired().await.unwrap();
    assert_eq!(
        e.reconcile(1, j.job_id.clone()).await.unwrap().state,
        "needs_attention"
    );
    assert!(!e.run_one().await.unwrap());
    assert_eq!(f.effects(), 0);
    // Even no journal record is not a reason to retry an in-flight request.
    let p2 = f.plan(&e).await;
    assert_eq!(
        e.apply(1, Fixture::input(&p2, "after-missing"))
            .await
            .unwrap_err()
            .status,
        409
    );
    stop(tx, task).await;
}

#[actix_web::test]
async fn background_worker_polls_durable_queue_without_http_waiting_for_host() {
    let f = Fixture::new("");
    let (tx, task) = f.serve();
    let e = f.engine();
    let p = f.plan(&e).await;
    let j = e.apply(1, Fixture::input(&p, "background")).await.unwrap();
    let worker = tokio::spawn(e.clone().run_forever());
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if e.get_job(1, j.job_id.clone()).await.unwrap()["state"] == "succeeded" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    worker.abort();
    let _ = worker.await;
    assert_eq!(f.effects(), 1);
    stop(tx, task).await;
}

#[actix_web::test]
async fn legacy_http_writes_obey_jobs_lock_and_new_jobs_follow_runner_high_watermark() {
    let f = Fixture::new("");
    let (tx, task) = f.serve();
    let e = f.engine();
    let app = app!(f, e);
    let p = f.plan(&e).await;
    let j = e.apply(1, Fixture::input(&p, "lock-legacy")).await.unwrap();
    // These variables are used only by the legacy adapter in this test binary;
    // all other tests inject a concrete RunnerClient and never read them.
    std::env::set_var("RP_RUNNER_SOCKET", f.dir.path().join("runner.sock"));
    std::env::set_var("RP_RUNNER_UID", unsafe { libc::geteuid() }.to_string());
    std::env::set_var("RP_RUNNER_GENERATION", "7");
    let (status, body) = call!(
        app,
        f.admin,
        "POST",
        "/api/v1/service/demo.service/start",
        json!({})
    );
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["runner_code"], "resource_blocked");
    assert_eq!(f.effects(), 0);
    e.cancel(1, j.job_id).await.unwrap();
    let (status, _) = call!(
        app,
        f.admin,
        "POST",
        "/api/v1/service/demo.service/start",
        json!({})
    );
    assert_eq!(status, StatusCode::OK);
    assert_eq!(f.effects(), 1);
    std::env::remove_var("RP_RUNNER_SOCKET");
    std::env::remove_var("RP_RUNNER_UID");
    std::env::remove_var("RP_RUNNER_GENERATION");
    let p = f.plan(&e).await;
    let j = e
        .apply(1, Fixture::input(&p, "after-legacy"))
        .await
        .unwrap();
    assert!(j.lease_generation > 7);
    assert_eq!(f.request(&j.job_id).generation, j.lease_generation as u64);
    e.run_one().await.unwrap();
    assert_eq!(f.effects(), 2);
    stop(tx, task).await;
}

#[actix_web::test]
async fn postcondition_probe_failure_is_unknown_and_recovery_cannot_invent_success() {
    let f = Fixture::new("echo broken > \"$state\"");
    let (tx, task) = f.serve();
    let e = f.engine();
    // Replace the observer with an explicit read failure only after the action.
    let exe = f.dir.path().join("systemctl-fixture");
    let text = fs::read_to_string(&exe).unwrap();
    fs::write(
        &exe,
        text.replace(
            "active=$(/usr/bin/cat \"$state\")",
            "active=$(/usr/bin/cat \"$state\")\n  [ \"$active\" != broken ] || exit 9",
        ),
    )
    .unwrap();
    let p = f.plan(&e).await;
    let j = e
        .apply(1, Fixture::input(&p, "probe-failure"))
        .await
        .unwrap();
    e.run_one().await.unwrap();
    assert_eq!(
        e.get_job(1, j.job_id.clone()).await.unwrap()["state"],
        "unknown"
    );
    assert_eq!(
        e.reconcile(1, j.job_id).await.unwrap().state,
        "needs_attention"
    );
    assert_eq!(f.effects(), 1);
    stop(tx, task).await;
}

#[actix_web::test]
async fn malformed_ack_after_accept_is_unknown_not_a_confirmed_rejection() {
    let f = Fixture::new("");
    let (tx, task) = f.serve();
    let (client, proxy) = lost_ack_proxy(&f, true).await;
    let e = Changes::new(f.pool.clone(), client).unwrap();
    let p = f.plan(&e).await;
    let j = e
        .apply(1, Fixture::input(&p, "malformed-ack"))
        .await
        .unwrap();
    e.run_one().await.unwrap();
    assert_eq!(
        e.get_job(1, j.job_id.clone()).await.unwrap()["state"],
        "unknown"
    );
    assert_eq!(
        e.reconcile(1, j.job_id).await.unwrap().state,
        "verified_success"
    );
    let methods = proxy.await.unwrap();
    assert_eq!(methods.iter().filter(|s| *s == "apply").count(), 1);
    assert_eq!(f.effects(), 1);
    stop(tx, task).await;
}

#[actix_web::test]
async fn retention_keeps_job_audit_evidence_needed_for_later_recovery() {
    let f = Fixture::new("");
    let (tx, task) = f.serve();
    let e = f.engine();
    let p = f.plan(&e).await;
    let j = e.apply(1, Fixture::input(&p, "retained")).await.unwrap();
    e.run_one().await.unwrap();
    f.mutate("UPDATE audit_intents SET created_at='2000-01-01 00:00:00.000'; UPDATE audit_events SET created_at='2000-01-01 00:00:00.000'; UPDATE audit_outbox SET created_at='2000-01-01 00:00:00.000'");
    assert_eq!(rust_panel::audit::purge_audit(&f.pool, 90).unwrap(), 0);
    assert_eq!(
        rust_panel::audit::list_pending_outbox(&f.pool, 10)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(e.get_job(1, j.job_id).await.unwrap()["state"], "succeeded");
    stop(tx, task).await;
}
