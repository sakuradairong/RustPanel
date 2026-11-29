#![cfg(target_os = "linux")]
//! Real HTTP authorization, SQLite, Unix socket, journal, filesystem and HTTP probe.
//! The only substitute is the root-policy-selected nginx executable.
use actix_web::{http::StatusCode, test as http, web, App};
use diesel::{connection::SimpleConnection, r2d2::ConnectionManager, SqliteConnection};
use rust_panel::privileged::protocol::{self, ErrorCode, HostOperations, OperationRequest};
use rust_panel::privileged::Action;
use rust_panel::{
    api::{self, auth::generate_jwt},
    changes::Changes,
    privileged::{
        journal::DEFAULT_JOURNAL_BYTES,
        policy::RunnerPolicy,
        socket::{RunnerClient, RunnerServer},
    },
    repository::migrations,
    service::{db::DBPool, sessions},
};
use serde_json::{json, Value};
use std::{fs, os::unix::fs::PermissionsExt, sync::Once, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UnixListener, UnixStream},
    sync::oneshot,
    task::JoinHandle,
};

struct Fixture {
    dir: tempfile::TempDir,
    pool: DBPool,
    admin: String,
    viewer: String,
    policy: RunnerPolicy,
    port: u16,
    probe: JoinHandle<()>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.probe.abort();
    }
}
impl Fixture {
    async fn new() -> Self {
        static KEYS: Once = Once::new();
        KEYS.call_once(|| {
            std::env::set_var("RP_SECRET_KEY", "nginx-tests-signing-key-at-least-32-bytes");
            std::env::set_var(
                "RP_SESSION_KEY",
                "nginx-session-key-at-least-64-bytes-and-independent-value-xxxxxxxx",
            );
        });
        let dir = tempfile::tempdir().unwrap();
        let pool = DBPool::builder()
            .max_size(1)
            .connection_timeout(Duration::from_millis(500))
            .build(ConnectionManager::<SqliteConnection>::new(
                dir.path().join("control.db").to_str().unwrap(),
            ))
            .unwrap();
        migrations::migrate(&pool).unwrap();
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
        fs::create_dir(dir.path().join("sites")).unwrap();
        fs::create_dir(dir.path().join("www")).unwrap();
        fs::write(
            dir.path().join("sites/demo.conf"),
            b"# original configuration\nserver { listen 8080; server_name old.example; }\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("nginx.conf"),
            format!(
                "events {{}}\nhttp {{\ninclude {}/*.conf;\n}}\n",
                dir.path().join("sites").display()
            ),
        )
        .unwrap();
        let exe = dir.path().join("nginx-fixture");
        fs::write(&exe, format!(r#"#!/usr/bin/python3
import pathlib, sys, re
root = pathlib.Path({root:?})
def log(s):
    with (root / 'effects').open('a') as f: f.write(s+'\n')
if '-t' in sys.argv:
    log('validate')
    candidate = pathlib.Path(sys.argv[sys.argv.index('-c')+1]).read_text()
    assert '.candidate' in candidate
    assert not (root/'sites/demo.conf').exists() or 'original configuration' in (root/'sites/demo.conf').read_text() or (root/'allow_update').exists()
    sys.exit(1 if (root/'fail_validate').exists() else 0)
if '-s' in sys.argv:
    log('reload')
    current = (root/'sites/demo.conf').read_text() if (root/'sites/demo.conf').exists() else ''
    if (root/'fail_reload').exists() and 'original configuration' not in current: sys.exit(2)
    if (root/'fail_restore').exists() and 'original configuration' in current: sys.exit(3)
    (root/'active').write_text(current)
    sys.exit(0)
sys.exit(99)
"#, root=dir.path().to_str().unwrap())).unwrap();
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o700)).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let root = dir.path().to_path_buf();
        let probe = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = [0; 4096];
                let n = stream.read(&mut request).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&request[..n]);
                let health = request.starts_with("GET /.__rustpanel_health ");
                let content = fs::read_to_string(root.join("active")).unwrap_or_default();
                let marker = content
                    .lines()
                    .find_map(|l| {
                        l.trim()
                            .strip_prefix("return 200 \"")
                            .and_then(|s| s.strip_suffix("\";"))
                    })
                    .unwrap_or("");
                let failed = if health {
                    root.join("fail_probe").exists()
                        && fs::read_to_string(root.join("fail_probe")).unwrap_or_default() != marker
                } else {
                    root.join("fail_restore_probe").exists()
                };
                let body = if health { marker } else { "old site healthy" };
                let status = if failed { 503 } else { 200 };
                let response=format!("HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len());
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });
        let policy: RunnerPolicy=serde_json::from_value(json!({
            "allowed_uids":[unsafe {libc::geteuid()}], "executables":{"nginx.publish":exe},
            "resources":["nginx:demo"],"known_units":[],
            "nginx":{"sites_dir":dir.path().join("sites"),"main_config":dir.path().join("nginx.conf"),
                "roots":[dir.path().join("www")],"listen_ports":[port],
                "recovery_probes":{"demo":{"port":port,"host":"old.example","path":"/","status":200}}}
        })).unwrap();
        Self {
            dir,
            pool,
            admin,
            viewer,
            policy,
            port,
            probe,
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
    fn spec(&self) -> Value {
        json!({"server_name":"example.com","listen":self.port,"root":self.dir.path().join("www"),"enabled":true})
    }
    fn config(&self) -> Vec<u8> {
        fs::read(self.dir.path().join("sites/demo.conf")).unwrap()
    }
    fn effects(&self) -> String {
        fs::read_to_string(self.dir.path().join("effects")).unwrap_or_default()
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
macro_rules! call { ($app:expr,$token:expr,$method:expr,$path:expr,$body:expr)=> {{
    let response=http::call_service(&$app,http::TestRequest::default().method($method.parse().unwrap()).uri(&$path).insert_header(("Authorization",format!("Bearer {}",$token))).set_json($body).to_request()).await;
    let status=response.status(); let bytes=http::read_body(response).await;
    let value:Value=serde_json::from_slice(&bytes).unwrap_or_else(|_|json!({"raw":String::from_utf8_lossy(&bytes)}));
    (status,value)
}}; }
async fn stop(tx: oneshot::Sender<()>, task: JoinHandle<()>) {
    tx.send(()).unwrap();
    task.await.unwrap();
}

#[actix_web::test]
async fn discover_is_a_read_only_authenticated_runner_route() {
    let f = Fixture::new().await;
    let (tx, task) = f.serve();
    let e = f.engine();
    let app = app!(f, e);
    let old = f.config();
    let (status, _) = call!(
        app,
        f.viewer,
        "GET",
        "/api/v1/webserver/managed/demo/discover",
        json!({})
    );
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, found) = call!(
        app,
        f.admin,
        "GET",
        "/api/v1/webserver/managed/demo/discover",
        json!({})
    );
    assert_eq!(status, StatusCode::OK, "{found}");
    assert_eq!(found["owner"], "observed");
    assert_eq!(f.config(), old);
    assert_eq!(f.effects(), "");
    assert_eq!(
        fs::metadata(f.dir.path().join("journal/operations.log"))
            .unwrap()
            .len(),
        0
    );
    stop(tx, task).await;
}

#[actix_web::test]
async fn adopted_site_preview_apply_validate_publish_reload_probe_commit() {
    let f = Fixture::new().await;
    let (tx, task) = f.serve();
    let e = f.engine();
    let app = app!(f, e);
    let (_, found) = call!(
        app,
        f.admin,
        "GET",
        "/api/v1/webserver/managed/demo/discover",
        json!({})
    );
    let (status, resource) = call!(
        app,
        f.admin,
        "POST",
        "/api/v1/webserver/managed/demo/adopt",
        json!({"observed_hash":found["observed_hash"]})
    );
    assert_eq!(status, StatusCode::OK, "{resource}");
    assert_eq!(resource["owner"], "managed");
    let old = f.config();
    let (status, plan) = call!(
        app,
        f.admin,
        "POST",
        "/api/v1/changes/preview",
        json!({"resource_id":"demo","action_kind":"nginx_publish","spec":f.spec()})
    );
    assert_eq!(status, StatusCode::OK, "{plan}");
    assert_eq!(f.config(), old);
    assert_eq!(f.effects(), "");
    assert_eq!(
        fs::metadata(f.dir.path().join("journal/operations.log"))
            .unwrap()
            .len(),
        0
    );
    let (status, job) = call!(
        app,
        f.admin,
        "POST",
        "/api/v1/changes/apply",
        json!({"plan_id":plan["plan_id"],"plan_hash":plan["plan_hash"],"idempotency_key":"publish"})
    );
    assert_eq!(status, StatusCode::ACCEPTED, "{job}");
    assert_eq!(f.config(), old);
    e.run_one().await.unwrap();
    let (status, result) = call!(
        app,
        f.admin,
        "GET",
        format!("/api/v1/jobs/{}", job["job_id"].as_str().unwrap()),
        json!({})
    );
    assert_eq!(status, StatusCode::OK);
    assert_eq!(result["state"], "succeeded", "{result}");
    assert_ne!(f.config(), old);
    assert_eq!(f.effects(), "validate\nreload\n");
    let (_, resource) = call!(
        app,
        f.admin,
        "GET",
        "/api/v1/webserver/managed/demo/discover",
        json!({})
    );
    assert_eq!(resource["revision"], 2);
    assert_eq!(resource["drift"], false);
    stop(tx, task).await;
}

macro_rules! adopt {($app:expr,$f:expr)=>{{
    let (status,found)=call!($app,$f.admin,"GET","/api/v1/webserver/managed/demo/discover",json!({}));
    assert_eq!(status,StatusCode::OK,"{found}");
    let (status,resource)=call!($app,$f.admin,"POST","/api/v1/webserver/managed/demo/adopt",json!({"observed_hash":found["observed_hash"]}));
    assert_eq!(status,StatusCode::OK,"{resource}");resource
}};}
macro_rules! plan {($app:expr,$f:expr)=>{{
    let (status,p)=call!($app,$f.admin,"POST","/api/v1/changes/preview",json!({"resource_id":"demo","action_kind":"nginx_publish","spec":$f.spec()}));
    assert_eq!(status,StatusCode::OK,"{p}");p
}};}
macro_rules! apply {($app:expr,$f:expr,$p:expr,$key:expr)=>{{
    let (status,j)=call!($app,$f.admin,"POST","/api/v1/changes/apply",json!({"plan_id":$p["plan_id"],"plan_hash":$p["plan_hash"],"idempotency_key":$key}));
    assert_eq!(status,StatusCode::ACCEPTED,"{j}");j
}};}

#[actix_web::test]
async fn candidate_validation_failure_never_publishes_or_reloads() {
    let f = Fixture::new().await;
    let (tx, task) = f.serve();
    let e = f.engine();
    let app = app!(f, e);
    adopt!(app, f);
    let p = plan!(app, f);
    let old = f.config();
    fs::write(f.dir.path().join("fail_validate"), "").unwrap();
    let j = apply!(app, f, p, "invalid");
    e.run_one().await.unwrap();
    let job = e
        .get_job(1, j["job_id"].as_str().unwrap().into())
        .await
        .unwrap();
    assert_eq!(job["state"], "failed", "{job}");
    assert_eq!(f.config(), old);
    assert_eq!(f.effects(), "validate\n");
    assert_eq!(fs::read_dir(f.dir.path().join("sites")).unwrap().count(), 1);
    stop(tx, task).await;
}

#[actix_web::test]
async fn reload_and_probe_failures_compensate_and_do_not_claim_success() {
    for fault in ["fail_reload", "fail_probe"] {
        let f = Fixture::new().await;
        let (tx, task) = f.serve();
        let e = f.engine();
        let app = app!(f, e);
        adopt!(app, f);
        let p = plan!(app, f);
        let old = f.config();
        fs::write(f.dir.path().join(fault), "").unwrap();
        let j = apply!(app, f, p, fault);
        e.run_one().await.unwrap();
        let job = e
            .get_job(1, j["job_id"].as_str().unwrap().into())
            .await
            .unwrap();
        assert_eq!(job["state"], "compensated", "{fault}: {job}");
        assert_eq!(f.config(), old);
        assert_eq!(f.effects(), "validate\nreload\nreload\n");
        assert!(job["detail"]
            .as_str()
            .unwrap()
            .contains("NOT automatically rolled back"));
        let (_, found) = call!(
            app,
            f.admin,
            "GET",
            "/api/v1/webserver/managed/demo/discover",
            json!({})
        );
        assert_eq!(found["revision"], 1);
        assert_eq!(found["drift"], false);
        // Completion releases the lease, but does not advance the resource version.
        let p2 = plan!(app, f);
        let j2 = apply!(app, f, p2, "after-compensation");
        e.cancel(1, j2["job_id"].as_str().unwrap().into())
            .await
            .unwrap();
        stop(tx, task).await;
    }
}

#[actix_web::test]
async fn failed_rollback_reload_or_probe_keeps_needs_attention_and_blocks_new_writes() {
    for fault in ["fail_restore", "fail_restore_probe"] {
        let f = Fixture::new().await;
        let (tx, task) = f.serve();
        let e = f.engine();
        let app = app!(f, e);
        adopt!(app, f);
        let p = plan!(app, f);
        fs::write(f.dir.path().join("fail_reload"), "").unwrap();
        fs::write(f.dir.path().join(fault), "").unwrap();
        let j = apply!(app, f, p, fault);
        e.run_one().await.unwrap();
        let job = e
            .get_job(1, j["job_id"].as_str().unwrap().into())
            .await
            .unwrap();
        assert_eq!(job["state"], "needs_attention", "{job}");
        let (status, _) = call!(
            app,
            f.admin,
            "POST",
            "/api/v1/changes/preview",
            json!({"resource_id":"demo","action_kind":"nginx_publish","spec":f.spec()})
        );
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(
            e.reconcile(1, j["job_id"].as_str().unwrap().into())
                .await
                .unwrap()
                .state,
            "needs_attention"
        );
        assert_eq!(f.effects(), "validate\nreload\nreload\n");
        stop(tx, task).await;
    }
}

#[actix_web::test]
async fn external_drift_is_preserved_until_explicit_adopt_and_invalidates_old_plans() {
    let f = Fixture::new().await;
    let (tx, task) = f.serve();
    let e = f.engine();
    let app = app!(f, e);
    adopt!(app, f);
    let p = plan!(app, f);
    let external = b"# original configuration externally changed\nserver { listen 8081; }\n";
    fs::write(f.dir.path().join("sites/demo.conf"), external).unwrap();
    let (status, body) = call!(
        app,
        f.admin,
        "POST",
        "/api/v1/changes/apply",
        json!({"plan_id":p["plan_id"],"plan_hash":p["plan_hash"],"idempotency_key":"drift"})
    );
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body["message"].as_str().unwrap().contains("drift"));
    let (status, _) = call!(
        app,
        f.admin,
        "POST",
        "/api/v1/changes/preview",
        json!({"resource_id":"demo","action_kind":"nginx_publish","spec":f.spec()})
    );
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(f.config(), external);
    assert_eq!(f.effects(), "");
    let (_, observed) = call!(
        app,
        f.admin,
        "GET",
        "/api/v1/webserver/managed/demo/discover",
        json!({})
    );
    assert_eq!(observed["drift"], true);
    adopt!(app, f);
    let (status, _) = call!(
        app,
        f.admin,
        "POST",
        "/api/v1/changes/apply",
        json!({"plan_id":p["plan_id"],"plan_hash":p["plan_hash"],"idempotency_key":"stale"})
    );
    assert_eq!(status, StatusCode::CONFLICT);
    let p = plan!(app, f);
    let j = apply!(app, f, p, "adopted-update");
    e.run_one().await.unwrap();
    assert_eq!(
        e.get_job(1, j["job_id"].as_str().unwrap().into())
            .await
            .unwrap()["state"],
        "succeeded"
    );
    stop(tx, task).await;
}

#[actix_web::test]
async fn drift_after_enqueue_is_rejected_by_runner_before_journal_accept() {
    let f = Fixture::new().await;
    let (tx, task) = f.serve();
    let e = f.engine();
    let app = app!(f, e);
    adopt!(app, f);
    let p = plan!(app, f);
    let j = apply!(app, f, p, "queued-drift");
    let external = b"# another controller owns this now\n";
    fs::write(f.dir.path().join("sites/demo.conf"), external).unwrap();
    e.run_one().await.unwrap();
    assert_eq!(
        e.get_job(1, j["job_id"].as_str().unwrap().into())
            .await
            .unwrap()["state"],
        "failed"
    );
    assert_eq!(f.config(), external);
    assert_eq!(f.effects(), "");
    assert_eq!(
        fs::metadata(f.dir.path().join("journal/operations.log"))
            .unwrap()
            .len(),
        0
    );
    stop(tx, task).await;
}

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
async fn lost_or_malformed_ack_recovers_after_restart_by_inspect_without_second_reload() {
    for corrupt in [false, true] {
        let f = Fixture::new().await;
        let (tx, task) = f.serve();
        let (client, proxy) = lost_ack_proxy(&f, corrupt).await;
        let e = Changes::new(f.pool.clone(), client).unwrap();
        let app = app!(f, e);
        adopt!(app, f);
        let p = plan!(app, f);
        let j = apply!(app, f, p, "lost-ack");
        e.run_one().await.unwrap();
        let id = j["job_id"].as_str().unwrap().to_owned();
        assert_eq!(e.get_job(1, id.clone()).await.unwrap()["state"], "unknown");
        assert_eq!(f.effects(), "validate\nreload\n");
        stop(tx, task).await;
        let (tx, task) = f.serve();
        let before = fs::metadata(f.dir.path().join("journal/operations.log"))
            .unwrap()
            .len();
        let (status, recovered) = call!(
            app,
            f.admin,
            "POST",
            format!("/api/v1/jobs/{id}/reconcile"),
            json!({})
        );
        assert_eq!(status, StatusCode::OK);
        assert_eq!(recovered["state"], "verified_success", "{recovered}");
        let methods = proxy.await.unwrap();
        assert_eq!(methods.iter().filter(|s| *s == "apply").count(), 1);
        assert_eq!(methods.last().unwrap(), "inspect");
        assert_eq!(
            fs::metadata(f.dir.path().join("journal/operations.log"))
                .unwrap()
                .len(),
            before
        );
        assert_eq!(f.effects(), "validate\nreload\n");
        stop(tx, task).await;
    }
}

#[actix_web::test]
async fn runner_unknown_is_never_reapplied_or_declared_compensated() {
    let f = Fixture::new().await;
    let exe = f.dir.path().join("nginx-fixture");
    let script = fs::read_to_string(&exe).unwrap().replace(
        "(root/'active').write_text(current)",
        "(root/'active').write_text(current)\n    print('x'*9000)",
    );
    fs::write(exe, script).unwrap();
    let (tx, task) = f.serve();
    let e = f.engine();
    let app = app!(f, e);
    adopt!(app, f);
    let p = plan!(app, f);
    let j = apply!(app, f, p, "unknown");
    e.run_one().await.unwrap();
    let id = j["job_id"].as_str().unwrap().to_owned();
    assert_eq!(e.get_job(1, id.clone()).await.unwrap()["state"], "unknown");
    assert_eq!(
        e.reconcile(1, id.clone()).await.unwrap().state,
        "needs_attention"
    );
    assert_eq!(f.effects(), "validate\nreload\n");
    let (status, _) = call!(
        app,
        f.admin,
        "POST",
        "/api/v1/webserver/managed/demo/adopt",
        json!({"observed_hash":"x"})
    );
    assert_eq!(status, StatusCode::CONFLICT);
    stop(tx, task).await;
}

#[actix_web::test]
async fn forbidden_fields_injection_paths_and_runner_policy_are_rejected() {
    let f = Fixture::new().await;
    let (tx, task) = f.serve();
    let e = f.engine();
    let app = app!(f, e);
    adopt!(app, f);
    let old = f.config();
    for (field, value) in [
        ("extra_config", json!("include /etc/passwd;")),
        ("server_name", json!("example.com; include /tmp/evil")),
        ("server_name", json!("example.com\nroot /etc;")),
        ("server_name", json!("-bad.example")),
        ("listen", json!(0)),
        ("root", json!("/srv/../etc")),
        ("root", json!("/srv/www;include")),
        ("root", json!("/etc")),
        ("root", json!("/srv/www\u{7f}")),
        ("proxy_pass", json!("http://127.0.0.1:8080;include")),
        ("proxy_pass", json!("http://user:pass@localhost/")),
        ("proxy_pass", json!("http://127.0.0.1/$variable")),
        ("proxy_pass", json!("http://127.0.0.1/../etc")),
    ] {
        let mut spec = f.spec();
        if field == "proxy_pass" {
            spec.as_object_mut().unwrap().remove("root");
        }
        spec[field] = value;
        let (status, body) = call!(
            app,
            f.admin,
            "POST",
            "/api/v1/changes/preview",
            json!({"resource_id":"demo","action_kind":"nginx_publish","spec":spec})
        );
        assert!(
            matches!(status, StatusCode::BAD_REQUEST | StatusCode::FORBIDDEN),
            "{field}: {status} {body}"
        );
    }
    let observed = f.client().observe_nginx("demo").await.unwrap();
    for mutation in ["injection", "port", "root", "site"] {
        let mut spec: rust_panel::models::webserver::nginx::NginxSpec =
            serde_json::from_value(f.spec()).unwrap();
        match mutation {
            "injection" => spec.server_name = "evil\ninclude /etc/passwd;".into(),
            "port" => spec.listen = 1,
            "root" => spec.root = Some("/etc".into()),
            _ => (),
        }
        let mut request = OperationRequest::new(
            format!("denied-{mutation}"),
            1,
            Action::NginxPublish {
                site: if mutation == "site" {
                    "../escape".into()
                } else {
                    "demo".into()
                },
                spec,
            },
        );
        request.expected_revision = Some(observed.observed_hash.clone());
        request.request_hash = request.compute_hash();
        assert_eq!(
            f.client().apply(request).await.unwrap_err().code,
            ErrorCode::PolicyDenied
        );
    }
    assert_eq!(f.config(), old);
    assert_eq!(f.effects(), "");
    stop(tx, task).await;
}

#[actix_web::test]
async fn symlink_targets_ancestors_roots_and_executables_are_never_followed() {
    use std::os::unix::fs::symlink;
    for target in [
        "sites/demo.conf",
        "sites",
        "www",
        "nginx.conf",
        "nginx-fixture",
    ] {
        let f = Fixture::new().await;
        let (tx, task) = f.serve();
        let e = f.engine();
        let app = app!(f, e);
        adopt!(app, f);
        let path = f.dir.path().join(target);
        let original = f.dir.path().join("saved-object");
        fs::rename(&path, &original).unwrap();
        symlink(&original, &path).unwrap();
        let (status, body) = call!(
            app,
            f.admin,
            "POST",
            "/api/v1/changes/preview",
            json!({"resource_id":"demo","action_kind":"nginx_publish","spec":f.spec()})
        );
        assert_eq!(status, StatusCode::FORBIDDEN, "{target}: {body}");
        assert_eq!(f.effects(), "");
        stop(tx, task).await;
    }
}

#[actix_web::test]
async fn viewer_is_forbidden_everywhere_and_site_permission_is_independent_of_service_permission() {
    let f = Fixture::new().await;
    let (tx, task) = f.serve();
    let e = f.engine();
    let app = app!(f, e);
    adopt!(app, f);
    let p = plan!(app, f);
    let j = apply!(app, f, p, "rbac");
    for (method, path, body) in [
        (
            "GET",
            "/api/v1/webserver/managed/demo/discover".into(),
            json!({}),
        ),
        (
            "POST",
            "/api/v1/webserver/managed/demo/adopt".into(),
            json!({"observed_hash":p["expected_revision"]}),
        ),
        (
            "POST",
            "/api/v1/changes/preview".into(),
            json!({"resource_id":"demo","action_kind":"nginx_publish","spec":f.spec()}),
        ),
        (
            "POST",
            "/api/v1/changes/apply".into(),
            json!({"plan_id":p["plan_id"],"plan_hash":p["plan_hash"],"idempotency_key":"rbac"}),
        ),
        (
            "GET",
            format!("/api/v1/changes/{}", j["change_id"].as_str().unwrap()),
            json!({}),
        ),
        (
            "GET",
            format!("/api/v1/jobs/{}", j["job_id"].as_str().unwrap()),
            json!({}),
        ),
        (
            "POST",
            format!("/api/v1/jobs/{}/reconcile", j["job_id"].as_str().unwrap()),
            json!({}),
        ),
        (
            "POST",
            format!("/api/v1/jobs/{}/cancel", j["job_id"].as_str().unwrap()),
            json!({}),
        ),
    ] {
        let (status, _) = call!(app, f.viewer, method, path, body);
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    // Restrict this account's role to site:write; systemd permission must not be necessary.
    f.pool.get().unwrap().batch_execute("DELETE FROM role_permissions WHERE role_id=1 AND permission_id NOT IN (SELECT id FROM permissions WHERE code='site:write')").unwrap();
    assert_eq!(
        e.cancel(1, j["job_id"].as_str().unwrap().into())
            .await
            .unwrap()
            .state,
        "cancelled"
    );
    let p = plan!(app, f);
    let j = apply!(app, f, p, "site-only");
    // Revocation is also checked by the durable worker before dispatch.
    f.pool
        .get()
        .unwrap()
        .batch_execute("DELETE FROM user_roles WHERE user_id=1")
        .unwrap();
    e.run_one().await.unwrap();
    assert_eq!(f.effects(), "");
    assert_eq!(
        e.get_job(1, j["job_id"].as_str().unwrap().into())
            .await
            .unwrap_err()
            .status,
        403
    );
    stop(tx, task).await;
}

#[actix_web::test]
async fn idempotency_fencing_and_queued_cancellation_preserve_single_execution() {
    let f = Fixture::new().await;
    let (tx, task) = f.serve();
    let e = f.engine();
    let app = app!(f, e);
    adopt!(app, f);
    let p = plan!(app, f);
    let cancelled = apply!(app, f, p, "cancel");
    e.cancel(1, cancelled["job_id"].as_str().unwrap().into())
        .await
        .unwrap();
    assert!(!e.run_one().await.unwrap());
    assert_eq!(f.effects(), "");
    let p = plan!(app, f);
    let j = apply!(app, f, p, "once");
    let duplicate = apply!(app, f, p, "once");
    assert_eq!(duplicate["job_id"], j["job_id"]);
    e.run_one().await.unwrap();
    let duplicate = apply!(app, f, p, "once");
    assert_eq!(duplicate["job_id"], j["job_id"]);
    let (status, _) = call!(
        app,
        f.admin,
        "POST",
        "/api/v1/changes/apply",
        json!({"plan_id":p["plan_id"],"plan_hash":"different","idempotency_key":"once"})
    );
    assert_eq!(status, StatusCode::CONFLICT);
    stop(tx, task).await;
    let (tx, task) = f.serve();
    let spec = serde_json::from_value(f.spec()).unwrap();
    let mut stale = OperationRequest::new(
        "stale".into(),
        1,
        Action::NginxPublish {
            site: "demo".into(),
            spec,
        },
    );
    stale.expected_revision = Some(p["expected_revision"].as_str().unwrap().into());
    stale.request_hash = stale.compute_hash();
    assert_eq!(
        f.client().apply(stale).await.unwrap_err().code,
        ErrorCode::StaleGeneration
    );
    assert_eq!(f.effects(), "validate\nreload\n");
    stop(tx, task).await;
}

#[actix_web::test]
async fn rollback_of_a_managed_version_verifies_the_old_fingerprint_not_generic_health() {
    let f = Fixture::new().await;
    let (tx, task) = f.serve();
    let e = f.engine();
    let app = app!(f, e);
    adopt!(app, f);
    let p = plan!(app, f);
    let j = apply!(app, f, p, "first");
    e.run_one().await.unwrap();
    assert_eq!(
        e.get_job(1, j["job_id"].as_str().unwrap().into())
            .await
            .unwrap()["state"],
        "succeeded"
    );
    let old = f.config();
    let (_, resource) = call!(
        app,
        f.admin,
        "GET",
        "/api/v1/webserver/managed/demo/discover",
        json!({})
    );
    fs::write(
        f.dir.path().join("fail_probe"),
        resource["spec_hash"].as_str().unwrap(),
    )
    .unwrap();
    fs::write(f.dir.path().join("fail_restore_probe"), "").unwrap();
    fs::write(f.dir.path().join("allow_update"), "").unwrap();
    let mut spec = f.spec();
    spec["enabled"] = json!(false);
    let (status, p) = call!(
        app,
        f.admin,
        "POST",
        "/api/v1/changes/preview",
        json!({"resource_id":"demo","action_kind":"nginx_publish","spec":spec})
    );
    assert_eq!(status, StatusCode::OK);
    let j = apply!(app, f, p, "second");
    e.run_one().await.unwrap();
    let result = e
        .get_job(1, j["job_id"].as_str().unwrap().into())
        .await
        .unwrap();
    assert_eq!(result["state"], "compensated", "{result}");
    assert_eq!(f.config(), old);
    stop(tx, task).await;
}

#[actix_web::test]
async fn database_commit_failure_retains_lease_then_inspect_commits_the_resource_once() {
    let f = Fixture::new().await;
    let (tx, task) = f.serve();
    let e = f.engine();
    let app = app!(f, e);
    adopt!(app, f);
    let p = plan!(app, f);
    let j = apply!(app, f, p, "commit-fault");
    f.pool.get().unwrap().batch_execute("CREATE TRIGGER reject_commit BEFORE INSERT ON managed_config_versions BEGIN SELECT RAISE(ABORT,'fault'); END").unwrap();
    assert!(e.run_one().await.is_err());
    let id = j["job_id"].as_str().unwrap().to_owned();
    assert_eq!(
        e.get_job(1, id.clone()).await.unwrap()["state"],
        "verifying"
    );
    let (_, r) = call!(
        app,
        f.admin,
        "GET",
        "/api/v1/webserver/managed/demo/discover",
        json!({})
    );
    assert_eq!(r["revision"], 1);
    assert_eq!(r["drift"], true);
    f.pool
        .get()
        .unwrap()
        .batch_execute("DROP TRIGGER reject_commit; UPDATE resource_leases SET lease_expires_at=0")
        .unwrap();
    e.recover_expired().await.unwrap();
    assert!(!e.run_one().await.unwrap());
    assert_eq!(e.reconcile(1, id).await.unwrap().state, "verified_success");
    let (_, r) = call!(
        app,
        f.admin,
        "GET",
        "/api/v1/webserver/managed/demo/discover",
        json!({})
    );
    assert_eq!(r["revision"], 2);
    assert_eq!(r["drift"], false);
    assert_eq!(f.effects(), "validate\nreload\n");
    stop(tx, task).await;
}

#[actix_web::test]
async fn drift_during_validation_and_during_reload_is_preserved_even_during_compensation() {
    for stage in ["validate", "reload"] {
        let f = Fixture::new().await;
        let exe = f.dir.path().join("nginx-fixture");
        let mut script = fs::read_to_string(&exe).unwrap();
        let insertion = "(root/'sites/demo.conf').write_text('# external controller edit\\n')";
        if stage == "validate" {
            script = script.replace(
                "sys.exit(1 if (root/'fail_validate').exists() else 0)",
                &format!("{insertion}\n    sys.exit(0)"),
            );
        } else {
            script = script.replace(
                "log('reload')",
                &format!("log('reload')\n    {insertion}\n    sys.exit(1)"),
            );
        }
        fs::write(exe, script).unwrap();
        let (tx, task) = f.serve();
        let e = f.engine();
        let app = app!(f, e);
        adopt!(app, f);
        let p = plan!(app, f);
        let j = apply!(app, f, p, stage);
        e.run_one().await.unwrap();
        let result = e
            .get_job(1, j["job_id"].as_str().unwrap().into())
            .await
            .unwrap();
        assert_eq!(
            result["state"],
            if stage == "validate" {
                "failed"
            } else {
                "needs_attention"
            },
            "{result}"
        );
        assert_eq!(f.config(), b"# external controller edit\n");
        assert_eq!(
            f.effects(),
            if stage == "validate" {
                "validate\n"
            } else {
                "validate\nreload\n"
            }
        );
        stop(tx, task).await;
    }
}

#[actix_web::test]
async fn explicit_adoption_of_an_absent_site_supports_creation_and_proxy_disable_updates() {
    let f = Fixture::new().await;
    fs::remove_file(f.dir.path().join("sites/demo.conf")).unwrap();
    let (tx, task) = f.serve();
    let e = f.engine();
    let app = app!(f, e);
    adopt!(app, f);
    let mut spec = f.spec();
    spec.as_object_mut().unwrap().remove("root");
    spec["proxy_pass"] = json!("http://127.0.0.1:8080/app");
    for (key, enabled) in [("create", true), ("disable", false)] {
        spec["enabled"] = json!(enabled);
        let (status, p) = call!(
            app,
            f.admin,
            "POST",
            "/api/v1/changes/preview",
            json!({"resource_id":"demo","action_kind":"nginx_publish","spec":spec})
        );
        assert_eq!(status, StatusCode::OK, "{p}");
        let j = apply!(app, f, p, key);
        e.run_one().await.unwrap();
        let result = e
            .get_job(1, j["job_id"].as_str().unwrap().into())
            .await
            .unwrap();
        assert_eq!(result["state"], "succeeded", "{result}");
        let config = String::from_utf8(f.config()).unwrap();
        assert!(config.contains(if enabled {
            "proxy_pass http://127.0.0.1:8080/app;"
        } else {
            "location / { return 503; }"
        }));
        fs::write(f.dir.path().join("allow_update"), "").unwrap();
    }
    stop(tx, task).await;
}

#[actix_web::test]
async fn a_preexisting_staging_file_is_never_overwritten_or_deleted() {
    let f = Fixture::new().await;
    let (tx, task) = f.serve();
    let e = f.engine();
    let app = app!(f, e);
    adopt!(app, f);
    let p = plan!(app, f);
    let j = apply!(app, f, p, "staging-collision");
    let old = f.config();
    let staging = f.dir.path().join("sites").join(format!(
        ".rp-{}.candidate",
        j["operation_id"].as_str().unwrap()
    ));
    fs::write(&staging, "operator recovery evidence").unwrap();
    e.run_one().await.unwrap();
    assert_eq!(
        e.get_job(1, j["job_id"].as_str().unwrap().into())
            .await
            .unwrap()["state"],
        "failed"
    );
    assert_eq!(
        fs::read_to_string(staging).unwrap(),
        "operator recovery evidence"
    );
    assert_eq!(f.config(), old);
    assert_eq!(f.effects(), "");
    stop(tx, task).await;
}
