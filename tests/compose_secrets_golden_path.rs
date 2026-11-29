#![cfg(target_os = "linux")]
use rust_panel::secrets::{decrypt, encrypt, rewrap, MasterKey};

#[test]
fn envelope_rejects_same_material_under_a_different_key_id() {
    let key = MasterKey::from_bytes([41; 32], "active");
    let alias = MasterKey::from_bytes([41; 32], "other");
    let sealed = encrypt(&key, "postgres", "project/password", b"business-password").unwrap();
    assert!(decrypt(&alias, "postgres", "project/password", &sealed).is_err());
    assert!(rewrap(&alias, &key, &sealed).is_err());
}

#[test]
fn compose_policy_rejects_host_escape_and_unpinned_images() {
    use rust_panel::compose::ComposeSpec;
    let valid = template("compose/demo/pg-one");
    assert!(ComposeSpec::parse(&valid).is_ok());
    for (key, value) in [
        ("privileged", serde_json::json!(true)),
        ("network_mode", serde_json::json!("host")),
        ("pid", serde_json::json!("host")),
        ("ipc", serde_json::json!("host")),
        ("cap_add", serde_json::json!(["SYS_ADMIN"])),
        ("devices", serde_json::json!(["/dev/sda:/dev/sda"])),
        ("build", serde_json::json!(".")),
        ("volumes", serde_json::json!(["/:/host"])),
        ("image", serde_json::json!("http:latest")),
    ] {
        let mut bad = valid.clone();
        bad["services"]["http"][key] = value;
        assert!(ComposeSpec::parse(&bad).is_err(), "{key}");
    }
}
fn template(secret: &str) -> serde_json::Value {
    serde_json::json!({
        "services": {
            "http": {"image": format!("example/http@sha256:{}", "a".repeat(64)), "platform":"linux/amd64",
                "ports":["127.0.0.1:18080:8080"], "secrets":["pg_password"],
                "environment":{"PGHOST":"postgres","PGUSER":"app","PGDATABASE":"app","PGPASSWORD_FILE":"/run/secrets/pg_password"},
                "healthcheck":{"test":["CMD","/usr/local/bin/healthcheck"]}},
            "postgres": {"image": format!("postgres:16@sha256:{}", "b".repeat(64)), "platform":"linux/amd64",
                "volumes":["pg_data:/var/lib/postgresql/data"], "secrets":["pg_password"],
                "environment":{"POSTGRES_USER":"app","POSTGRES_DB":"app","POSTGRES_PASSWORD_FILE":"/run/secrets/pg_password"},
                "healthcheck":{"test":["CMD","pg_isready","-U","app","-d","app"]}}
        },
        "volumes":{"pg_data":{}}, "secrets":{"pg_password":{"secret_ref":secret}}
    })
}

use actix_web::{http::StatusCode, test as http, web, App};
use diesel::{connection::SimpleConnection, r2d2::ConnectionManager, SqliteConnection};
use rust_panel::{
    api::{self, auth::generate_jwt},
    changes::Changes,
    privileged::{
        journal::DEFAULT_JOURNAL_BYTES,
        policy::RunnerPolicy,
        protocol::{self, HostOperations, OperationRequest},
        socket::{RunnerClient, RunnerServer},
        Action,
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
const PASSWORD: &str = "slice6-private-PG-password-7hcx19";
struct Fixture {
    dir: tempfile::TempDir,
    pool: DBPool,
    admin: String,
    viewer: String,
    policy: RunnerPolicy,
    key: MasterKey,
}
impl Fixture {
    fn new() -> Self {
        static INIT: Once = Once::new();
        INIT.call_once(|| {
            std::env::set_var(
                "RP_SECRET_KEY",
                "compose-tests-signing-key-at-least-32-bytes",
            );
            std::env::set_var(
                "RP_SESSION_KEY",
                "compose-session-key-at-least-64-bytes-and-independent-value-xxxxxxxx",
            );
        });
        let dir = tempfile::tempdir().unwrap();
        for name in ["state", "runtime"] {
            fs::create_dir(dir.path().join(name)).unwrap();
            fs::set_permissions(dir.path().join(name), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let kek = dir.path().join("master.key");
        fs::write(&kek, "29".repeat(32)).unwrap();
        fs::set_permissions(&kek, fs::Permissions::from_mode(0o600)).unwrap();
        let key = MasterKey::from_file(&kek, "business-v1").unwrap();
        let pool = DBPool::builder()
            .max_size(2)
            .connection_timeout(Duration::from_millis(500))
            .build(ConnectionManager::<SqliteConnection>::new(
                dir.path().join("control.db").to_str().unwrap(),
            ))
            .unwrap();
        migrations::migrate(&pool).unwrap();
        pool.get().unwrap().batch_execute("INSERT INTO rp_users(id,username,password,salt,authority,error_count,status,created_at,updated_at,password_algo,must_change_password,token_version) VALUES (1,'admin','hash','','admin',0,0,'2026-11-30 00:00:00','2026-11-30 00:00:00','argon2id',0,0),(2,'viewer','hash','','user',0,0,'2026-11-30 00:00:00','2026-11-30 00:00:00','argon2id',0,0); INSERT INTO user_roles VALUES(1,1),(2,3);").unwrap();
        let token = |id| {
            let session =
                sessions::create_session(&mut pool.get().unwrap(), id, 3600, None, None).unwrap();
            generate_jwt(id, &session.jti, 0, chrono::Utc::now().timestamp() + 3600).unwrap()
        };
        let admin = token(1);
        let viewer = token(2);
        let exe = dir.path().join("docker-fixture");
        fs::write(&exe,format!(r#"#!/usr/bin/python3
import pathlib,sys,json,os,stat,hashlib
root=pathlib.Path({root:?})
args=sys.argv[1:]
assert args[:3]==['compose','--project-name','rp-demo']
assert 'down' not in args and '-v' not in args and '--volumes' not in args
config=json.loads(pathlib.Path(args[args.index('-f')+1]).read_text())
secret=pathlib.Path(config['secrets']['pg_password']['file'])
assert stat.S_IMODE(secret.stat().st_mode)==0o600
assert stat.S_IMODE(secret.parent.stat().st_mode)==0o700
password=secret.read_bytes()
assert hashlib.sha256(password).hexdigest()=={password_hash:?}
assert password.decode() not in ' '.join(args)
assert all(password.decode() not in v for v in os.environ.values())
with (root/'paths').open('a') as f: f.write(str(secret)+'\n')
verb=args[args.index('-f')+2]
with (root/'effects').open('a') as f: f.write(verb+'\n')
print(password.decode(),file=sys.stderr)  # hostile output MUST NOT reach journal/control/API
if (root/('fail_'+verb)).exists():
    print(password.decode());sys.exit(4)
if verb=='up': (root/'running').write_text('yes')
if verb=='stop': (root/'running').unlink(missing_ok=True)
if verb=='ps':
    rows=[{{'Service':name,'Image':service['image'],'State':'running' if (root/'running').exists() else 'exited','Health':'unhealthy' if (root/'unhealthy').exists() else 'healthy'}} for name,service in config['services'].items()]
    print(json.dumps(rows))
sys.exit(0)
"#,root=dir.path().to_str().unwrap(),password_hash=sha(PASSWORD.as_bytes()))).unwrap();
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o700)).unwrap();
        let spec = template("compose/demo/test");
        let policy:RunnerPolicy=serde_json::from_value(json!({"allowed_uids":[unsafe{libc::geteuid()}],"executables":{"compose.validate":exe,"compose.deploy":exe,"compose.stop":exe,"compose.health_check":exe},"resources":["compose:demo"],"known_units":[],"compose":{"state_dir":dir.path().join("state"),"runtime_dir":dir.path().join("runtime"),"kek_file":kek,"key_id":"business-v1","http_images":[spec["services"]["http"]["image"]],"postgres_images":[spec["services"]["postgres"]["image"]],"listen_ports":[18080]}})).unwrap();
        Self {
            dir,
            pool,
            admin,
            viewer,
            policy,
            key,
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
    fn effects(&self) -> String {
        fs::read_to_string(self.dir.path().join("effects")).unwrap_or_default()
    }
    fn cleaned(&self) {
        assert_eq!(
            fs::read_dir(self.dir.path().join("runtime"))
                .unwrap()
                .count(),
            0
        );
        for path in fs::read_to_string(self.dir.path().join("paths"))
            .unwrap_or_default()
            .lines()
        {
            assert!(!std::path::Path::new(path).exists());
        }
    }
    fn no_plaintext(&self, needle: &[u8]) {
        for name in [
            "control.db",
            "control.db-wal",
            "control.db-shm",
            "journal/operations.log",
            "effects",
            "state/demo.json",
        ] {
            let bytes = fs::read(self.dir.path().join(name)).unwrap_or_default();
            assert!(
                !bytes.windows(needle.len()).any(|w| w == needle),
                "plaintext in {name}"
            );
        }
    }
}
fn sha(bytes: &[u8]) -> String {
    use crypto::{digest::Digest, sha2::Sha256};
    let mut sha = Sha256::new();
    sha.input(bytes);
    sha.result_str()
}
macro_rules! app {
    ($f:expr,$e:expr) => {
        http::init_service(
            App::new()
                .app_data(web::Data::new($f.pool.clone()))
                .app_data(web::Data::new($f.key.clone()))
                .app_data(web::Data::new($e.clone()))
                .service(api::route::v1()),
        )
        .await
    };
}
macro_rules! call {($app:expr,$token:expr,$method:expr,$path:expr,$body:expr)=>{{
    let response=http::call_service(&$app,http::TestRequest::default().method($method.parse().unwrap()).uri(&$path).insert_header(("Authorization",format!("Bearer {}",$token))).set_json($body).to_request()).await;
    let status=response.status();let bytes=http::read_body(response).await;let value:Value=serde_json::from_slice(&bytes).unwrap_or_else(|_|json!({"raw":String::from_utf8_lossy(&bytes)}));(status,value)
}};}
macro_rules! credential {($app:expr,$f:expr)=>{{let(status,v)=call!($app,$f.admin,"POST","/api/v1/compose/demo/credentials",json!({"password":PASSWORD}));assert_eq!(status,StatusCode::CREATED,"{v}");assert!(!v.to_string().contains(PASSWORD));v["secret_ref"].as_str().unwrap().to_owned()}};}
macro_rules! preview {($app:expr,$f:expr,$reference:expr,$verb:expr)=>{{let(status,p)=call!($app,$f.admin,"POST","/api/v1/changes/preview",json!({"resource_id":"demo","action_kind":$verb,"compose":template($reference)}));assert_eq!(status,StatusCode::OK,"{p}");p}};}
macro_rules! apply {($app:expr,$f:expr,$p:expr,$key:expr)=>{{let(status,j)=call!($app,$f.admin,"POST","/api/v1/changes/apply",json!({"plan_id":$p["plan_id"],"plan_hash":$p["plan_hash"],"idempotency_key":$key}));assert_eq!(status,StatusCode::ACCEPTED,"{j}");j}};}
async fn stop(tx: oneshot::Sender<()>, task: JoinHandle<()>) {
    tx.send(()).unwrap();
    task.await.unwrap();
}

#[actix_web::test]
async fn http_pg_secret_preview_apply_health_and_volume_preserving_stop() {
    let f = Fixture::new();
    let (tx, task) = f.serve();
    let e = f.engine();
    let app = app!(f, e);
    let reference = credential!(app, f);
    let plan = preview!(app, f, &reference, "compose_deploy");
    assert_eq!(f.effects(), "");
    assert_eq!(
        fs::metadata(f.dir.path().join("journal/operations.log"))
            .unwrap()
            .len(),
        0
    );
    assert!(!plan.to_string().contains(PASSWORD));
    assert!(plan.to_string().contains(&reference));
    let job = apply!(app, f, plan, "golden");
    assert_eq!(job["state"], "queued");
    e.run_one().await.unwrap();
    let (status, done) = call!(
        app,
        f.admin,
        "GET",
        format!("/api/v1/jobs/{}", job["job_id"].as_str().unwrap()),
        json!({})
    );
    assert_eq!(status, StatusCode::OK);
    assert_eq!(done["state"], "succeeded", "{done}");
    let states: Vec<_> = done["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["state"].as_str().unwrap())
        .collect();
    assert_eq!(
        states,
        ["queued", "claimed", "running", "verifying", "succeeded"]
    );
    assert_eq!(f.effects(), "config\nup\nps\n");
    f.cleaned();
    f.no_plaintext(PASSWORD.as_bytes());
    let replay = apply!(app, f, plan, "golden");
    assert_eq!(replay["job_id"], job["job_id"]);
    for (verb, key) in [
        ("compose_validate", "validate"),
        ("compose_health_check", "health"),
        ("compose_stop", "stop"),
    ] {
        let plan = preview!(app, f, &reference, verb);
        let job = apply!(app, f, plan, key);
        e.run_one().await.unwrap();
        assert_eq!(
            e.get_job(1, job["job_id"].as_str().unwrap().into())
                .await
                .unwrap()["state"],
            "succeeded"
        );
        f.cleaned();
    }
    assert!(!f.effects().contains("down"));
    f.no_plaintext(PASSWORD.as_bytes());
    stop(tx, task).await;
}

#[actix_web::test]
async fn panel_and_runner_independently_reject_dangerous_compose_and_down_volumes() {
    use tokio::net::UnixStream;
    let f = Fixture::new();
    let (tx, task) = f.serve();
    let e = f.engine();
    let app = app!(f, e);
    let reference = credential!(app, f);
    let observation = f.client().observe_compose("demo").await.unwrap();
    for (key, value) in [
        ("privileged", json!(true)),
        ("network_mode", json!("host")),
        ("pid", json!("host")),
        ("ipc", json!("host")),
        ("cap_add", json!(["SYS_ADMIN"])),
        ("devices", json!(["/dev/sda:/dev/sda"])),
        ("build", json!(".")),
        ("volumes", json!(["/etc:/etc"])),
        ("image", json!("http:latest")),
        ("env_file", json!("/etc/shadow")),
        ("command", json!(["sh", "-c", "id"])),
        ("environment", json!({"PASSWORD":PASSWORD})),
    ] {
        let mut spec = template(&reference);
        spec["services"]["http"][key] = value;
        let (status, _) = call!(
            app,
            f.admin,
            "POST",
            "/api/v1/changes/preview",
            json!({"resource_id":"demo","action_kind":"compose_deploy","compose":spec})
        );
        assert_eq!(status, StatusCode::BAD_REQUEST, "{key}");
        let base = Action::Compose {
            project: "demo".into(),
            verb: rust_panel::compose::ComposeVerb::Deploy,
            spec: serde_json::from_value(template(&reference)).unwrap(),
            secret: None,
        };
        let mut request = OperationRequest::new(format!("deny-{key}"), 1, base);
        request.expected_revision = Some(observation.revision.clone());
        let mut raw = serde_json::to_value(&request).unwrap();
        raw["action"]["spec"] = spec;
        // For valid typed structure, recompute the hash: runner must reject SEMANTICS, not merely stale hashes.
        if let Ok(mut typed) = serde_json::from_value::<OperationRequest>(raw.clone()) {
            typed.request_hash = typed.compute_hash();
            raw = serde_json::to_value(typed).unwrap();
        }
        let mut socket = UnixStream::connect(f.dir.path().join("runner.sock"))
            .await
            .unwrap();
        protocol::write_frame(
            &mut socket,
            &protocol::Hello {
                supported_versions: vec![1],
            },
            protocol::MAX_REQUEST_BYTES,
        )
        .await
        .unwrap();
        let _: protocol::Response = protocol::read_frame(&mut socket, protocol::MAX_RESPONSE_BYTES)
            .await
            .unwrap();
        protocol::write_frame(
            &mut socket,
            &json!({"version":1,"command":{"method":"apply","params":raw}}),
            protocol::MAX_REQUEST_BYTES,
        )
        .await
        .unwrap();
        let response: protocol::Response =
            protocol::read_frame(&mut socket, protocol::MAX_RESPONSE_BYTES)
                .await
                .unwrap();
        assert!(
            matches!(response, protocol::Response::Error { .. }),
            "{key}: {response:?}"
        );
    }
    for action in ["compose_down", "down -v", "compose_down_volumes"] {
        let (status, _) = call!(
            app,
            f.admin,
            "POST",
            "/api/v1/changes/preview",
            json!({"resource_id":"demo","action_kind":action,"compose":template(&reference)})
        );
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    let mut request = OperationRequest::new(
        "deny-down".into(),
        1,
        Action::Compose {
            project: "demo".into(),
            verb: rust_panel::compose::ComposeVerb::Stop,
            spec: serde_json::from_value(template(&reference)).unwrap(),
            secret: None,
        },
    );
    request.expected_revision = Some(observation.revision);
    let mut raw = serde_json::to_value(request).unwrap();
    raw["action"]["verb"] = json!("down -v");
    let mut socket = UnixStream::connect(f.dir.path().join("runner.sock"))
        .await
        .unwrap();
    protocol::write_frame(
        &mut socket,
        &protocol::Hello {
            supported_versions: vec![1],
        },
        protocol::MAX_REQUEST_BYTES,
    )
    .await
    .unwrap();
    let _: protocol::Response = protocol::read_frame(&mut socket, protocol::MAX_RESPONSE_BYTES)
        .await
        .unwrap();
    protocol::write_frame(
        &mut socket,
        &json!({"version":1,"command":{"method":"apply","params":raw}}),
        protocol::MAX_REQUEST_BYTES,
    )
    .await
    .unwrap();
    let response: protocol::Response =
        protocol::read_frame(&mut socket, protocol::MAX_RESPONSE_BYTES)
            .await
            .unwrap();
    assert!(matches!(response, protocol::Response::Error { .. }));
    assert_eq!(f.effects(), "");
    assert_eq!(
        fs::metadata(f.dir.path().join("journal/operations.log"))
            .unwrap()
            .len(),
        0
    );
    f.cleaned();
    f.no_plaintext(PASSWORD.as_bytes());
    stop(tx, task).await;
}

#[actix_web::test]
async fn viewer_cannot_import_preview_apply_query_cancel_or_reconcile() {
    let f = Fixture::new();
    let (tx, task) = f.serve();
    let e = f.engine();
    let app = app!(f, e);
    let reference = credential!(app, f);
    let p = preview!(app, f, &reference, "compose_deploy");
    let (status, _) = call!(
        app,
        f.viewer,
        "POST",
        "/api/v1/compose/demo/credentials",
        json!({"password":PASSWORD})
    );
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call!(
        app,
        f.viewer,
        "POST",
        "/api/v1/ssl/upload",
        json!({"name":"demo","cert":"x","key":"x"})
    );
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call!(
        app,
        f.viewer,
        "POST",
        "/api/v1/changes/preview",
        json!({"resource_id":"demo","action_kind":"compose_deploy","compose":template(&reference)})
    );
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call!(
        app,
        f.viewer,
        "POST",
        "/api/v1/changes/apply",
        json!({"plan_id":p["plan_id"],"plan_hash":p["plan_hash"],"idempotency_key":"viewer"})
    );
    assert_eq!(status, StatusCode::FORBIDDEN);
    let j = apply!(app, f, p, "admin");
    for (method, path) in [
        (
            "GET",
            format!("/api/v1/jobs/{}", j["job_id"].as_str().unwrap()),
        ),
        (
            "GET",
            format!("/api/v1/changes/{}", j["change_id"].as_str().unwrap()),
        ),
        (
            "POST",
            format!("/api/v1/jobs/{}/cancel", j["job_id"].as_str().unwrap()),
        ),
        (
            "POST",
            format!("/api/v1/jobs/{}/reconcile", j["job_id"].as_str().unwrap()),
        ),
    ] {
        let (status, _) = call!(app, f.viewer, method, path, json!({}));
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    assert_eq!(f.effects(), "");
    stop(tx, task).await;
}

#[actix_web::test]
async fn failures_and_wrong_kek_clean_files_and_never_persist_secret_output() {
    for (fault, expected) in [
        ("fail_config", "failed"),
        ("fail_up", "unknown"),
        ("unhealthy", "unknown"),
        ("wrong_key", "failed"),
    ] {
        let f = Fixture::new();
        let (tx, task) = f.serve();
        let e = f.engine();
        let app = app!(f, e);
        let reference = credential!(app, f);
        let p = preview!(app, f, &reference, "compose_deploy");
        let j = apply!(app, f, p, "failure");
        if fault == "wrong_key" {
            fs::write(f.dir.path().join("master.key"), "73".repeat(32)).unwrap();
        } else {
            fs::write(f.dir.path().join(fault), "").unwrap();
        }
        e.run_one().await.unwrap();
        let id = j["job_id"].as_str().unwrap();
        let done = e.get_job(1, id.into()).await.unwrap();
        assert_eq!(done["state"], expected, "{fault}: {done}");
        assert!(!done.to_string().contains(PASSWORD));
        f.cleaned();
        f.no_plaintext(PASSWORD.as_bytes());
        if expected == "unknown" {
            let before = f.effects();
            let recovered = e.reconcile(1, id.into()).await.unwrap();
            assert_eq!(recovered.state, "needs_attention");
            assert_eq!(f.effects(), before);
        }
        stop(tx, task).await;
    }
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
async fn lost_ack_recovers_after_runner_restart_with_inspect_only() {
    let f = Fixture::new();
    let (tx, task) = f.serve();
    let (client, proxy) = lost_ack_proxy(&f, false).await;
    let e = Changes::new(f.pool.clone(), client).unwrap();
    let app = app!(f, e);
    let reference = credential!(app, f);
    let p = preview!(app, f, &reference, "compose_deploy");
    let j = apply!(app, f, p, "lost-ack");
    e.run_one().await.unwrap();
    let id = j["job_id"].as_str().unwrap();
    assert_eq!(e.get_job(1, id.into()).await.unwrap()["state"], "unknown");
    let effects = f.effects();
    assert_eq!(effects, "config\nup\nps\n");
    f.cleaned();
    stop(tx, task).await;
    let (tx, task) = f.serve();
    let (status, done) = call!(
        app,
        f.admin,
        "POST",
        format!("/api/v1/jobs/{id}/reconcile"),
        json!({})
    );
    assert_eq!(status, StatusCode::OK, "{done}");
    assert_eq!(done["state"], "verified_success");
    assert_eq!(f.effects(), effects);
    let methods = proxy.await.unwrap();
    assert_eq!(methods.iter().filter(|s| s.as_str() == "apply").count(), 1);
    assert_eq!(methods.last().unwrap(), "inspect");
    f.no_plaintext(PASSWORD.as_bytes());
    stop(tx, task).await;
}

fn certificate() -> (String, String) {
    use openssl::{
        asn1::Asn1Time,
        hash::MessageDigest,
        pkey::PKey,
        rsa::Rsa,
        x509::{X509NameBuilder, X509},
    };
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "example.test").unwrap();
    let name = name.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(Asn1Time::days_from_now(0).unwrap().as_ref())
        .unwrap();
    cert.set_not_after(Asn1Time::days_from_now(30).unwrap().as_ref())
        .unwrap();
    cert.sign(&key, MessageDigest::sha256()).unwrap();
    (
        String::from_utf8(cert.build().to_pem().unwrap()).unwrap(),
        String::from_utf8(key.private_key_to_pem_pkcs8().unwrap()).unwrap(),
    )
}
fn rp(args: &[&str]) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_rp"))
        .args(args)
        .output()
        .unwrap()
}
fn successful(output: std::process::Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}
#[actix_web::test]
async fn tls_and_postgres_business_secrets_survive_backup_wrong_key_rejection_and_isolated_drill() {
    let f = Fixture::new();
    let (tx, task) = f.serve();
    let e = f.engine();
    let app = app!(f, e);
    let reference = credential!(app, f);
    let (cert, key) = certificate();
    let (status, tls) = call!(
        app,
        f.admin,
        "POST",
        "/api/v1/ssl/upload",
        json!({"name":"acme-import","cert":cert,"key":key})
    );
    assert_eq!(status, StatusCode::CREATED, "{tls}");
    assert!(tls["secret_ref"]
        .as_str()
        .unwrap()
        .starts_with("tls/acme-import/"));
    assert!(!tls.to_string().contains("PRIVATE KEY"));
    let p = preview!(app, f, &reference, "compose_deploy");
    let j = apply!(app, f, p, "backup");
    e.run_one().await.unwrap();
    assert_eq!(
        e.get_job(1, j["job_id"].as_str().unwrap().into())
            .await
            .unwrap()["state"],
        "succeeded"
    );
    f.no_plaintext(PASSWORD.as_bytes());
    f.no_plaintext(key.lines().nth(1).unwrap().as_bytes());
    f.cleaned();
    let backup = f.dir.path().join("backup");
    let db = f.dir.path().join("control.db");
    let created = successful(rp(&[
        "backup",
        "create",
        "--db",
        db.to_str().unwrap(),
        "--out",
        backup.to_str().unwrap(),
    ]));
    assert!(!created.to_string().contains(PASSWORD));
    let manifest: Value =
        serde_json::from_slice(&fs::read(backup.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["key_references"], json!(["business-v1"]));
    assert_eq!(manifest["expected_schema_version"], 11);
    let wrong = f.dir.path().join("wrong.key");
    fs::write(&wrong, "55".repeat(32)).unwrap();
    fs::set_permissions(&wrong, fs::Permissions::from_mode(0o600)).unwrap();
    let recovery = tempfile::tempdir().unwrap();
    let target = recovery.path().join("bad-drill");
    let rejected = rp(&[
        "backup",
        "restore-drill",
        "--backup",
        backup.to_str().unwrap(),
        "--target",
        target.to_str().unwrap(),
        "--kek-file",
        wrong.to_str().unwrap(),
    ]);
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("KEK verification failed"));
    assert!(!target.exists());
    let source = fs::read(&db).unwrap();
    let target = recovery.path().join("good-drill");
    let kek = f.dir.path().join("master.key");
    let report = successful(rp(&[
        "backup",
        "restore-drill",
        "--backup",
        backup.to_str().unwrap(),
        "--target",
        target.to_str().unwrap(),
        "--kek-file",
        kek.to_str().unwrap(),
    ]));
    assert_eq!(report["secrets_verified"], 2);
    assert_eq!(report["production_untouched"], true);
    assert_eq!(report["services_started"], false);
    assert_eq!(fs::read(&db).unwrap(), source);
    let restored = rusqlite::Connection::open(target.join("control.db3")).unwrap();
    let count:i64=restored.query_row("SELECT COUNT(*) FROM managed_resources WHERE kind='compose_project' AND resource_id='compose/demo'",[],|r|r.get(0)).unwrap();
    assert_eq!(count, 1);
    let count: i64 = restored
        .query_row(
            "SELECT COUNT(*) FROM secrets WHERE purpose IN ('postgres','tls')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 2);
    for path in [
        backup.join("control.db3"),
        target.join("control.db3"),
        target.join("restore-report.json"),
    ] {
        let bytes = fs::read(path).unwrap();
        for needle in [PASSWORD.as_bytes(), key.lines().nth(1).unwrap().as_bytes()] {
            assert!(!bytes.windows(needle.len()).any(|w| w == needle));
        }
    }
    assert!(!backup.join("master.key").exists());
    assert!(!target.join("master.key").exists());
    stop(tx, task).await;
}

fn stored_request(f: &Fixture, job: &Value) -> OperationRequest {
    let db = rusqlite::Connection::open(f.dir.path().join("control.db")).unwrap();
    let raw: String = db
        .query_row(
            "SELECT request_json FROM jobs WHERE job_id=?",
            [job["job_id"].as_str().unwrap()],
            |r| r.get(0),
        )
        .unwrap();
    serde_json::from_str(&raw).unwrap()
}
#[actix_web::test]
async fn idempotency_conflict_fencing_and_pg_upgrade_refusal_preserve_existing_volumes() {
    let f = Fixture::new();
    let (tx, task) = f.serve();
    let e = f.engine();
    let app = app!(f, e);
    let reference = credential!(app, f);
    let p = preview!(app, f, &reference, "compose_deploy");
    let j = apply!(app, f, p, "once");
    let request = stored_request(&f, &j);
    let (status, _) = call!(
        app,
        f.admin,
        "POST",
        "/api/v1/changes/apply",
        json!({"plan_id":p["plan_id"],"plan_hash":"wrong","idempotency_key":"once"})
    );
    assert_eq!(status, StatusCode::CONFLICT);
    e.run_one().await.unwrap();
    let before = f.effects();
    let replay = f.client().apply(request.clone()).await.unwrap();
    assert_eq!(replay.state, protocol::OperationState::Succeeded);
    assert_eq!(f.effects(), before);
    let mut conflict = request.clone();
    conflict.output_limit -= 1;
    conflict.request_hash = conflict.compute_hash();
    assert_eq!(
        f.client().apply(conflict).await.unwrap_err().code,
        protocol::ErrorCode::Conflict
    );
    let stop_plan = preview!(app, f, &reference, "compose_stop");
    let j = apply!(app, f, stop_plan, "stop");
    e.run_one().await.unwrap();
    let before = f.effects();
    let mut stale = stored_request(&f, &j);
    stale.operation_id = "stale-generation".into();
    stale.generation -= 1;
    stale.expected_revision = Some(f.client().observe_compose("demo").await.unwrap().revision);
    stale.request_hash = stale.compute_hash();
    assert_eq!(
        f.client().apply(stale).await.unwrap_err().code,
        protocol::ErrorCode::StaleGeneration
    );
    assert_eq!(f.effects(), before);
    // Even root-catalog-approved new PG digest cannot silently upgrade a persistent volume.
    stop(tx, task).await;
    let mut f = f;
    let new_image = format!("postgres:16@sha256:{}", "c".repeat(64));
    f.policy
        .compose
        .as_mut()
        .unwrap()
        .postgres_images
        .insert(new_image.clone());
    let (tx, task) = f.serve();
    let mut spec = template(&reference);
    spec["services"]["postgres"]["image"] = json!(new_image);
    let (status, _) = call!(
        app,
        f.admin,
        "POST",
        "/api/v1/changes/preview",
        json!({"resource_id":"demo","action_kind":"compose_deploy","compose":spec})
    );
    assert_eq!(status, StatusCode::FORBIDDEN);
    let changed = credential!(app, f);
    let (status, _) = call!(
        app,
        f.admin,
        "POST",
        "/api/v1/changes/preview",
        json!({"resource_id":"demo","action_kind":"compose_deploy","compose":template(&changed)})
    );
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(f.effects(), before);
    stop(tx, task).await;
}

#[actix_web::test]
async fn queued_cancel_and_revoked_permission_never_materialize_credentials() {
    let f = Fixture::new();
    let (tx, task) = f.serve();
    let e = f.engine();
    let app = app!(f, e);
    let reference = credential!(app, f);
    let p = preview!(app, f, &reference, "compose_deploy");
    let j = apply!(app, f, p, "cancel");
    let (status, j) = call!(
        app,
        f.admin,
        "POST",
        format!("/api/v1/jobs/{}/cancel", j["job_id"].as_str().unwrap()),
        json!({})
    );
    assert_eq!(status, StatusCode::OK);
    assert_eq!(j["state"], "cancelled");
    assert!(!e.run_one().await.unwrap());
    let p = preview!(app, f, &reference, "compose_deploy");
    let j = apply!(app, f, p, "revoke");
    f.pool
        .get()
        .unwrap()
        .batch_execute("UPDATE rp_users SET status=1 WHERE id=1;")
        .unwrap();
    e.run_one().await.unwrap();
    let db = rusqlite::Connection::open(f.dir.path().join("control.db")).unwrap();
    let state: String = db
        .query_row(
            "SELECT state FROM jobs WHERE job_id=?",
            [j["job_id"].as_str().unwrap()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(state, "failed");
    assert_eq!(f.effects(), "");
    f.cleaned();
    assert_eq!(
        fs::metadata(f.dir.path().join("journal/operations.log"))
            .unwrap()
            .len(),
        0
    );
    stop(tx, task).await;
}

#[actix_web::test]
async fn runner_rejects_symlinked_runtime_state_and_key_before_materialization() {
    use std::os::unix::fs::symlink;
    for name in ["runtime", "state", "master.key"] {
        let f = Fixture::new();
        let (tx, task) = f.serve();
        let e = f.engine();
        let app = app!(f, e);
        let reference = credential!(app, f);
        let original = f.dir.path().join(name);
        let moved = f.dir.path().join(format!("original-{name}"));
        fs::rename(&original, &moved).unwrap();
        symlink(&moved, &original).unwrap();
        let (status, _) = call!(
            app,
            f.admin,
            "POST",
            "/api/v1/changes/preview",
            json!({"resource_id":"demo","action_kind":"compose_deploy","compose":template(&reference)})
        );
        assert_eq!(status, StatusCode::FORBIDDEN, "{name}");
        assert_eq!(f.effects(), "");
        assert_eq!(
            fs::metadata(f.dir.path().join("journal/operations.log"))
                .unwrap()
                .len(),
            0
        );
        stop(tx, task).await;
    }
}

#[actix_web::test]
async fn tls_mismatch_and_secret_reference_substitution_are_rejected() {
    let f = Fixture::new();
    let (tx, task) = f.serve();
    let e = f.engine();
    let app = app!(f, e);
    let (cert, _) = certificate();
    let (_, other_key) = certificate();
    let (status, _) = call!(
        app,
        f.admin,
        "POST",
        "/api/v1/ssl/upload",
        json!({"name":"mismatch","cert":cert,"key":other_key})
    );
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, credential) = call!(
        app,
        f.admin,
        "POST",
        "/api/v1/compose/other/credentials",
        json!({"password":PASSWORD})
    );
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = call!(
        app,
        f.admin,
        "POST",
        "/api/v1/changes/preview",
        json!({"resource_id":"demo","action_kind":"compose_deploy","compose":template(credential["secret_ref"].as_str().unwrap())})
    );
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(f.effects(), "");
    f.cleaned();
    stop(tx, task).await;
}

#[actix_web::test]
async fn control_commit_failure_recovers_from_durable_runner_evidence_without_redeploy() {
    let f = Fixture::new();
    let (tx, task) = f.serve();
    let e = f.engine();
    let app = app!(f, e);
    let reference = credential!(app, f);
    let p = preview!(app, f, &reference, "compose_deploy");
    let j = apply!(app, f, p, "db-failure");
    f.pool.get().unwrap().batch_execute("CREATE TRIGGER reject_compose_commit BEFORE INSERT ON managed_resources WHEN NEW.kind='compose_project' BEGIN SELECT RAISE(FAIL,'injected control write failure'); END;").unwrap();
    assert!(e.run_one().await.is_err());
    let id = j["job_id"].as_str().unwrap();
    assert_eq!(e.get_job(1, id.into()).await.unwrap()["state"], "verifying");
    let before = f.effects();
    assert_eq!(before, "config\nup\nps\n");
    f.cleaned();
    f.pool.get().unwrap().batch_execute("DROP TRIGGER reject_compose_commit; UPDATE resource_leases SET lease_expires_at=0 WHERE holder_job_id IS NOT NULL;").unwrap();
    e.recover_expired().await.unwrap();
    assert_eq!(e.get_job(1, id.into()).await.unwrap()["state"], "unknown");
    assert_eq!(
        e.reconcile(1, id.into()).await.unwrap().state,
        "verified_success"
    );
    assert_eq!(f.effects(), before);
    f.no_plaintext(PASSWORD.as_bytes());
    stop(tx, task).await;
}

#[actix_web::test]
async fn runner_state_drift_after_queue_is_rejected_before_creating_operation_files() {
    let f = Fixture::new();
    let (tx, task) = f.serve();
    let e = f.engine();
    let app = app!(f, e);
    let reference = credential!(app, f);
    let p = preview!(app, f, &reference, "compose_deploy");
    let j = apply!(app, f, p, "drift");
    let external =
        serde_json::to_vec(&json!({"spec":template(&reference),"stopped":true})).unwrap();
    fs::write(f.dir.path().join("state/demo.json"), &external).unwrap();
    fs::set_permissions(
        f.dir.path().join("state/demo.json"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    e.run_one().await.unwrap();
    assert_eq!(
        e.get_job(1, j["job_id"].as_str().unwrap().into())
            .await
            .unwrap()["state"],
        "failed"
    );
    assert_eq!(
        fs::read(f.dir.path().join("state/demo.json")).unwrap(),
        external
    );
    assert_eq!(f.effects(), "");
    f.cleaned();
    assert_eq!(
        fs::metadata(f.dir.path().join("journal/operations.log"))
            .unwrap()
            .len(),
        0
    );
    stop(tx, task).await;
}
