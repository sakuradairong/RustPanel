#![cfg(target_os = "linux")]
//! HTTP authentication/RBAC → real Unix transport → runner policy/journal.
use actix_web::{http::StatusCode, test as http, web, App};
use diesel::{connection::SimpleConnection, r2d2::ConnectionManager, SqliteConnection};
use rust_panel::{
    api::{self, auth::generate_jwt},
    audit,
    privileged::{
        journal::DEFAULT_JOURNAL_BYTES,
        policy::RunnerPolicy,
        protocol::{HostOperations, OperationState},
        socket::{RunnerClient, RunnerServer},
    },
    repository::migrations,
    service::{db::DBPool, sessions},
};
use serde_json::{json, Value};
use std::{collections::BTreeSet, ffi::OsString, fs, os::unix::fs::PermissionsExt, sync::Once};

static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Environment(Vec<(&'static str, Option<OsString>)>);
impl Environment {
    fn set(values: &[(&'static str, Option<&str>)]) -> Self {
        Self(
            values
                .iter()
                .map(|(key, value)| {
                    let old = std::env::var_os(key);
                    match value {
                        Some(value) => std::env::set_var(key, value),
                        None => std::env::remove_var(key),
                    }
                    (*key, old)
                })
                .collect(),
        )
    }
}
impl Drop for Environment {
    fn drop(&mut self) {
        for (key, value) in self.0.drain(..) {
            match value {
                Some(value) => std::env::set_var(key, value),
                None => std::env::remove_var(key),
            }
        }
    }
}

struct Fixture {
    dir: tempfile::TempDir,
    pool: DBPool,
    admin: String,
    viewer: String,
    policy: RunnerPolicy,
}
impl Fixture {
    fn new(body: &str) -> Self {
        static KEYS: Once = Once::new();
        KEYS.call_once(|| {
            std::env::set_var(
                "RP_SECRET_KEY",
                "panel-runner-signing-key-at-least-32-bytes",
            );
            std::env::set_var(
                "RP_SESSION_KEY",
                "panel-runner-session-key-at-least-64-bytes-and-independent-value-xx",
            );
            std::env::set_var(
                "RP_MASTER_KEY",
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            );
        });
        let dir = tempfile::tempdir().unwrap();
        let pool = DBPool::builder()
            .max_size(2)
            .build(ConnectionManager::<SqliteConnection>::new(
                dir.path().join("panel.db").to_str().unwrap(),
            ))
            .unwrap();
        migrations::migrate(&pool).unwrap();
        pool.get().unwrap().batch_execute("INSERT INTO rp_users
            (id, username, password, salt, authority, error_count, status, created_at, updated_at, password_algo, must_change_password, token_version)
            VALUES (1, 'admin', 'hash', '', 'admin', 0, 0, '2026-11-29 00:00:00', '2026-11-29 00:00:00', 'argon2id', 0, 0),
                   (2, 'viewer', 'hash', '', 'user', 0, 0, '2026-11-29 00:00:00', '2026-11-29 00:00:00', 'argon2id', 0, 0);
            INSERT INTO user_roles VALUES (1, 1), (2, 3);").unwrap();
        let token = |id| {
            let session =
                sessions::create_session(&mut pool.get().unwrap(), id, 3600, None, None).unwrap();
            generate_jwt(id, &session.jti, 0, chrono::Utc::now().timestamp() + 3600).unwrap()
        };
        let admin = token(1);
        let viewer = token(2);
        let exe = dir.path().join("host-command");
        fs::write(&exe, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o700)).unwrap();
        let actions = [
            "systemctl.start",
            "systemctl.stop",
            "systemctl.restart",
            "systemctl.status",
            "systemctl.list_units",
            "iptables.list",
            "ufw.status",
            "iptables.allow_port",
            "iptables.delete",
            "iptables.append",
        ];
        let policy = RunnerPolicy {
            nginx: None,
            compose: None,
            allowed_uids: BTreeSet::from([unsafe { libc::geteuid() }]),
            executables: actions
                .into_iter()
                .map(|action| (action.into(), exe.clone()))
                .collect(),
            resources: ["service:demo.service", "services", "firewall"]
                .into_iter()
                .map(String::from)
                .collect(),
            known_units: BTreeSet::from(["demo.service".into()]),
        };
        Self {
            dir,
            pool,
            admin,
            viewer,
            policy,
        }
    }
    fn environment(&self) -> Environment {
        Environment::set(&[
            (
                "RP_RUNNER_SOCKET",
                Some(self.dir.path().join("runner.sock").to_str().unwrap()),
            ),
            ("RP_RUNNER_REQUIRED", Some("1")),
            (
                "RP_RUNNER_UID",
                Some(&unsafe { libc::geteuid() }.to_string()),
            ),
            ("RP_RUNNER_GENERATION", Some("7")),
        ])
    }
    fn client(&self) -> RunnerClient {
        RunnerClient::new(self.dir.path().join("runner.sock"))
            .with_server_uid(unsafe { libc::geteuid() })
    }
    fn serve(
        &self,
    ) -> (
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let server = RunnerServer::bind(
            &self.dir.path().join("runner.sock"),
            self.policy.clone(),
            &self.dir.path().join("journal"),
            DEFAULT_JOURNAL_BYTES,
            None,
        )
        .unwrap();
        let (send, receive) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            server
                .serve(async {
                    let _ = receive.await;
                })
                .await
                .unwrap();
        });
        (send, task)
    }
    async fn binary(&self, capacity: Option<u64>) -> tokio::process::Child {
        let path = self.dir.path().join("policy.json");
        fs::write(&path, serde_json::to_vec(&self.policy).unwrap()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_rp-runner"));
        command
            .arg("--socket")
            .arg(self.dir.path().join("runner.sock"))
            .arg("--policy")
            .arg(path)
            .arg("--journal-dir")
            .arg(self.dir.path().join("journal"))
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        if let Some(capacity) = capacity {
            command.arg("--journal-max-bytes").arg(capacity.to_string());
        }
        let mut child = command.spawn().unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                assert!(
                    child.try_wait().unwrap().is_none(),
                    "runner must remain alive"
                );
                if self.client().inspect("startup-probe").await.is_ok() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        child
    }
    fn intent(&self, id: &str) -> (i32, String, String, Value) {
        rusqlite::Connection::open(self.dir.path().join("panel.db")).unwrap()
            .query_row("SELECT actor_id, resource, status, params_masked FROM audit_intents WHERE operation_id=?1", [id], |row| {
                let params: String = row.get(3)?;
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, serde_json::from_str(&params).unwrap()))
            }).unwrap()
    }
}

#[actix_web::test]
async fn admin_service_action_reaches_socket_runner_and_durable_audit() {
    let _lock = ENV_LOCK.lock().await;
    let fixture = Fixture::new("printf '%s\\n' \"$@\"");
    let _env = fixture.environment();
    let (stop, task) = fixture.serve();
    let app = http::init_service(
        App::new()
            .app_data(web::Data::new(fixture.pool.clone()))
            .service(api::route::v1()),
    )
    .await;
    let response = http::call_service(
        &app,
        http::TestRequest::post()
            .uri("/api/v1/service/demo.service/restart")
            .insert_header(("Authorization", format!("Bearer {}", fixture.admin)))
            .to_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = http::read_body_json(response).await;
    assert_eq!(body["data"]["stdout"], "restart\n--\ndemo.service\n");
    let id = body["data"]["operation_id"].as_str().unwrap();
    let result = fixture.client().inspect(id).await.unwrap().unwrap();
    assert_eq!(result.state, OperationState::Succeeded);
    assert_eq!(result.resource, "service:demo.service");
    assert_eq!(result.generation, 7);
    let events = audit::list_pending_outbox(&fixture.pool, 10).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].operation_id, id);
    assert_eq!(events[0].outcome, "success");
    let (actor, resource, status, params) = fixture.intent(id);
    assert_eq!(
        (actor, resource.as_str(), status.as_str()),
        (1, "service:demo.service", "executed")
    );
    assert_eq!(params["generation"], 7);
    assert_eq!(params["request_hash"], result.request_hash);
    stop.send(()).unwrap();
    task.await.unwrap();
}

#[actix_web::test]
async fn unknown_runner_result_is_non_success_audited_unknown_and_blocks_next_write() {
    let _lock = ENV_LOCK.lock().await;
    let fixture = Fixture::new("exit 0");
    let marker = fixture.dir.path().join("effects");
    fs::write(
        fixture.dir.path().join("host-command"),
        format!(
            "#!/bin/sh\necho effect >> '{}'\nchmod 400 '{}'\n",
            marker.display(),
            fixture.dir.path().join("journal/operations.log").display()
        ),
    )
    .unwrap();
    let _env = fixture.environment();
    let (stop, task) = fixture.serve();
    let app = http::init_service(
        App::new()
            .app_data(web::Data::new(fixture.pool.clone()))
            .service(api::route::v1()),
    )
    .await;
    let response = http::call_service(
        &app,
        http::TestRequest::post()
            .uri("/api/v1/service/demo.service/restart")
            .insert_header(("Authorization", format!("Bearer {}", fixture.admin)))
            .to_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    let body: Value = http::read_body_json(response).await;
    assert_eq!(body["success"], false);
    assert_eq!(body["runner_code"], "unknown");
    let id = body["operation_id"].as_str().unwrap();
    assert_eq!(
        fixture.client().inspect(id).await.unwrap().unwrap().state,
        OperationState::Unknown
    );
    let events = audit::list_pending_outbox(&fixture.pool, 10).unwrap();
    assert_eq!(events[0].operation_id, id);
    assert_eq!(events[0].outcome, "unknown");
    assert_eq!(fixture.intent(id).2, "unknown");
    let response = http::call_service(
        &app,
        http::TestRequest::post()
            .uri("/api/v1/service/demo.service/start")
            .insert_header(("Authorization", format!("Bearer {}", fixture.admin)))
            .to_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body: Value = http::read_body_json(response).await;
    assert_eq!(body["runner_code"], "resource_blocked");
    assert_eq!(fs::read_to_string(marker).unwrap(), "effect\n");
    stop.send(()).unwrap();
    task.await.unwrap();
}

#[actix_web::test]
async fn required_mode_without_socket_refuses_legacy_process_kill_before_spawn() {
    let _lock = ENV_LOCK.lock().await;
    let fixture = Fixture::new("exit 0");
    let _env = Environment::set(&[
        ("RP_RUNNER_REQUIRED", Some("1")),
        ("RP_RUNNER_SOCKET", None),
    ]);
    let mut child = tokio::process::Command::new("sleep")
        .arg("300")
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let app = http::init_service(
        App::new()
            .app_data(web::Data::new(fixture.pool.clone()))
            .service(api::route::v1()),
    )
    .await;
    let response = http::call_service(
        &app,
        http::TestRequest::post()
            .uri(&format!("/api/v1/process/kill/{}", child.id().unwrap()))
            .insert_header(("Authorization", format!("Bearer {}", fixture.admin)))
            .to_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        child.try_wait().unwrap().is_none(),
        "guard must precede kill"
    );
    child.kill().await.unwrap();
}

#[actix_web::test]
async fn viewer_and_runner_policy_denials_have_no_host_effects() {
    let _lock = ENV_LOCK.lock().await;
    let fixture = Fixture::new("exit 0");
    let marker = fixture.dir.path().join("effects");
    fs::write(
        fixture.dir.path().join("host-command"),
        format!("#!/bin/sh\necho effect >> '{}'\n", marker.display()),
    )
    .unwrap();
    let _env = fixture.environment();
    let (stop, task) = fixture.serve();
    let app = http::init_service(
        App::new()
            .app_data(web::Data::new(fixture.pool.clone()))
            .service(api::route::v1()),
    )
    .await;
    for (path, body) in [
        ("/api/v1/service/demo.service/restart", json!({})),
        ("/api/v1/firewall/port", json!({"port": 8080})),
    ] {
        let response = http::call_service(
            &app,
            http::TestRequest::post()
                .uri(path)
                .set_json(body)
                .insert_header(("Authorization", format!("Bearer {}", fixture.viewer)))
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    assert!(audit::list_pending_outbox(&fixture.pool, 10)
        .unwrap()
        .is_empty());
    assert_eq!(
        fs::metadata(fixture.dir.path().join("journal/operations.log"))
            .unwrap()
            .len(),
        0
    );
    for (path, body) in [
        ("/api/v1/service/other.service/restart", json!({})),
        (
            "/api/v1/firewall/port",
            json!({"port": 0, "protocol": "tcp"}),
        ),
        (
            "/api/v1/firewall/port",
            json!({"port": 8080, "protocol": "icmp"}),
        ),
        (
            "/api/v1/firewall/rules",
            json!({"chain": "INPUT", "rule": "-p tcp --dport 8080 -j ACCEPT"}),
        ),
    ] {
        let response = http::call_service(
            &app,
            http::TestRequest::post()
                .uri(path)
                .set_json(body)
                .insert_header(("Authorization", format!("Bearer {}", fixture.admin)))
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path}");
        let body: Value = http::read_body_json(response).await;
        assert_eq!(body["runner_code"], "policy_denied");
        let id = body["operation_id"].as_str().unwrap();
        assert!(fixture.client().inspect(id).await.unwrap().is_none());
        assert_eq!(fixture.intent(id).2, "rejected");
    }
    assert!(!marker.exists());
    assert_eq!(
        fs::metadata(fixture.dir.path().join("journal/operations.log"))
            .unwrap()
            .len(),
        0
    );
    stop.send(()).unwrap();
    task.await.unwrap();
}

#[actix_web::test]
async fn admin_firewall_http_uses_runner_binary_and_journal_survives_restart() {
    let _lock = ENV_LOCK.lock().await;
    let fixture = Fixture::new("printf '%s\\n' \"$@\"");
    let _env = fixture.environment();
    let mut binary = fixture.binary(None).await;
    let app = http::init_service(
        App::new()
            .app_data(web::Data::new(fixture.pool.clone()))
            .service(api::route::v1()),
    )
    .await;
    let response = http::call_service(
        &app,
        http::TestRequest::post()
            .uri("/api/v1/firewall/port")
            .set_json(json!({"port": 8080, "protocol": "tcp", "action": "ACCEPT"}))
            .insert_header(("Authorization", format!("Bearer {}", fixture.admin)))
            .to_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = http::read_body_json(response).await;
    let id = body["data"]["operation_id"].as_str().unwrap();
    let result = fixture.client().inspect(id).await.unwrap().unwrap();
    assert_eq!(
        result.stdout,
        "-A\nINPUT\n-p\ntcp\n--dport\n8080\n-j\nACCEPT\n"
    );
    assert_eq!(result.resource, "firewall");
    assert_eq!(result.generation, 7);
    assert_eq!(result.peer_uid, unsafe { libc::geteuid() });
    assert_eq!(fixture.intent(id).2, "executed");
    assert_eq!(
        audit::list_pending_outbox(&fixture.pool, 10).unwrap()[0].outcome,
        "success"
    );
    // These handlers call execute (no audit wrapper), and must use the same transport.
    for path in [
        "/api/v1/service/list",
        "/api/v1/firewall/rules",
        "/api/v1/firewall/status",
    ] {
        let response = http::call_service(
            &app,
            http::TestRequest::get()
                .uri(path)
                .insert_header(("Authorization", format!("Bearer {}", fixture.admin)))
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
    }
    stop_binary(&mut binary).await;
    let mut binary = fixture.binary(None).await;
    assert_eq!(fixture.client().inspect(id).await.unwrap().unwrap(), result);
    stop_binary(&mut binary).await;
}

async fn stop_binary(child: &mut tokio::process::Child) {
    assert_eq!(
        unsafe { libc::kill(child.id().unwrap() as i32, libc::SIGTERM) },
        0
    );
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(5), child.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
}

#[actix_web::test]
async fn socket_failure_never_falls_back_even_when_local_commands_would_succeed() {
    let _lock = ENV_LOCK.lock().await;
    let fixture = Fixture::new("exit 0");
    let _env = fixture.environment(); // deliberately do not start a runner
    let marker = fixture.dir.path().join("local-fallback");
    for command in ["systemctl", "iptables", "ufw"] {
        let path = fixture.dir.path().join(command);
        fs::write(
            &path,
            format!("#!/bin/sh\necho bypass >> '{}'\nexit 0\n", marker.display()),
        )
        .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let _path = Environment::set(&[("PATH", Some(fixture.dir.path().to_str().unwrap()))]);
    let app = http::init_service(
        App::new()
            .app_data(web::Data::new(fixture.pool.clone()))
            .service(api::route::v1()),
    )
    .await;
    for (method, path, body) in [
        ("POST", "/api/v1/service/demo.service/start", json!({})),
        ("GET", "/api/v1/service/demo.service/status", json!({})),
        ("GET", "/api/v1/service/list", json!({})),
        ("POST", "/api/v1/firewall/port", json!({"port":8080})),
        ("GET", "/api/v1/firewall/rules", json!({})),
        ("GET", "/api/v1/firewall/status", json!({})),
    ] {
        let response = http::call_service(
            &app,
            http::TestRequest::default()
                .method(method.parse().unwrap())
                .uri(path)
                .set_json(body)
                .insert_header(("Authorization", format!("Bearer {}", fixture.admin)))
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
        let body: Value = http::read_body_json(response).await;
        assert_eq!(body["runner_code"], "transport");
    }
    assert!(!marker.exists());
    let events = audit::list_pending_outbox(&fixture.pool, 10).unwrap();
    assert_eq!(events.len(), 3);
    assert!(events.iter().all(|event| event.outcome == "unknown"));
}

#[actix_web::test]
async fn stale_generation_and_peer_denial_keep_their_http_status() {
    use rust_panel::privileged::{protocol::OperationRequest, Action, SystemctlVerb};
    let _lock = ENV_LOCK.lock().await;
    let mut fixture = Fixture::new("exit 0");
    let _env = fixture.environment();
    let (stop, task) = fixture.serve();
    fixture
        .client()
        .apply(OperationRequest::new(
            "newer-epoch".into(),
            8,
            Action::Systemctl {
                verb: SystemctlVerb::Start,
                unit: Some("demo.service".into()),
            },
        ))
        .await
        .unwrap();
    let app = http::init_service(
        App::new()
            .app_data(web::Data::new(fixture.pool.clone()))
            .service(api::route::v1()),
    )
    .await;
    let response = http::call_service(
        &app,
        http::TestRequest::post()
            .uri("/api/v1/service/demo.service/start")
            .insert_header(("Authorization", format!("Bearer {}", fixture.admin)))
            .to_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body: Value = http::read_body_json(response).await;
    assert_eq!(body["runner_code"], "stale_generation");
    stop.send(()).unwrap();
    task.await.unwrap();
    fixture.policy.allowed_uids = BTreeSet::from([unsafe { libc::geteuid() } + 1]);
    let (stop, task) = fixture.serve();
    let response = http::call_service(
        &app,
        http::TestRequest::post()
            .uri("/api/v1/service/demo.service/start")
            .insert_header(("Authorization", format!("Bearer {}", fixture.admin)))
            .to_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body: Value = http::read_body_json(response).await;
    assert_eq!(body["runner_code"], "unauthorized");
    stop.send(()).unwrap();
    task.await.unwrap();
}

#[actix_web::test]
async fn audit_or_runner_journal_unavailable_refuses_host_effects() {
    let _lock = ENV_LOCK.lock().await;
    let fixture = Fixture::new("exit 0");
    let _env = fixture.environment();
    let mut binary = fixture.binary(Some(100)).await;
    let app = http::init_service(
        App::new()
            .app_data(web::Data::new(fixture.pool.clone()))
            .service(api::route::v1()),
    )
    .await;
    let response = http::call_service(
        &app,
        http::TestRequest::post()
            .uri("/api/v1/service/demo.service/start")
            .insert_header(("Authorization", format!("Bearer {}", fixture.admin)))
            .to_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body: Value = http::read_body_json(response).await;
    assert_eq!(body["runner_code"], "journal_unavailable");
    assert!(fixture
        .client()
        .inspect(body["operation_id"].as_str().unwrap())
        .await
        .unwrap()
        .is_none());
    fixture.pool.get().unwrap().batch_execute("CREATE TRIGGER reject_audit BEFORE INSERT ON audit_intents BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END;").unwrap();
    let response = http::call_service(
        &app,
        http::TestRequest::post()
            .uri("/api/v1/service/demo.service/start")
            .insert_header(("Authorization", format!("Bearer {}", fixture.admin)))
            .to_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        audit::list_pending_outbox(&fixture.pool, 10).unwrap().len(),
        1
    );
    assert_eq!(
        fs::metadata(fixture.dir.path().join("journal/operations.log"))
            .unwrap()
            .len(),
        0
    );
    stop_binary(&mut binary).await;
}

#[actix_web::test]
async fn required_or_socket_mode_closes_all_unmigrated_api_entry_points() {
    let _lock = ENV_LOCK.lock().await;
    let fixture = Fixture::new("exit 0");
    let _env = fixture.environment();
    let app = http::init_service(
        App::new()
            .app_data(web::Data::new(fixture.pool.clone()))
            .service(api::route::v1()),
    )
    .await;
    let inventory: Value =
        serde_json::from_slice(include_bytes!("../docs/runner-route-audit.json")).unwrap();
    for required_only in [false, true] {
        let _mode = if required_only {
            Environment::set(&[
                ("RP_RUNNER_SOCKET", None),
                ("RP_RUNNER_REQUIRED", Some("1")),
            ])
        } else {
            // Even REQUIRED=0 must not disable a configured socket mode.
            Environment::set(&[("RP_RUNNER_REQUIRED", Some("0"))])
        };
        for route in inventory
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["runner_mode"] == "closed")
        {
            let path = route["path"]
                .as_str()
                .unwrap()
                .replace("{id}", "test-id")
                .replace("{name}", "test-name")
                .replace("{domain}", "example.invalid")
                .replace("{pid}", "2147483647");
            // One harmless superset satisfies each legacy JSON extractor; the guard
            // must run before interpreting values or performing any host work.
            let response = http::call_service(&app, http::TestRequest::default()
                .method(route["method"].as_str().unwrap().parse().unwrap()).uri(&path)
                .set_json(json!({"name":"test-name", "image":"test-image", "software":"invalid-no-install",
                    "cmd": if route["handler"] == "docker::create_container" { json!(["true"]) } else { json!("true") }, "container_id":"test-id", "email":"test@example.invalid", "domains":["example.invalid"],
                    "domain":"example.invalid", "site_name":"test-name", "server_name":"example.invalid", "root":"/nonexistent",
                    "path":"/nonexistent", "content":"test", "cert":"invalid", "key":"invalid"}))
                .insert_header(("Authorization", format!("Bearer {}", fixture.admin))).to_request()).await;
            let expected = if required_only {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::NOT_IMPLEMENTED
            };
            assert_eq!(response.status(), expected, "{} {path}", route["handler"]);
            let body: Value = http::read_body_json(response).await;
            assert_eq!(body["success"], false);
            assert!(body["message"]
                .as_str()
                .unwrap()
                .contains(if required_only {
                    "RP_RUNNER_SOCKET"
                } else {
                    "disabled in runner mode"
                }));
        }
    }
    assert!(audit::list_pending_outbox(&fixture.pool, 10)
        .unwrap()
        .is_empty());
    assert!(!fixture.dir.path().join("journal").exists());
}

#[actix_web::test]
async fn required_mode_missing_socket_refuses_all_migrated_actions() {
    let _lock = ENV_LOCK.lock().await;
    let fixture = Fixture::new("exit 0");
    let _env = Environment::set(&[
        ("RP_RUNNER_REQUIRED", Some("1")),
        ("RP_RUNNER_SOCKET", None),
    ]);
    let app = http::init_service(
        App::new()
            .app_data(web::Data::new(fixture.pool.clone()))
            .service(api::route::v1()),
    )
    .await;
    for (method, path, body) in [
        ("POST", "/api/v1/service/demo.service/start", json!({})),
        ("GET", "/api/v1/service/list", json!({})),
        ("POST", "/api/v1/firewall/port", json!({"port":8080})),
        ("GET", "/api/v1/firewall/status", json!({})),
    ] {
        let response = http::call_service(
            &app,
            http::TestRequest::default()
                .method(method.parse().unwrap())
                .uri(path)
                .set_json(body)
                .insert_header(("Authorization", format!("Bearer {}", fixture.admin)))
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
    }
    assert!(!fixture.dir.path().join("journal").exists());
}

#[test]
fn invalid_runner_configuration_fails_before_panel_bootstrap() {
    for (socket, uid, generation) in [
        (None, "0", "1"),
        (Some("relative.sock"), "0", "1"),
        (Some("/tmp/unused-runner.sock"), "bad", "1"),
        (Some("/tmp/unused-runner.sock"), "0", "0"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_panel"));
        command
            .current_dir(dir.path())
            .env("RP_RUNNER_REQUIRED", "1")
            .env("RP_RUNNER_UID", uid)
            .env("RP_RUNNER_GENERATION", generation);
        match socket {
            Some(path) => {
                command.env("RP_RUNNER_SOCKET", path);
            }
            None => {
                command.env_remove("RP_RUNNER_SOCKET");
            }
        }
        let output = command.output().unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("RP_RUNNER_"));
        assert!(!dir.path().join("data.db3").exists());
        assert!(!dir.path().join("runtime/bootstrap-admin.txt").exists());
    }
}

#[actix_web::test]
async fn lost_apply_ack_is_inspected_without_repeating_the_action() {
    use rust_panel::privileged::protocol::{
        read_frame, write_frame, Hello, Request, Response, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES,
    };
    use tokio::net::{UnixListener, UnixStream};
    let _lock = ENV_LOCK.lock().await;
    let fixture = Fixture::new("exit 0");
    let marker = fixture.dir.path().join("effects");
    fs::write(
        fixture.dir.path().join("host-command"),
        format!("#!/bin/sh\necho effect >> '{}'\n", marker.display()),
    )
    .unwrap();
    let _env = fixture.environment();
    let (stop, task) = fixture.serve();
    let proxy_path = fixture.dir.path().join("proxy.sock");
    let proxy = UnixListener::bind(&proxy_path).unwrap();
    let backend = fixture.dir.path().join("runner.sock");
    let relay = tokio::spawn(async move {
        // Real transport fault: forward handshake + apply, consume but lose its ack.
        let (mut panel, _) = proxy.accept().await.unwrap();
        let mut runner = UnixStream::connect(&backend).await.unwrap();
        let hello: Hello = read_frame(&mut panel, MAX_REQUEST_BYTES).await.unwrap();
        write_frame(&mut runner, &hello, MAX_REQUEST_BYTES)
            .await
            .unwrap();
        let hello: Response = read_frame(&mut runner, MAX_RESPONSE_BYTES).await.unwrap();
        write_frame(&mut panel, &hello, MAX_RESPONSE_BYTES)
            .await
            .unwrap();
        let request: Request = read_frame(&mut panel, MAX_REQUEST_BYTES).await.unwrap();
        assert!(matches!(
            request.command,
            rust_panel::privileged::protocol::Command::Apply(_)
        ));
        write_frame(&mut runner, &request, MAX_REQUEST_BYTES)
            .await
            .unwrap();
        let _: Response = read_frame(&mut runner, MAX_RESPONSE_BYTES).await.unwrap();
        drop(panel);
        drop(runner);
        // The only recovery request must be read-only inspect, never another apply.
        let (mut panel, _) = proxy.accept().await.unwrap();
        let mut runner = UnixStream::connect(&backend).await.unwrap();
        let hello: Hello = read_frame(&mut panel, MAX_REQUEST_BYTES).await.unwrap();
        write_frame(&mut runner, &hello, MAX_REQUEST_BYTES)
            .await
            .unwrap();
        let hello: Response = read_frame(&mut runner, MAX_RESPONSE_BYTES).await.unwrap();
        write_frame(&mut panel, &hello, MAX_RESPONSE_BYTES)
            .await
            .unwrap();
        let request: Request = read_frame(&mut panel, MAX_REQUEST_BYTES).await.unwrap();
        assert!(matches!(
            request.command,
            rust_panel::privileged::protocol::Command::Inspect { .. }
        ));
        write_frame(&mut runner, &request, MAX_REQUEST_BYTES)
            .await
            .unwrap();
        let result: Response = read_frame(&mut runner, MAX_RESPONSE_BYTES).await.unwrap();
        write_frame(&mut panel, &result, MAX_RESPONSE_BYTES)
            .await
            .unwrap();
    });
    let _proxy = Environment::set(&[("RP_RUNNER_SOCKET", Some(proxy_path.to_str().unwrap()))]);
    let app = http::init_service(
        App::new()
            .app_data(web::Data::new(fixture.pool.clone()))
            .service(api::route::v1()),
    )
    .await;
    let response = http::call_service(
        &app,
        http::TestRequest::post()
            .uri("/api/v1/service/demo.service/restart")
            .insert_header(("Authorization", format!("Bearer {}", fixture.admin)))
            .to_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = http::read_body_json(response).await;
    let id = body["data"]["operation_id"].as_str().unwrap();
    assert_eq!(
        fixture.client().inspect(id).await.unwrap().unwrap().state,
        OperationState::Succeeded
    );
    assert_eq!(fixture.intent(id).2, "executed");
    assert_eq!(fs::read_to_string(marker).unwrap(), "effect\n");
    relay.await.unwrap();
    stop.send(()).unwrap();
    task.await.unwrap();
}
