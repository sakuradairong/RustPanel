#![cfg(target_os = "linux")]
use actix_web::{http::StatusCode, test as http, web, App};
use diesel::{connection::SimpleConnection, r2d2::ConnectionManager, SqliteConnection};
use rust_panel::{
    api::{self, auth::generate_jwt},
    repository::migrations,
    service::{db::DBPool, sessions},
};
use serde_json::{json, Value};
use std::{fs, sync::Once, time::Duration};

struct Fixture {
    dir: tempfile::TempDir,
    pool: DBPool,
    admin: String,
    viewer: String,
}
impl Fixture {
    fn new() -> Self {
        static INIT: Once = Once::new();
        INIT.call_once(|| {
            std::env::set_var("RP_SECRET_KEY", "slice7-signing-key-at-least-32-bytes-long");
            std::env::set_var(
                "RP_SESSION_KEY",
                "slice7-session-key-at-least-64-bytes-and-independent-value-xxxxxxxxx",
            );
        });
        let dir = tempfile::tempdir().unwrap();
        let pool = DBPool::builder()
            .connection_customizer(Box::new(rust_panel::service::db::ConnectionOptions))
            .max_size(3)
            .connection_timeout(Duration::from_millis(500))
            .build(ConnectionManager::<SqliteConnection>::new(
                dir.path().join("control.db").to_str().unwrap(),
            ))
            .unwrap();
        migrations::migrate(&pool).unwrap();
        pool.get().unwrap().batch_execute("INSERT INTO rp_users(id,username,password,salt,authority,error_count,status,created_at,updated_at,password_algo,must_change_password,token_version) VALUES (1,'quota-admin','hash','','admin',0,0,'2026-11-30 00:00:00','2026-11-30 00:00:00','argon2id',0,0),(2,'quota-viewer','hash','','user',0,0,'2026-11-30 00:00:00','2026-11-30 00:00:00','argon2id',0,0); INSERT INTO user_roles VALUES(1,1),(2,3);").unwrap();
        let token = |id| {
            let s =
                sessions::create_session(&mut pool.get().unwrap(), id, 3600, None, None).unwrap();
            generate_jwt(id, &s.jti, 0, s.expires_at_unix).unwrap()
        };
        let admin = token(1);
        let viewer = token(2);
        Self {
            dir,
            pool,
            admin,
            viewer,
        }
    }
}

#[actix_web::test]
async fn metrics_require_operations_permission_and_expose_only_aggregate_numbers() {
    let f = Fixture::new();
    let app = http::init_service(
        App::new()
            .app_data(web::Data::new(f.pool.clone()))
            .service(api::route::v1()),
    )
    .await;
    for (token, status) in [
        ("", StatusCode::UNAUTHORIZED),
        (f.viewer.as_str(), StatusCode::FORBIDDEN),
        (f.admin.as_str(), StatusCode::OK),
    ] {
        let response = http::call_service(
            &app,
            http::TestRequest::get()
                .uri("/api/v1/system/metrics")
                .insert_header(("Authorization", format!("Bearer {token}")))
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), status);
        if status == StatusCode::OK {
            let value: Value = http::read_body_json(response).await;
            assert!(value["requests_total"].as_u64().unwrap() >= 2);
            assert!(value["request_duration_us_total"].as_u64().unwrap() > 0);
            assert!(value.as_object().unwrap().values().all(Value::is_number));
            for key in [
                "requests_total",
                "request_duration_us_total",
                "queued_jobs",
                "lease_expired_total",
                "runner_rejected_total",
                "backup_failed_total",
                "sse_active",
                "sse_dropped_total",
                "overload_rejected_total",
            ] {
                assert!(value[key].is_number(), "{key}");
            }
            for secret in ["quota-admin", "quota-viewer", "127.0.0.1", f.admin.as_str()] {
                assert!(!value.to_string().contains(secret));
            }
        }
    }
}

#[actix_web::test]
async fn password_capacity_rejects_change_before_verification_and_recovers() {
    use rust_panel::limits::{Quotas, Runtime};
    let f = Fixture::new();
    let runtime = Runtime::new(Quotas {
        max_password_tasks: 1,
        ..Default::default()
    })
    .unwrap();
    let app = http::init_service(
        App::new()
            .app_data(web::Data::new(f.pool.clone()))
            .app_data(web::Data::from(runtime.clone()))
            .service(api::route::v1()),
    )
    .await;
    let permit = runtime.password_permit().unwrap();
    let request = || {
        http::TestRequest::post()
            .uri("/api/v1/user/change-password")
            .insert_header(("Authorization", format!("Bearer {}", f.admin)))
            .set_json(json!({"current_password":"wrong","new_password":"new-password"}))
            .to_request()
    };
    let response = http::call_service(&app, request()).await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        rust_panel::limits::read(&runtime.metrics.password_rejected_total),
        1
    );
    drop(permit);
    assert_ne!(
        http::call_service(&app, request()).await.status(),
        StatusCode::TOO_MANY_REQUESTS
    );
}

use rust_panel::{
    changes::{ApplyInput, Changes, PreviewInput},
    limits::{Quotas, Runtime},
    privileged::{
        journal::DEFAULT_JOURNAL_BYTES,
        policy::RunnerPolicy,
        socket::{RunnerClient, RunnerServer},
    },
};
use std::{os::unix::fs::PermissionsExt, sync::Arc};
impl Fixture {
    fn engine(&self, runtime: Arc<Runtime>) -> (Changes, tokio::task::JoinHandle<()>) {
        let exe = self.dir.path().join("systemctl");
        fs::write(&exe, "#!/bin/sh\nprintf 'Id=demo.service\\nLoadState=loaded\\nActiveState=inactive\\nSubState=dead\\nInvocationID=fixture\\nStateChangeTimestampMonotonic=1\\nFragmentPath=/fixture/demo.service\\nUnitFileState=enabled\\nNeedDaemonReload=no\\n'\n").unwrap();
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o700)).unwrap();
        let policy = RunnerPolicy {
            nginx: None,
            compose: None,
            allowed_uids: [unsafe { libc::geteuid() }].into(),
            executables: ["start", "status"]
                .into_iter()
                .map(|v| (format!("systemctl.{v}"), exe.clone()))
                .collect(),
            resources: ["service:demo.service".into()].into(),
            known_units: ["demo.service".into()].into(),
        };
        let socket = self.dir.path().join("runner.sock");
        let server = RunnerServer::bind(
            &socket,
            policy,
            &self.dir.path().join("journal"),
            DEFAULT_JOURNAL_BYTES,
            None,
        )
        .unwrap();
        let task = tokio::spawn(async move { server.serve(std::future::pending()).await.unwrap() });
        (
            Changes::with_runtime(
                self.pool.clone(),
                RunnerClient::new(socket).with_server_uid(unsafe { libc::geteuid() }),
                runtime,
            )
            .unwrap(),
            task,
        )
    }
}
async fn plan(e: &Changes) -> ApplyInput {
    let p = e
        .preview(
            1,
            PreviewInput {
                resource_id: "demo.service".into(),
                action_kind: "start".into(),
            },
        )
        .await
        .unwrap();
    ApplyInput {
        plan_id: p.plan_id,
        plan_hash: p.plan_hash,
        idempotency_key: format!("key-{}", rand::random::<u64>()),
    }
}
#[actix_web::test]
async fn queue_full_apply_is_429_atomic_and_idempotent_replay_still_works() {
    let f = Fixture::new();
    let runtime = Runtime::new(Quotas {
        max_queued_jobs: 1,
        ..Default::default()
    })
    .unwrap();
    let (e, task) = f.engine(runtime.clone());
    let first = plan(&e).await;
    let second = plan(&e).await;
    let job = e.apply(1, first.clone()).await.unwrap();
    let app = http::init_service(
        App::new()
            .app_data(web::Data::new(f.pool.clone()))
            .app_data(web::Data::new(e.clone()))
            .service(api::route::v1()),
    )
    .await;
    let response=http::call_service(&app,http::TestRequest::post().uri("/api/v1/changes/apply").insert_header(("Authorization",format!("Bearer {}",f.admin))).set_json(json!({"plan_id":second.plan_id,"plan_hash":second.plan_hash,"idempotency_key":second.idempotency_key})).to_request()).await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(e.apply(1, first).await.unwrap().job_id, job.job_id);
    assert_eq!(
        rust_panel::limits::read(&runtime.metrics.queue_rejected_total),
        1
    );
    e.cancel(1, job.job_id).await.unwrap();
    // Rejected plan remains applicable, with no orphan change, intent or lease.
    assert!(e.apply(1, second).await.is_ok());
    task.abort();
}
#[actix_web::test]
async fn audit_capacity_reserves_pending_intents_and_never_purges_undelivered_results() {
    use rust_panel::audit::{self, IntentSpec, Outcome};
    let f = Fixture::new();
    let runtime = Runtime::new(Quotas {
        max_audit_backlog: 1,
        ..Default::default()
    })
    .unwrap();
    let (e, task) = f.engine(runtime.clone());
    let intent = audit::begin_intent(
        &f.pool,
        IntentSpec {
            operation_id: "pending".into(),
            actor_id: Some(1),
            request_id: None,
            action: "test.write".into(),
            resource: None,
            params: json!({}),
            ip: None,
        },
    )
    .unwrap();
    let input = plan(&e).await;
    assert_eq!(e.apply(1, input.clone()).await.unwrap_err().status, 503);
    audit::complete_intent(&f.pool, &intent, Outcome::Success, None, json!({}), None).unwrap();
    f.pool.get().unwrap().batch_execute("UPDATE audit_intents SET created_at='2000-01-01 00:00:00'; UPDATE audit_events SET created_at='2000-01-01 00:00:00'; UPDATE audit_outbox SET created_at='2000-01-01 00:00:00'").unwrap();
    assert_eq!(audit::purge_audit(&f.pool, 90).unwrap(), 0);
    let pending = audit::list_pending_outbox(&f.pool, 10).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(e.apply(1, input.clone()).await.unwrap_err().status, 503);
    assert_eq!(
        rust_panel::limits::read(&runtime.metrics.audit_rejected_total),
        2
    );
    audit::mark_outbox_delivered(&f.pool, pending[0].id).unwrap();
    assert_eq!(audit::purge_audit(&f.pool, 90).unwrap(), 3);
    assert!(e.apply(1, input).await.is_ok());
    task.abort();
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
fn rotate(f: &Fixture, dry: bool) -> std::process::Output {
    let db = f.dir.path().join("control.db");
    let old = f.dir.path().join("old.key");
    let new = f.dir.path().join("new.key");
    let mut args = vec![
        "secrets",
        "rotate-kek",
        "--db",
        db.to_str().unwrap(),
        "--old-kek",
        old.to_str().unwrap(),
        "--old-key-id",
        "business-v1",
        "--new-kek",
        new.to_str().unwrap(),
        "--new-key-id",
        "business-v2",
    ];
    if dry {
        args.push("--dry-run");
    }
    rp(&args)
}
fn keys(
    f: &Fixture,
) -> (
    rust_panel::secrets::MasterKey,
    rust_panel::secrets::MasterKey,
) {
    for (name, hex) in [("old.key", "29"), ("new.key", "37")] {
        let p = f.dir.path().join(name);
        fs::write(&p, hex.repeat(32)).unwrap();
        fs::set_permissions(p, fs::Permissions::from_mode(0o600)).unwrap();
    }
    (
        rust_panel::secrets::MasterKey::from_bytes([0x29; 32], "business-v1"),
        rust_panel::secrets::MasterKey::from_bytes([0x37; 32], "business-v2"),
    )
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

#[actix_web::test]
async fn offline_rotation_of_business_pg_tls_secrets_preserves_ciphertext_and_restores_with_new_key(
) {
    use rust_panel::secrets::{decrypt_guarded, load_record};
    let f = Fixture::new();
    let (old, new) = keys(&f);
    let app = http::init_service(
        App::new()
            .app_data(web::Data::new(f.pool.clone()))
            .app_data(web::Data::new(old.clone()))
            .service(api::route::v1()),
    )
    .await;
    let (cert, key) = certificate();
    let mut refs = Vec::new();
    for (uri, body) in [
        (
            "/api/v1/compose/demo/credentials",
            json!({"password":"real-business-pg-password"}),
        ),
        (
            "/api/v1/ssl/upload",
            json!({"name":"rotation-tls","cert":cert,"key":key}),
        ),
    ] {
        let response = http::call_service(
            &app,
            http::TestRequest::post()
                .uri(uri)
                .insert_header(("Authorization", format!("Bearer {}", f.admin)))
                .set_json(body)
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let value: Value = http::read_body_json(response).await;
        refs.push(value["secret_ref"].as_str().unwrap().to_owned());
    }
    let before: Vec<_> = refs
        .iter()
        .map(|r| load_record(&mut f.pool.get().unwrap(), r).unwrap())
        .collect();
    let db = f.dir.path().join("control.db");
    let bytes = fs::read(&db).unwrap();
    assert_eq!(successful(rotate(&f, true))["secrets_verified"], 2);
    assert_eq!(fs::read(&db).unwrap(), bytes);
    let lock = rust_panel::maintenance::MaintenanceLock::shared(&db).unwrap();
    assert!(!rotate(&f, false).status.success());
    assert_eq!(fs::read(&db).unwrap(), bytes);
    drop(lock);
    assert_eq!(successful(rotate(&f, false))["secrets_rotated"], 2);
    for record in before {
        let after = load_record(&mut f.pool.get().unwrap(), &record.name).unwrap();
        assert_eq!(after.sealed.ciphertext, record.sealed.ciphertext);
        assert_eq!(after.sealed.nonce, record.sealed.nonce);
        assert_ne!(after.sealed.wrapped_dek, record.sealed.wrapped_dek);
        assert!(decrypt_guarded(&old, &after.purpose, &after.name, &after.sealed).is_err());
        assert_eq!(
            *decrypt_guarded(&new, &after.purpose, &after.name, &after.sealed).unwrap(),
            *decrypt_guarded(&old, &record.purpose, &record.name, &record.sealed).unwrap()
        );
    }
    let out = tempfile::tempdir().unwrap();
    let backup = out.path().join("backup");
    let target = out.path().join("drill");
    successful(rp(&[
        "backup",
        "create",
        "--db",
        db.to_str().unwrap(),
        "--out",
        backup.to_str().unwrap(),
    ]));
    let failed = rp(&[
        "backup",
        "restore-drill",
        "--backup",
        backup.to_str().unwrap(),
        "--target",
        target.to_str().unwrap(),
        "--kek-file",
        f.dir.path().join("old.key").to_str().unwrap(),
    ]);
    assert!(!failed.status.success());
    assert!(!target.exists());
    successful(rp(&[
        "backup",
        "restore-drill",
        "--backup",
        backup.to_str().unwrap(),
        "--target",
        target.to_str().unwrap(),
        "--kek-file",
        f.dir.path().join("new.key").to_str().unwrap(),
    ]));
}

macro_rules! ticket {
    ($app:expr,$token:expr,$stream:expr) => {{
        let r=http::call_service(&$app,http::TestRequest::post().uri(&format!("/api/v1/{}/tickets",$stream))
            .insert_header(("Authorization",format!("Bearer {}",$token))).set_json(json!({"stream":$stream})).to_request()).await;
        assert_eq!(r.status(),StatusCode::OK);
        let v:Value=http::read_body_json(r).await; v["data"]["ticket"].as_str().unwrap().to_owned()
    }};
}
async fn chunk(body: &mut std::pin::Pin<Box<actix_web::body::BoxBody>>) -> Option<String> {
    use actix_web::body::MessageBody;
    tokio::time::timeout(
        Duration::from_secs(4),
        futures_util::future::poll_fn(|cx| body.as_mut().poll_next(cx)),
    )
    .await
    .unwrap()
    .map(|b| String::from_utf8(b.unwrap().to_vec()).unwrap())
}
#[actix_web::test]
async fn jobs_tickets_are_single_use_stream_bound_and_resume_durable_events_by_cursor() {
    let f = Fixture::new();
    let runtime = Runtime::new(Quotas {
        sse_poll_ms: 20,
        ..Default::default()
    })
    .unwrap();
    let (e, task) = f.engine(runtime.clone());
    let j = e.apply(1, plan(&e).await).await.unwrap();
    let app = http::init_service(
        App::new()
            .app_data(web::Data::new(f.pool.clone()))
            .app_data(web::Data::new(e.clone()))
            .app_data(web::Data::from(runtime.clone()))
            .service(api::route::v1()),
    )
    .await;
    let url = format!("/api/v1/jobs/{}/events/stream", j.job_id);
    let token_query = http::call_service(
        &app,
        http::TestRequest::get()
            .uri(&format!("{url}?token={}", f.admin))
            .to_request(),
    )
    .await;
    assert_eq!(token_query.status(), StatusCode::UNAUTHORIZED);
    let monitor = ticket!(app, f.admin, "monitor");
    assert_eq!(
        http::call_service(
            &app,
            http::TestRequest::get()
                .uri(&format!("{url}?ticket={monitor}"))
                .to_request()
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    let t = ticket!(app, f.admin, "jobs");
    assert_eq!(
        http::call_service(
            &app,
            http::TestRequest::get()
                .uri(&format!("/api/v1/monitor?ticket={t}"))
                .to_request()
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    let response = http::call_service(
        &app,
        http::TestRequest::get()
            .uri(&format!("{url}?ticket={t}"))
            .to_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut body = Box::pin(response.into_body());
    let first = chunk(&mut body).await.unwrap();
    assert!(first.contains("\"state\":\"queued\""));
    let cursor: i64 = first
        .lines()
        .find_map(|l| l.strip_prefix("id: "))
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        http::call_service(
            &app,
            http::TestRequest::get()
                .uri(&format!("{url}?ticket={t}"))
                .to_request()
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    drop(body);
    e.cancel(1, j.job_id.clone()).await.unwrap();
    for header in [false, true] {
        let t = ticket!(app, f.admin, "jobs");
        let mut req = http::TestRequest::get().uri(&format!(
            "{url}?ticket={t}&after_seq={}",
            if header { 0 } else { cursor }
        ));
        if header {
            req = req.insert_header(("Last-Event-ID", cursor.to_string()));
        }
        let response = http::call_service(&app, req.to_request()).await;
        assert_eq!(response.status(), StatusCode::OK);
        let mut body = Box::pin(response.into_body());
        let recovered = chunk(&mut body).await.unwrap();
        assert!(recovered.contains("\"state\":\"cancelled\""));
        assert!(!recovered.contains("\"state\":\"queued\""));
        let durable = e.get_job(1, j.job_id.clone()).await.unwrap();
        assert!(recovered.contains(&format!("id: {}", durable["events"][1]["sequence"])));
    }
    task.abort();
}

#[actix_web::test]
async fn sse_limits_are_shared_by_monitor_and_jobs_and_released_on_disconnect() {
    for (global, per_user) in [(2, 1), (1, 1)] {
        let f = Fixture::new();
        f.pool
            .get()
            .unwrap()
            .batch_execute("UPDATE user_roles SET role_id=1 WHERE user_id=2")
            .unwrap();
        let runtime = Runtime::new(Quotas {
            max_sse_connections: global,
            max_sse_per_user: per_user,
            sse_poll_ms: 100,
            ..Default::default()
        })
        .unwrap();
        let (e, task) = f.engine(runtime.clone());
        let j = e.apply(1, plan(&e).await).await.unwrap();
        let app = http::init_service(
            App::new()
                .app_data(web::Data::new(f.pool.clone()))
                .app_data(web::Data::from(runtime.clone()))
                .service(api::route::v1()),
        )
        .await;
        let t = ticket!(app, f.admin, "jobs");
        let response = http::call_service(
            &app,
            http::TestRequest::get()
                .uri(&format!(
                    "/api/v1/jobs/{}/events/stream?ticket={t}",
                    j.job_id
                ))
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let token = if global == 1 { &f.viewer } else { &f.admin };
        let mt = ticket!(app, token, "monitor");
        let denied = http::call_service(
            &app,
            http::TestRequest::get()
                .uri(&format!("/api/v1/monitor?ticket={mt}"))
                .to_request(),
        )
        .await;
        assert_eq!(denied.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(runtime.sse_active(), 1);
        assert_eq!(
            rust_panel::limits::read(&runtime.metrics.sse_rejected_total),
            1
        );
        drop(response);
        tokio::time::timeout(Duration::from_secs(2), async {
            while runtime.sse_active() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let t = ticket!(app, f.admin, "jobs");
        assert_eq!(
            http::call_service(
                &app,
                http::TestRequest::get()
                    .uri(&format!(
                        "/api/v1/jobs/{}/events/stream?ticket={t}",
                        j.job_id
                    ))
                    .to_request()
            )
            .await
            .status(),
            StatusCode::OK
        );
        task.abort();
    }
}
#[actix_web::test]
async fn slow_sse_consumer_is_dropped_and_can_replay_every_missed_sequence() {
    let f = Fixture::new();
    let runtime = Runtime::new(Quotas {
        sse_buffer_events: 1,
        sse_poll_ms: 20,
        ..Default::default()
    })
    .unwrap();
    let (e, task) = f.engine(runtime.clone());
    let j = e.apply(1, plan(&e).await).await.unwrap();
    let app = http::init_service(
        App::new()
            .app_data(web::Data::new(f.pool.clone()))
            .app_data(web::Data::from(runtime.clone()))
            .service(api::route::v1()),
    )
    .await;
    let url = format!("/api/v1/jobs/{}/events/stream", j.job_id);
    let t = ticket!(app, f.admin, "jobs");
    let response = http::call_service(
        &app,
        http::TestRequest::get()
            .uri(&format!("{url}?ticket={t}"))
            .to_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    // Do not read the HTTP body. A persisted transition overruns the one-event buffer.
    e.cancel(1, j.job_id.clone()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while rust_panel::limits::read(&runtime.metrics.sse_dropped_total) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        runtime.sse_active(),
        1,
        "unreleased HTTP buffers still occupy admission"
    );
    let mut body = Box::pin(response.into_body());
    assert!(chunk(&mut body).await.is_none());
    assert_eq!(runtime.sse_active(), 0);
    assert_eq!(
        rust_panel::limits::read(&runtime.metrics.sse_dropped_total),
        1
    );
    let t = ticket!(app, f.admin, "jobs");
    let response = http::call_service(
        &app,
        http::TestRequest::get()
            .uri(&format!("{url}?ticket={t}&after_seq=0"))
            .to_request(),
    )
    .await;
    let mut body = Box::pin(response.into_body());
    let durable = e.get_job(1, j.job_id.clone()).await.unwrap();
    for event in durable["events"].as_array().unwrap() {
        let value = chunk(&mut body).await.unwrap();
        assert!(value.contains(&format!("id: {}", event["sequence"])));
    }
    task.abort();
}
#[actix_web::test]
async fn disabled_account_revoked_session_or_permission_loss_closes_jobs_stream() {
    for mutation in [
        "UPDATE rp_users SET status=-1 WHERE id=1",
        "UPDATE sessions SET revoked_at='2026-11-30 00:00:00'",
        "DELETE FROM user_roles WHERE user_id=1",
    ] {
        let f = Fixture::new();
        let runtime = Runtime::new(Quotas {
            sse_poll_ms: 20,
            ..Default::default()
        })
        .unwrap();
        let (e, task) = f.engine(runtime.clone());
        let j = e.apply(1, plan(&e).await).await.unwrap();
        let app = http::init_service(
            App::new()
                .app_data(web::Data::new(f.pool.clone()))
                .app_data(web::Data::from(runtime.clone()))
                .service(api::route::v1()),
        )
        .await;
        let t = ticket!(app, f.admin, "jobs");
        let response = http::call_service(
            &app,
            http::TestRequest::get()
                .uri(&format!(
                    "/api/v1/jobs/{}/events/stream?ticket={t}",
                    j.job_id
                ))
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let mut body = Box::pin(response.into_body());
        assert!(chunk(&mut body).await.unwrap().contains("event: job"));
        f.pool.get().unwrap().batch_execute(mutation).unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while chunk(&mut body).await.is_some() {}
        })
        .await
        .unwrap();
        assert_eq!(runtime.sse_active(), 0);
        task.abort();
    }
}

#[actix_web::test]
async fn login_argon_admission_uses_the_same_quota_as_password_change() {
    let f = Fixture::new();
    let runtime = Runtime::new(Quotas {
        max_password_tasks: 1,
        ..Default::default()
    })
    .unwrap();
    let app = http::init_service(
        App::new()
            .app_data(web::Data::new(f.pool.clone()))
            .app_data(web::Data::from(runtime.clone()))
            .service(api::route::v1()),
    )
    .await;
    let permit = runtime.password_permit().unwrap();
    let timestamp = chrono::Utc::now().timestamp_millis();
    let dir = &rust_panel::service::global::CONF.app.security_dir;
    let iv = rust_panel::common::fun::md5(dir.clone());
    let key = rust_panel::common::fun::md5(format!("{dir}{timestamp}{iv}"));
    let encrypt = |plain| gmsm::sm4::sm4_cbc_encrypt_hex(plain, &key, &iv);
    let response=http::call_service(&app,http::TestRequest::post().uri(&format!("/api/v1/login/sign/{dir}"))
        .set_json(json!({"username":encrypt("quota-admin"),"password":encrypt("candidate-password"),"timestamp":timestamp})).to_request()).await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        rust_panel::limits::read(&runtime.metrics.password_rejected_total),
        1
    );
    drop(permit);
    assert!(runtime.password_permit().is_ok());
}
fn db_bytes(f: &Fixture) -> Vec<(String, Vec<u8>)> {
    [
        "control.db",
        "control.db-wal",
        "control.db-shm",
        "control.db-journal",
    ]
    .iter()
    .filter_map(|n| {
        fs::read(f.dir.path().join(n))
            .ok()
            .map(|b| (n.to_string(), b))
    })
    .collect()
}
#[test]
fn rotation_wrong_key_mixed_ids_or_corrupt_last_row_leave_main_and_wal_byte_identical() {
    use rust_panel::secrets::put_secret;
    for mutation in ["UPDATE secrets SET ciphertext=x'010203' WHERE name='second'", "UPDATE secrets SET wrap_nonce=x'01' WHERE name='second'",
        "UPDATE secrets SET id=-9223372036854775808,ciphertext=x'010203' WHERE name='second'", "UPDATE secrets SET wrapped_dek=x'01' WHERE name='second'", "INSERT INTO secret_keys(key_id,created_at) VALUES('foreign','2026-11-30'); UPDATE secrets SET key_id='foreign' WHERE name='second'", "wrong-kek"] {
        let f=Fixture::new(); let (old,_)=keys(&f);
        let wal=rusqlite::Connection::open(f.dir.path().join("control.db")).unwrap();
        wal.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;").unwrap();
        put_secret(&mut f.pool.get().unwrap(),&old,"postgres","first",b"private-pg-value").unwrap();
        put_secret(&mut f.pool.get().unwrap(),&old,"tls","second",b"private-tls-value").unwrap();
        if mutation=="wrong-kek" {fs::write(f.dir.path().join("old.key"),"42".repeat(32)).unwrap();} else {f.pool.get().unwrap().batch_execute(mutation).unwrap();}
        let before=db_bytes(&f);
        for dry in [true,false] {
            let response=rotate(&f,dry); assert!(!response.status.success(),"{mutation}");
            let output=format!("{}{}",String::from_utf8_lossy(&response.stdout),String::from_utf8_lossy(&response.stderr));
            for secret in ["private-pg-value","private-tls-value", &"29".repeat(32),&"37".repeat(32),&"42".repeat(32)] {assert!(!output.contains(secret));}
            assert_eq!(db_bytes(&f),before,"{mutation}; dry={dry}");
        }
    }
}
#[test]
fn quota_configuration_rejects_zero_unbounded_and_unknown_values() {
    for value in [
        json!({"max_password_tasks":0}),
        json!({"max_queued_jobs":10001}),
        json!({"sse_poll_ms":60000}),
        json!({"max_audit_backlog":0}),
    ] {
        let quotas: Quotas = serde_json::from_value(value).unwrap();
        assert!(Runtime::new(quotas).is_err());
    }
    assert!(serde_json::from_value::<Quotas>(json!({"max_queud_jobs":1})).is_err());
    assert!(Runtime::new(serde_json::from_value(json!({})).unwrap()).is_ok());
}

#[actix_web::test]
async fn invalid_cursors_and_unauthorized_job_streams_fail_before_opening_connections() {
    let f = Fixture::new();
    let runtime = Runtime::new(Quotas::default()).unwrap();
    let (e, task) = f.engine(runtime.clone());
    let j = e.apply(1, plan(&e).await).await.unwrap();
    let app = http::init_service(
        App::new()
            .app_data(web::Data::new(f.pool.clone()))
            .app_data(web::Data::from(runtime.clone()))
            .service(api::route::v1()),
    )
    .await;
    let denied = http::call_service(
        &app,
        http::TestRequest::post()
            .uri("/api/v1/jobs/tickets")
            .insert_header(("Authorization", format!("Bearer {}", f.viewer)))
            .set_json(json!({"stream":"jobs"}))
            .to_request(),
    )
    .await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let t = ticket!(app, f.admin, "jobs");
    for cursor in ["-1", "abc", "9223372036854775808", ""] {
        let response = http::call_service(
            &app,
            http::TestRequest::get()
                .uri(&format!(
                    "/api/v1/jobs/{}/events/stream?ticket={t}&after_seq={cursor}",
                    j.job_id
                ))
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
    assert_eq!(runtime.sse_active(), 0);
    let response = http::call_service(
        &app,
        http::TestRequest::get()
            .uri(&format!(
                "/api/v1/jobs/{}/events/stream?ticket={t}",
                j.job_id
            ))
            .to_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    drop(response);
    task.abort();
}
#[test]
fn failed_write_during_rotation_rolls_back_prior_rows_and_key_registration() {
    use rust_panel::secrets::put_secret;
    let f = Fixture::new();
    let (old, _) = keys(&f);
    for name in ["first", "second"] {
        put_secret(
            &mut f.pool.get().unwrap(),
            &old,
            "postgres",
            name,
            b"transaction-secret",
        )
        .unwrap();
    }
    f.pool.get().unwrap().batch_execute("CREATE TRIGGER fail_second_rotation BEFORE UPDATE ON secrets WHEN OLD.name='second' BEGIN SELECT RAISE(ABORT,'rotation fixture failure'); END;").unwrap();
    let before = db_bytes(&f);
    assert_eq!(successful(rotate(&f, true))["secrets_verified"], 2);
    assert!(!rotate(&f, false).status.success());
    assert_eq!(db_bytes(&f), before);
}
#[actix_web::test]
async fn lease_expiry_and_runner_refusal_metrics_count_actual_events_once() {
    let f = Fixture::new();
    let runtime = Runtime::new(Quotas::default()).unwrap();
    let (e, task) = f.engine(runtime.clone());
    // A real policy refusal over the runner socket, without executing a host action.
    assert!(e
        .preview(
            1,
            PreviewInput {
                resource_id: "forbidden.service".into(),
                action_kind: "start".into()
            }
        )
        .await
        .is_err());
    assert_eq!(
        rust_panel::limits::read(&runtime.metrics.runner_rejected_total),
        1
    );
    let j = e.apply(1, plan(&e).await).await.unwrap();
    f.pool.get().unwrap().batch_execute("UPDATE jobs SET state='running'; UPDATE resource_leases SET lease_expires_at=0 WHERE holder_job_id IS NOT NULL;").unwrap();
    e.recover_expired().await.unwrap();
    e.recover_expired().await.unwrap();
    assert_eq!(e.get_job(1, j.job_id).await.unwrap()["state"], "unknown");
    assert_eq!(
        rust_panel::limits::read(&runtime.metrics.lease_expired_total),
        1
    );
    task.abort();
}
#[test]
fn backup_failure_metrics_record_failed_checks_without_path_labels() {
    let runtime = rust_panel::limits::global();
    let before = rust_panel::limits::read(&runtime.metrics.backup_failed_total);
    let dir = tempfile::tempdir().unwrap();
    assert!(rust_panel::backup::check(&dir.path().join("missing-private-backup"), 11).is_err());
    assert_eq!(
        rust_panel::limits::read(&runtime.metrics.backup_failed_total),
        before + 1
    );
}
