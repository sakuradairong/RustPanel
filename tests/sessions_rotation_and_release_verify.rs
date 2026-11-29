#![cfg(target_os = "linux")]
use actix_web::{
    http::{Method, StatusCode},
    test as http, web, App,
};
use diesel::{connection::SimpleConnection, r2d2::ConnectionManager, SqliteConnection};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use rust_panel::{
    api::{
        self,
        auth::{generate_jwt, AuthUser},
    },
    repository::migrations,
    service::{db::DBPool, security::SecurityKeys, sessions},
};
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::Once,
    time::Duration,
};
use zeroize::Zeroizing;

const ACTIVE: &str = "slice8-active-signing-key-at-least-32-bytes";
const PREVIOUS: &str = "slice8-previous-signing-key-at-least-32-bytes";
const COOKIE_KEY: &str = "slice8-cookie-key-at-least-64-bytes-and-independent-of-both-signing-keys";
struct Fixture {
    _dir: tempfile::TempDir,
    pool: DBPool,
}
impl Fixture {
    fn new() -> Self {
        static INIT: Once = Once::new();
        INIT.call_once(|| {
            for (name, value) in [
                ("RP_SECRET_KEY", ACTIVE),
                ("RP_SECRET_KEY_ID", "new"),
                ("RP_SECRET_KEY_PREV", PREVIOUS),
                ("RP_SECRET_KEY_PREV_ID", "old"),
                ("RP_SESSION_KEY", COOKIE_KEY),
            ] {
                std::env::set_var(name, value);
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let pool = DBPool::builder()
            .max_size(4)
            .connection_timeout(Duration::from_secs(2))
            .connection_customizer(Box::new(rust_panel::service::db::ConnectionOptions))
            .build(ConnectionManager::<SqliteConnection>::new(
                dir.path().join("control.db").to_str().unwrap(),
            ))
            .unwrap();
        migrations::migrate(&pool).unwrap();
        pool.get().unwrap().batch_execute("INSERT INTO rp_users(id,username,password,salt,authority,error_count,status,created_at,updated_at,password_algo,must_change_password,token_version) VALUES
            (1,'admin','hash','','admin',0,0,'2026-11-30 00:00:00','2026-11-30 00:00:00','argon2id',0,0),
            (2,'alice','hash','','user',0,0,'2026-11-30 00:00:00','2026-11-30 00:00:00','argon2id',0,0),
            (3,'bob','hash','','user',0,0,'2026-11-30 00:00:00','2026-11-30 00:00:00','argon2id',0,0);
            INSERT INTO user_roles VALUES(1,1),(2,3),(3,3);").unwrap();
        Self { _dir: dir, pool }
    }
    fn session(&self, id: i32) -> (sessions::SessionRecord, String) {
        let s =
            sessions::create_session(&mut self.pool.get().unwrap(), id, 3600, None, None).unwrap();
        let token = generate_jwt(id, &s.jti, 0, s.expires_at_unix).unwrap();
        (s, token)
    }
    fn actor(&self, s: &sessions::SessionRecord) -> AuthUser {
        AuthUser {
            id: s.user_id,
            username: "fixture".into(),
            authority: "user".into(),
            created_at: chrono::Utc::now().naive_utc(),
            jti: s.jti.clone(),
            must_change_password: false,
            token_version: 0,
            expires_at_unix: s.expires_at_unix,
        }
    }
}
fn claims(s: &sessions::SessionRecord) -> Value {
    json!({"sub":s.user_id.to_string(),"jti":s.jti,"iat":chrono::Utc::now().timestamp(),"exp":s.expires_at_unix,"ver":0})
}
fn signed(s: &sessions::SessionRecord, kid: Option<&str>, key: &str, alg: Algorithm) -> String {
    let mut h = Header::new(alg);
    h.kid = kid.map(str::to_owned);
    jsonwebtoken::encode(&h, &claims(s), &EncodingKey::from_secret(key.as_bytes())).unwrap()
}
macro_rules! request {
    ($app:expr,$method:expr,$url:expr,$token:expr) => {
        http::call_service(
            &$app,
            http::TestRequest::default()
                .method($method)
                .uri($url)
                .insert_header(("Authorization", format!("Bearer {}", $token)))
                .to_request(),
        )
        .await
    };
}

#[actix_web::test]
async fn jwt_window_selects_exact_kid_and_only_issues_active_key() {
    let f = Fixture::new();
    let (s, token) = f.session(2);
    let app = http::init_service(
        App::new()
            .app_data(web::Data::new(f.pool.clone()))
            .service(api::route::v1()),
    )
    .await;
    let old_keys = SecurityKeys::from_values(
        Zeroizing::new(PREVIOUS.into()),
        Zeroizing::new(COOKIE_KEY.into()),
        Some("old".into()),
        None,
        None,
    )
    .unwrap();
    let old = old_keys.issue(&claims(&s)).unwrap();
    assert_eq!(
        jsonwebtoken::decode_header(&token).unwrap().kid.as_deref(),
        Some("new")
    );
    for (token, status) in [
        (token, StatusCode::OK),
        (old, StatusCode::OK),
        (
            signed(&s, Some("unknown"), ACTIVE, Algorithm::HS256),
            StatusCode::UNAUTHORIZED,
        ),
        (
            signed(&s, Some("old"), ACTIVE, Algorithm::HS256),
            StatusCode::UNAUTHORIZED,
        ),
        (
            signed(&s, Some("new"), PREVIOUS, Algorithm::HS256),
            StatusCode::UNAUTHORIZED,
        ),
        (
            signed(&s, Some("new"), ACTIVE, Algorithm::HS384),
            StatusCode::UNAUTHORIZED,
        ),
        (signed(&s, None, ACTIVE, Algorithm::HS256), StatusCode::OK),
        (
            signed(&s, None, PREVIOUS, Algorithm::HS256),
            StatusCode::UNAUTHORIZED,
        ),
    ] {
        assert_eq!(
            request!(app, Method::GET, "/api/v1/sessions", token).status(),
            status
        );
    }
    let active_only = SecurityKeys::from_values(
        Zeroizing::new(ACTIVE.into()),
        Zeroizing::new(COOKIE_KEY.into()),
        Some("new".into()),
        None,
        None,
    )
    .unwrap();
    assert!(active_only
        .verify::<Value>(&signed(&s, Some("old"), PREVIOUS, Algorithm::HS256))
        .is_err());
}

#[test]
fn default_kids_are_stable_across_rotation_and_previous_validation_is_strict() {
    let old = SecurityKeys::from_values(
        Zeroizing::new(PREVIOUS.into()),
        Zeroizing::new(COOKIE_KEY.into()),
        None,
        None,
        None,
    )
    .unwrap();
    let new = SecurityKeys::from_values(
        Zeroizing::new(ACTIVE.into()),
        Zeroizing::new(COOKIE_KEY.into()),
        None,
        Some(Zeroizing::new(PREVIOUS.into())),
        None,
    )
    .unwrap();
    let payload = json!({"sub":"2","exp":chrono::Utc::now().timestamp()+60});
    let token = old.issue(&payload).unwrap();
    assert_eq!(new.verify::<Value>(&token).unwrap(), payload);
    assert_ne!(old.active_kid, new.active_kid);
    for previous in [
        "short",
        " whitespace-is-not-allowed-in-this-key",
        ACTIVE,
        COOKIE_KEY,
        "4e425cc46f42a4e01ee54a3a1e7db645e629621d",
        "749d93ea30bf13e0b4a07d8f8fe5aa488b6c83fc886a266dd2c80590026f7b49",
    ] {
        assert!(SecurityKeys::from_values(
            Zeroizing::new(ACTIVE.into()),
            Zeroizing::new(COOKIE_KEY.into()),
            None,
            Some(Zeroizing::new(previous.into())),
            None
        )
        .is_err());
    }
    for id in ["new", "", "with space", "../../key"] {
        assert!(SecurityKeys::from_values(
            Zeroizing::new(ACTIVE.into()),
            Zeroizing::new(COOKIE_KEY.into()),
            Some("new".into()),
            Some(Zeroizing::new(PREVIOUS.into())),
            Some(id.into())
        )
        .is_err());
    }
}

#[test]
fn invalid_previous_configuration_refuses_panel_start_before_database_creation() {
    for (previous, id) in [
        ("short", "old"),
        (ACTIVE, "old"),
        (COOKIE_KEY, "old"),
        (PREVIOUS, "new"),
        ("space in key is not allowed xxxxxxxxx", "old"),
        ("4e425cc46f42a4e01ee54a3a1e7db645e629621d", "old"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_panel"))
            .current_dir(dir.path())
            .env("RP_SECRET_KEY", ACTIVE)
            .env("RP_SECRET_KEY_ID", "new")
            .env("RP_SESSION_KEY", COOKIE_KEY)
            .env("RP_SECRET_KEY_PREV", previous)
            .env("RP_SECRET_KEY_PREV_ID", id)
            .output()
            .unwrap();
        assert!(!out.status.success());
        let diagnostic = String::from_utf8_lossy(&out.stderr);
        assert!(diagnostic.contains("RP_SECRET_KEY_PREV"));
        assert!(!diagnostic.contains(previous));
        assert!(!dir.path().join("data.db3").exists());
        assert!(!dir.path().join("runtime").exists());
    }
}

#[actix_web::test]
async fn sessions_list_contains_only_own_live_metadata_and_revocation_is_scoped() {
    let f = Fixture::new();
    let (a, alice) = f.session(2);
    let (other, other_token) = f.session(2);
    let (b, bob) = f.session(3);
    let (_, admin) = f.session(1);
    let expired = sessions::create_session(&mut f.pool.get().unwrap(), 2, -60, None, None).unwrap();
    let (revoked, _) = f.session(2);
    sessions::revoke_session(&mut f.pool.get().unwrap(), &revoked.jti).unwrap();
    let app = http::init_service(
        App::new()
            .app_data(web::Data::new(f.pool.clone()))
            .service(api::route::v1()),
    )
    .await;
    let response = request!(app, Method::GET, "/api/v1/sessions", alice);
    assert_eq!(response.status(), StatusCode::OK);
    let v: Value = http::read_body_json(response).await;
    let rows = v["data"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows.iter().filter(|r| r["current"] == true).count(), 1);
    assert!(rows.iter().all(|r| r["created_at"].is_string()
        && r["expires_at"].is_string()
        && r["jti"].as_str().unwrap().len() == 64));
    for secret in [&alice, &bob, &a.jti, &b.jti, &expired.jti, &revoked.jti] {
        assert!(!v.to_string().contains(secret));
    }
    let foreign = format!("/api/v1/sessions/{}", sessions::hash_jti(&b.jti));
    let unknown = format!("/api/v1/sessions/{}", "0".repeat(64));
    assert_eq!(
        request!(app, Method::DELETE, &foreign, alice).status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request!(app, Method::DELETE, &unknown, alice).status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request!(app, Method::GET, "/api/v1/sessions", bob).status(),
        StatusCode::OK
    );
    assert_eq!(
        request!(
            app,
            Method::DELETE,
            &format!("/api/v1/sessions/{}", sessions::hash_jti(&other.jti)),
            alice
        )
        .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        request!(app, Method::GET, "/api/v1/sessions", other_token).status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request!(app, Method::DELETE, &foreign, admin).status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        request!(app, Method::GET, "/api/v1/sessions", bob).status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request!(
            app,
            Method::DELETE,
            &format!("/api/v1/sessions/{}", sessions::hash_jti(&a.jti)),
            alice
        )
        .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        request!(app, Method::GET, "/api/v1/sessions", alice).status(),
        StatusCode::UNAUTHORIZED
    );
}

#[actix_web::test]
async fn rotation_replaces_protected_cookie_and_blocks_old_bearer_cookie_and_csrf() {
    let f = Fixture::new();
    let (old, token) = f.session(2);
    let app = http::init_service(
        App::new()
            .app_data(web::Data::new(f.pool.clone()))
            .wrap(
                actix_session::SessionMiddleware::builder(
                    actix_session::storage::CookieSessionStore::default(),
                    actix_web::cookie::Key::from(COOKIE_KEY.as_bytes()),
                )
                .cookie_name("rp_session".into())
                .build(),
            )
            .service(api::route::v1()),
    )
    .await;
    for url in [
        "/api/v1/sessions/rotate".to_owned(),
        format!("/api/v1/sessions/{}", sessions::hash_jti(&old.jti)),
    ] {
        let method = if url.ends_with("rotate") {
            Method::POST
        } else {
            Method::DELETE
        };
        for origin in [None, Some("https://attacker.invalid")] {
            let mut req = http::TestRequest::default()
                .method(method.clone())
                .uri(&url)
                .insert_header(("Host", "panel.test"))
                .insert_header(("Cookie", format!("token={token}")));
            if let Some(origin) = origin {
                req = req.insert_header(("Origin", origin));
            }
            assert_eq!(
                http::call_service(&app, req.to_request()).await.status(),
                StatusCode::FORBIDDEN
            );
        }
    }
    let response = http::call_service(
        &app,
        http::TestRequest::post()
            .uri("/api/v1/sessions/rotate")
            .insert_header(("Host", "panel.test"))
            .insert_header(("Origin", "https://panel.test"))
            .insert_header(("Cookie", format!("token={token}")))
            .to_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers().get("Cache-Control").unwrap(), "no-store");
    let cookie = response
        .response()
        .cookies()
        .find(|c| c.name() == "token")
        .unwrap()
        .into_owned();
    assert_eq!(cookie.http_only(), Some(true));
    assert_eq!(cookie.path(), Some("/"));
    assert_eq!(cookie.same_site(), Some(actix_web::cookie::SameSite::Lax));
    assert_eq!(
        cookie.secure().unwrap_or(false),
        rust_panel::service::bind_policy::cookie_secure_recommended(
            &rust_panel::service::global::CONF.app.host
        )
    );
    let v: Value = http::read_body_json(response).await;
    let new = v["data"]["token"].as_str().unwrap();
    assert_eq!(cookie.value(), new);
    assert_ne!(new, token);
    assert_ne!(v["data"]["jti"], sessions::hash_jti(&old.jti));
    assert_eq!(
        jsonwebtoken::decode_header(new).unwrap().kid.as_deref(),
        Some("new")
    );
    for (value, status) in [
        (&token, StatusCode::UNAUTHORIZED),
        (&new.to_owned(), StatusCode::OK),
    ] {
        assert_eq!(
            request!(app, Method::GET, "/api/v1/sessions", value).status(),
            status
        );
        assert_eq!(
            http::call_service(
                &app,
                http::TestRequest::get()
                    .uri("/api/v1/sessions")
                    .insert_header(("Cookie", format!("token={value}")))
                    .to_request()
            )
            .await
            .status(),
            status
        );
    }
    assert_eq!(
        request!(app, Method::POST, "/api/v1/sessions/rotate", token).status(),
        StatusCode::UNAUTHORIZED
    );
}

#[test]
fn rotation_rolls_back_failed_insert_and_concurrent_replay_has_one_winner() {
    let f = Fixture::new();
    let (s, _) = f.session(2);
    let actor = f.actor(&s);
    f.pool.get().unwrap().batch_execute("CREATE TRIGGER fail_rotation BEFORE INSERT ON sessions BEGIN SELECT RAISE(ABORT,'injected failure'); END;").unwrap();
    assert!(sessions::rotate(&mut f.pool.get().unwrap(), &actor, 3600).is_err());
    sessions::validate_session(&mut f.pool.get().unwrap(), &s.jti, 2).unwrap();
    f.pool
        .get()
        .unwrap()
        .batch_execute("DROP TRIGGER fail_rotation")
        .unwrap();
    let barrier = std::sync::Barrier::new(2);
    let results = std::thread::scope(|scope| {
        let run = || {
            barrier.wait();
            sessions::rotate(&mut f.pool.get().unwrap(), &actor, 3600)
        };
        let a = scope.spawn(run);
        let b = scope.spawn(run);
        [a.join().unwrap(), b.join().unwrap()]
    });
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert!(sessions::validate_session(&mut f.pool.get().unwrap(), &s.jti, 2).is_err());
}

#[actix_web::test]
async fn session_endpoints_require_authentication_and_current_admin_permission() {
    let f = Fixture::new();
    let (_, admin) = f.session(1);
    let (b, _) = f.session(3);
    let app = http::init_service(
        App::new()
            .app_data(web::Data::new(f.pool.clone()))
            .service(api::route::v1()),
    )
    .await;
    for (method, url) in [
        (Method::GET, "/api/v1/sessions"),
        (Method::POST, "/api/v1/sessions/rotate"),
        (Method::DELETE, "/api/v1/sessions/missing"),
    ] {
        assert_eq!(
            request!(app, method, url, "").status(),
            StatusCode::UNAUTHORIZED
        );
    }
    f.pool
        .get()
        .unwrap()
        .batch_execute("DELETE FROM user_roles WHERE user_id=1")
        .unwrap();
    assert_eq!(
        request!(
            app,
            Method::DELETE,
            &format!("/api/v1/sessions/{}", sessions::hash_jti(&b.jti)),
            admin
        )
        .status(),
        StatusCode::NOT_FOUND
    );
}

async fn chunk(body: &mut std::pin::Pin<Box<actix_web::body::BoxBody>>) -> Option<web::Bytes> {
    use actix_web::body::MessageBody;
    tokio::time::timeout(
        Duration::from_secs(4),
        futures_util::future::poll_fn(|cx| body.as_mut().poll_next(cx)),
    )
    .await
    .unwrap()
    .map(Result::unwrap)
}
#[actix_web::test]
async fn revoke_and_rotate_close_open_monitor_streams_and_invalidate_pending_tickets() {
    for rotate in [false, true] {
        let f = Fixture::new();
        let (s, token) = f.session(2);
        let app = http::init_service(
            App::new()
                .app_data(web::Data::new(f.pool.clone()))
                .service(api::route::v1()),
        )
        .await;
        let t = http::call_service(
            &app,
            http::TestRequest::post()
                .uri("/api/v1/monitor/tickets")
                .insert_header(("Authorization", format!("Bearer {token}")))
                .set_json(json!({"stream":"monitor"}))
                .to_request(),
        )
        .await;
        assert_eq!(t.status(), StatusCode::OK);
        let t: Value = http::read_body_json(t).await;
        let response = request!(app, Method::GET, "/api/v1/monitor", token);
        assert_eq!(response.status(), StatusCode::OK);
        let mut body = Box::pin(response.into_body());
        assert!(chunk(&mut body).await.is_some());
        let (method, url) = if rotate {
            (Method::POST, "/api/v1/sessions/rotate".to_owned())
        } else {
            (
                Method::DELETE,
                format!("/api/v1/sessions/{}", sessions::hash_jti(&s.jti)),
            )
        };
        assert!(request!(app, method, &url, token).status().is_success());
        // Less than the monitor's 2s polling interval proves commit notification wakes it.
        tokio::time::timeout(Duration::from_secs(1), async {
            while chunk(&mut body).await.is_some() {}
        })
        .await
        .unwrap();
        let url = format!(
            "/api/v1/monitor?ticket={}",
            t["data"]["ticket"].as_str().unwrap()
        );
        assert_eq!(
            http::call_service(&app, http::TestRequest::get().uri(&url).to_request())
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
    }
}

struct Release {
    _dir: tempfile::TempDir,
    root: PathBuf,
    manifest: PathBuf,
    key: PathBuf,
    public: PathBuf,
}
fn success(out: Output) -> Output {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}
impl Release {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("release");
        fs::create_dir(&root).unwrap();
        fs::create_dir(root.join("public")).unwrap();
        fs::create_dir(root.join("config")).unwrap();
        fs::write(root.join("panel"), b"binary-fixture").unwrap();
        fs::write(root.join("public/index.html"), b"<html>release</html>").unwrap();
        fs::write(root.join("config/conf.yaml.example"), b"example: true\n").unwrap();
        let key = dir.path().join("signing.pem");
        let public = dir.path().join("public.pem");
        success(
            Command::new("openssl")
                .args(["genpkey", "-algorithm", "ED25519", "-out"])
                .arg(&key)
                .output()
                .unwrap(),
        );
        success(
            Command::new("openssl")
                .args(["pkey", "-in"])
                .arg(&key)
                .args(["-pubout", "-out"])
                .arg(&public)
                .output()
                .unwrap(),
        );
        let manifest = root.join("release-manifest.json");
        let f = Self {
            _dir: dir,
            root,
            manifest,
            key,
            public,
        };
        success(f.build());
        f
    }
    fn build(&self) -> Output {
        Command::new("python3")
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/build-release-manifest.py"))
            .arg("--root")
            .arg(&self.root)
            .arg("--signing-key")
            .arg(&self.key)
            .output()
            .unwrap()
    }
    fn verify(&self) -> Output {
        Command::new(env!("CARGO_BIN_EXE_rp"))
            .args(["release", "verify", "--manifest"])
            .arg(&self.manifest)
            .arg("--root")
            .arg(&self.root)
            .arg("--pubkey")
            .arg(&self.public)
            .output()
            .unwrap()
    }
    fn sig(&self) -> PathBuf {
        self.root.join("release-manifest.json.sig")
    }
    fn sign_bytes(&self, bytes: &[u8]) {
        fs::write(&self.manifest, bytes).unwrap();
        success(
            Command::new("openssl")
                .args(["pkeyutl", "-sign", "-rawin", "-inkey"])
                .arg(&self.key)
                .arg("-in")
                .arg(&self.manifest)
                .arg("-out")
                .arg(self.sig())
                .output()
                .unwrap(),
        );
    }
    fn edit(&self, f: impl FnOnce(&mut Value)) {
        let mut v: Value = serde_json::from_slice(&fs::read(&self.manifest).unwrap()).unwrap();
        f(&mut v);
        self.sign_bytes(&serde_json::to_vec(&v).unwrap());
    }
    fn fails(&self, message: &str) {
        let o = self.verify();
        assert!(!o.status.success());
        assert!(
            String::from_utf8_lossy(&o.stderr).contains(message),
            "{}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
}

#[test]
fn release_generator_real_ed25519_cli_round_trip_is_reproducible_and_offline() {
    let f = Release::new();
    let bytes = fs::read(&f.manifest).unwrap();
    let sig = fs::read(f.sig()).unwrap();
    let result = success(f.verify());
    let v: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(v["verified_files"], 3);
    assert_eq!(v["expected_schema_version"], 11);
    success(f.build());
    assert_eq!(fs::read(&f.manifest).unwrap(), bytes);
    assert_eq!(fs::read(f.sig()).unwrap(), sig);
    let m: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(m["files"][0]["category"], "config_example");
    assert_eq!(m["files"][1]["category"], "binary");
    assert_eq!(m["files"][2]["category"], "frontend");
    let custom = f._dir.path().join("detached.sig");
    fs::rename(f.sig(), &custom).unwrap();
    success(
        Command::new(env!("CARGO_BIN_EXE_rp"))
            .args(["release", "verify", "--manifest"])
            .arg(&f.manifest)
            .arg("--root")
            .arg(&f.root)
            .arg("--pubkey")
            .arg(&f.public)
            .arg("--sig")
            .arg(custom)
            .env_clear()
            .output()
            .unwrap(),
    );
}
#[test]
fn release_rejects_single_byte_payload_tampering_and_missing_file() {
    let f = Release::new();
    fs::write(f.root.join("panel"), b"Binary-fixture").unwrap();
    f.fails("digest mismatch");
    fs::remove_file(f.root.join("panel")).unwrap();
    f.fails("unsafe or missing");
}
#[test]
fn release_rejects_wrong_public_key_tampered_empty_or_absent_signature() {
    let f = Release::new();
    let other = Release::new();
    fs::copy(&other.public, &f.public).unwrap();
    f.fails("signature verification failed");
    success(
        Command::new("openssl")
            .args(["pkey", "-in"])
            .arg(&f.key)
            .args(["-pubout", "-out"])
            .arg(&f.public)
            .output()
            .unwrap(),
    );
    let mut sig = fs::read(f.sig()).unwrap();
    sig[0] ^= 1;
    fs::write(f.sig(), sig).unwrap();
    f.fails("signature verification failed");
    fs::write(f.sig(), []).unwrap();
    f.fails("signature length");
    fs::remove_file(f.sig()).unwrap();
    f.fails("regular file");
}
#[test]
fn release_rejects_unsigned_manifest_changes_and_incompatible_signed_versions() {
    let f = Release::new();
    let original = fs::read(&f.manifest).unwrap();
    let mut tampered = original.clone();
    tampered.push(b' ');
    fs::write(&f.manifest, tampered).unwrap();
    f.fails("signature verification failed");
    for (key, value, message) in [
        ("expected_schema_version", json!(12), "schema version"),
        ("runner_protocol_version", json!(999), "protocol version"),
        ("format_version", json!(2), "unsupported release"),
        ("signature_algorithm", json!("none"), "unsupported release"),
    ] {
        f.sign_bytes(&original);
        f.edit(|v| v[key] = value);
        f.fails(message);
    }
}
#[test]
fn release_rejects_signed_traversal_duplicate_paths_unknown_fields_and_invalid_digests() {
    let f = Release::new();
    let original = fs::read(&f.manifest).unwrap();
    for path in [
        "../private-marker",
        "/tmp/private-marker",
        "public/../panel",
        "./panel",
        "public//index.html",
        "public\\index.html",
        "C:/panel",
    ] {
        f.sign_bytes(&original);
        f.edit(|v| v["files"][0]["path"] = json!(path));
        f.fails("unsafe or duplicate");
        assert!(!String::from_utf8_lossy(&f.verify().stderr).contains("private-marker"));
    }
    f.sign_bytes(&original);
    f.edit(|v| {
        let a = v["files"][0].clone();
        v["files"].as_array_mut().unwrap().push(a);
    });
    f.fails("duplicate");
    f.sign_bytes(&original);
    f.edit(|v| v["unknown"] = json!(true));
    f.fails("manifest structure");
    f.sign_bytes(&original);
    f.edit(|v| v["files"][0]["unknown"] = json!(true));
    f.fails("manifest structure");
    f.sign_bytes(&original);
    f.edit(|v| v["files"][0]["sha256"] = json!("00"));
    f.fails("invalid release digest");
    f.sign_bytes(&original);
    f.edit(|v| v["files"][0]["bytes"] = json!(999));
    f.fails("size mismatch");
    f.sign_bytes(br#"{"format_version":1,"format_version":1}"#);
    f.fails("manifest structure");
}
#[test]
fn release_rejects_file_directory_root_and_manifest_symlinks() {
    use std::os::unix::fs::symlink;
    let f = Release::new();
    let original = f.root.join("panel");
    let outside = f._dir.path().join("real-panel");
    fs::rename(&original, &outside).unwrap();
    symlink(&outside, &original).unwrap();
    f.fails("unsafe or missing");
    fs::remove_file(&original).unwrap();
    fs::rename(&outside, &original).unwrap();
    let outside = f._dir.path().join("real-public");
    fs::rename(f.root.join("public"), &outside).unwrap();
    symlink(&outside, f.root.join("public")).unwrap();
    f.fails("unsafe or missing");
    fs::remove_file(f.root.join("public")).unwrap();
    fs::rename(&outside, f.root.join("public")).unwrap();
    let outside = f._dir.path().join("manifest");
    fs::rename(&f.manifest, &outside).unwrap();
    symlink(&outside, &f.manifest).unwrap();
    f.fails("regular file");
    fs::remove_file(&f.manifest).unwrap();
    fs::rename(&outside, &f.manifest).unwrap();
    let actual = f._dir.path().join("actual-root");
    fs::rename(&f.root, &actual).unwrap();
    symlink(&actual, &f.root).unwrap();
    f.fails("unsafe or unavailable");
}
#[test]
fn generator_rejects_sensitive_files_private_key_contents_and_symlinks() {
    use std::os::unix::fs::symlink;
    let f = Release::new();
    let original = fs::read(&f.manifest).unwrap();
    for name in [
        "master.key",
        "instance.key",
        "conf.yaml",
        "data.db",
        "data.db3",
        "state.sqlite",
        "state.sqlite3-wal",
        ".env",
        "id_ed25519",
    ] {
        let path = f.root.join(name);
        fs::write(&path, b"private-marker").unwrap();
        let out = f.build();
        assert!(!out.status.success(), "{name}");
        assert!(!String::from_utf8_lossy(&out.stderr).contains("private-marker"));
        fs::remove_file(path).unwrap();
        assert_eq!(fs::read(&f.manifest).unwrap(), original);
    }
    let path = f.root.join("innocent.txt");
    fs::copy(&f.key, &path).unwrap();
    assert!(!f.build().status.success());
    fs::remove_file(&path).unwrap();
    for target in [
        f.public.clone(),
        f._dir.path().join("missing"),
        f._dir.path().to_owned(),
    ] {
        symlink(target, &path).unwrap();
        assert!(!f.build().status.success());
        fs::remove_file(&path).unwrap();
    }
}
#[test]
fn release_does_not_downgrade_to_another_asymmetric_algorithm() {
    let f = Release::new();
    let ec = f._dir.path().join("ec.pem");
    success(
        Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-out",
            ])
            .arg(&ec)
            .output()
            .unwrap(),
    );
    success(
        Command::new("openssl")
            .args(["pkey", "-in"])
            .arg(&ec)
            .args(["-pubout", "-out"])
            .arg(&f.public)
            .output()
            .unwrap(),
    );
    f.fails("must be Ed25519");
    fs::copy(ec, &f.key).unwrap();
    assert!(!f.build().status.success());
}

#[actix_web::test]
async fn admin_revocation_closes_idle_jobs_stream_without_waiting_for_poll() {
    let f = Fixture::new();
    let (s, token) = f.session(1);
    let (_, admin) = f.session(1);
    f.pool.get().unwrap().batch_execute("INSERT INTO change_plans VALUES('p','c','systemd_unit','demo.service','start','r','h','[]','{}','none',9999999999,'applied',1,1);
        INSERT INTO changes VALUES('c','p','h','idem','applied',1,1);
        INSERT INTO audit_intents(id,operation_id,action,created_at) VALUES(1,'op','start','2026-11-30 00:00:00');
        INSERT INTO jobs(job_id,change_id,operation_id,resource_key,lease_generation,state,detail,request_json,audit_intent_id,created_at,updated_at) VALUES('j','c','op','service:demo.service',1,'queued','queued','{}',1,1,1);").unwrap();
    let runtime = rust_panel::limits::Runtime::new(rust_panel::limits::Quotas {
        sse_poll_ms: 2000,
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
    let ticket = http::call_service(
        &app,
        http::TestRequest::post()
            .uri("/api/v1/jobs/tickets")
            .insert_header(("Authorization", format!("Bearer {token}")))
            .set_json(json!({"stream":"jobs"}))
            .to_request(),
    )
    .await;
    assert_eq!(ticket.status(), StatusCode::OK);
    let ticket: Value = http::read_body_json(ticket).await;
    let response = http::call_service(
        &app,
        http::TestRequest::get()
            .uri(&format!(
                "/api/v1/jobs/j/events/stream?ticket={}",
                ticket["data"]["ticket"].as_str().unwrap()
            ))
            .to_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut body = Box::pin(response.into_body());
    assert!(String::from_utf8(chunk(&mut body).await.unwrap().to_vec())
        .unwrap()
        .contains("event: job"));
    assert_eq!(
        request!(
            app,
            Method::DELETE,
            &format!("/api/v1/sessions/{}", sessions::hash_jti(&s.jti)),
            admin
        )
        .status(),
        StatusCode::NO_CONTENT
    );
    tokio::time::timeout(Duration::from_secs(1), async {
        while chunk(&mut body).await.is_some() {}
    })
    .await
    .unwrap();
    assert_eq!(runtime.sse_active(), 0);
}

#[test]
fn release_rejects_unlisted_payloads_links_and_hardlinks() {
    use std::os::unix::fs::symlink;
    let f = Release::new();
    let extra = f.root.join("injected");
    fs::write(&extra, b"unlisted executable").unwrap();
    f.fails("unlisted");
    fs::remove_file(&extra).unwrap();
    symlink(&f.public, &extra).unwrap();
    f.fails("entry is unsafe");
    fs::remove_file(&extra).unwrap();
    fs::hard_link(f.root.join("panel"), &extra).unwrap();
    f.fails("unsafe or missing");
    assert!(!f.build().status.success());
}
