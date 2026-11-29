/*
 * @Descripttion:
 * @version:
 * @Author: Wynters
 * @Date: 2024-05-07 15:35:18
 * @LastEditTime: 2024-07-11 15:04:25
 * @FilePath: \RustPanel\src\bin\panel.rs
 */
use actix_files as fs;
use actix_session::{config::PersistentSession, storage::CookieSessionStore, SessionMiddleware};
use actix_web::{
    cookie::{time::Duration, Key, SameSite},
    get, web, Responder,
};
use diesel::{r2d2::ConnectionManager, SqliteConnection};
use rust_panel::{
    api, common::sys::get_all_ip_addresses, errors::handlers, log_error, log_info, log_warn, models::user::find_user_by_id, service::{
        db::{migrate_and_bootstrap, DBPool},
        global::{CONF, MASTER_KEY, SESSION_KEY, SECURITY_KEYS},
        init::init_app,
    }, test
};
use std::{collections::HashMap, fs::File, process};
use std::io::Write;

#[get("/hello/{name}")]
async fn greet(
    name: web::Path<String>,
    query: web::Query<HashMap<String, String>>,
) -> impl Responder {
    //获取Get Key参数

    // 从查询参数中获取 key 参数的值
    if let Some(key_value) = query.get("key") {
        println!("The value of 'key' parameter is aaa: {}\n", key_value);
    } else {
        println!("The 'key' parameter is not present in the URL.\n");
    }

    format!("Hello {}!", name)
}



#[tokio::main]
async fn main() -> std::io::Result<()> {
    rust_panel::privileged::dispatch::ExecutionMode::from_env()
        .and_then(|mode| mode.validate_startup())
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidInput, err.message()))?;
    SECURITY_KEYS.as_ref().map_err(|message| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, message.clone())
    })?;
    MASTER_KEY.as_ref().map_err(|message| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, message.clone())
    })?;
    rust_panel::service::bind_policy::validate_bind_host(&CONF.app.host)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidInput, err.to_string()))?;
    // Reserve the actual socket before creating any bootstrap account.
    rust_panel::limits::initialize(CONF.quotas.clone()).map_err(std::io::Error::other)?;
    let listener = std::net::TcpListener::bind((CONF.app.host.as_str(), CONF.app.port))?;
    let maintenance = std::sync::Arc::new(rust_panel::maintenance::MaintenanceLock::shared(
        std::path::Path::new(&CONF.database.path),
    )?);
    init();
    let pool: DBPool = r2d2::Pool::builder()
        .max_size(CONF.database.max_pool)
        .connection_customizer(Box::new(rust_panel::service::db::ConnectionOptions))
        .build(ConnectionManager::<SqliteConnection>::new(
            CONF.database.path.as_str(),
        ))
        .map_err(|err| {
            std::io::Error::new(
                std::io::ErrorKind::Other,
                format!("Failed to create database pool: {err}"),
            )
        })?;
    let (_schema_version, bootstrap_admin) = migrate_and_bootstrap(&pool).map_err(|err| {
        std::io::Error::new(
            std::io::ErrorKind::Other,
            format!("Database migrate/bootstrap failed: {}", err.message()),
        )
    })?;
    let _ = test::demo(&pool).await;
    let changes = rust_panel::changes::Changes::from_env(pool.clone())
        .map_err(std::io::Error::other)?;
    if let Some(engine) = &changes {
        tokio::spawn(engine.clone().run_forever());
    }

    // Audit outbox delivery + retention purges run until RP-12 provides jobs.
    tokio::spawn(rust_panel::service::maintenance::run_forever(pool.clone(), maintenance.clone()));

    let cookie_secure =
        rust_panel::service::bind_policy::cookie_secure_recommended(&CONF.app.host);

    {
        println!("=========Listening AND Login address=========");
        match get_all_ip_addresses() {
            Ok(ip_addresses) => {
                for ip in ip_addresses {
                    if ip.is_ipv4() {
                        println!("http://{}:{}/#/login?v={}", ip, CONF.app.port, CONF.app.security_dir);
                    }
                   
                }
            }
            Err(e) => {
                eprintln!("Error: {}", e);
            }
        }

        // let resp_ip_addr = reqwest::Client::builder()
        //     .build()
        //     .unwrap()
        //     .get("http://ipinfo.io/ip")
        //     .send()
        //     .await
        //     .unwrap()
        //     .text()
        //     .await
        //     .unwrap();

        let resp_ip_addr: String = ureq::get("http://ipinfo.io/ip")
        .call()
        .ok()
        .and_then(|r| r.into_string().ok())
        .unwrap_or(String::from("127.0.0.1"));

        println!(
            "http://{}:{}/#/login?v={}",
            resp_ip_addr, CONF.app.port, CONF.app.security_dir
        );

  

        // DB.with(|db| {
        //     let conn = db.write().unwrap();
        //     let mut stmt = conn
        //         .prepare("SELECT username,initial_password FROM rp_users WHERE id = 1")
        //         .unwrap();
        //     stmt.query_row(params![], |row| {
        //         match row.get::<usize, String>(0) {
        //             Ok(username) => println!("username:{}", username),
        //             Err(err) => println!("Error retrieving user ID: {:?}", err),
        //         }
        //         match row.get::<usize, String>(1) {
        //             Ok(password) => println!("password:{}", password),
        //             Err(err) => println!("Error retrieving user ID: {:?}", err),
        //         }
        //         Ok(())
        //     })
        //     .unwrap();
        // });

        if let Some(admin) = bootstrap_admin.as_ref() {
            // Report only the protected delivery path; never log credential contents.
            log_info!("bootstrap username:{}", admin.username);
            log_info!("bootstrap credentials file:{}", admin.credentials_path.display());
            log_warn!("Change the bootstrap password on first login; remove the protected credential file after changing the password");
        } else {
            match find_user_by_id(1, &pool) {
                Ok(Some(user)) => {
                    log_info!("username:{}", user.username);
                }
                Ok(None) => {
                    log_warn!("User not found");
                }
                Err(err) => {
                    log_error!("Error retrieving user: {:?}", err);
                }
            }
        }
        println!("=========Listening AND Login address=========");
    }
    
    use actix_web::{middleware, App, HttpServer};
    // start HTTP Server
    HttpServer::new(move || {
        let mut app = App::new();
        if let Some(engine) = &changes { app = app.app_data(web::Data::new(engine.clone())); }
        app
            .app_data(web::Data::new(pool.clone()))
            .app_data(web::Data::new(
                rust_panel::service::path_bounds::FileRootConfig::from_env(),
            ))
            .app_data(web::JsonConfig::default().error_handler(handlers::json_error_handler))
            .app_data(web::PathConfig::default().error_handler(handlers::path_error_handler))
                //.app_data(web::JsonConfig::default().limit(4096))
            .wrap(middleware::Logger::default())
            .wrap(middleware::Compress::default())
            .wrap(api::csrf::CsrfProtect)
            .wrap(
                SessionMiddleware::builder(
                    CookieSessionStore::default(),
                    Key::from(&SESSION_KEY[..]),
                )
                .session_lifecycle(PersistentSession::default().session_ttl(Duration::hours(CONF.app.session_ttl)))
                .cookie_name(String::from("rp_session"))
                .cookie_secure(cookie_secure)
                .cookie_http_only(true)
                .cookie_same_site(SameSite::Lax)
                .cookie_path(String::from("/"))
                .build(),
            )
            .service(greet)
            .service(api::route::v1())
            .service(fs::Files::new("/", "./public").index_file("index.html"))          
    })
    .workers(CONF.app.workers)
    .listen(listener)?
    .run()
    .await
}

fn init() {
    let _ = std::fs::create_dir_all("./runtime/logs");
    let _ = std::fs::create_dir_all("./public");
    log4rs::init_file("./config/log4rs.yaml", Default::default()).expect("init Error...log4rs init failed!");
    init_app();
    rust_i18n::set_locale("zh-CN");


    let pid = process::id();

    // 创建或打开 .pid 文件
    let mut file = match File::create("panel.pid") {
        Ok(file) => file,
        Err(err) => {
            eprintln!("Error creating file: {}", err);
            return;
        }
    };

     // 将 PID 写入 .pid 文件
     match write!(file, "{}", pid) {
        Ok(_) => println!("PID {} written to panel.pid", pid),
        Err(err) => eprintln!("Error writing to file: {}", err),
    }
    // let mut aaa = false;

    // DB.with( |db| {
    //     let  conn = db.write().unwrap();

    //     aaa = conn.is_autocommit();

    //     conn.execute(
    //         "CREATE TABLE if not exists user (
    //             id INTEGER PRIMARY KEY,
    //             name TEXT NOT NULL,
    //             age INTEGER
    //          )",[]
    //     ).unwrap();

    // });
    // println!("---------{}",aaa);
}
