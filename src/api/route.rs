/*
 * @Descripttion:
 * @version:
 * @Author: Wynters
 * @Date: 2024-05-09 19:10:36
 * @LastEditTime: 2024-05-25 16:13:34
 * @FilePath: \RustPanel\src\api\route.rs
 */
use actix_web::web;

use super::v1;

pub fn v1() -> actix_web::Scope {
    web::scope("/api").service(
        web::scope("/v1")
            .wrap_fn(|req, service| {
                let runtime = crate::limits::for_request(req.request());
                let started = std::time::Instant::now();
                let future = actix_web::dev::Service::call(service, req);
                async move {
                    let response = future.await;
                    crate::limits::increment(&runtime.metrics.requests_total);
                    runtime.metrics.request_duration_us_total.fetch_add(started.elapsed().as_micros().min(u64::MAX as u128) as u64, std::sync::atomic::Ordering::Relaxed);
                    response
                }
            })
            .service(
                web::scope("/sessions")
                    .wrap(crate::api::csrf::CsrfProtect)
                    .route("", web::get().to(v1::sessions::list))
                    .route("/rotate", web::post().to(v1::sessions::rotate))
                    .route("/{jti}", web::delete().to(v1::sessions::revoke)),
            )
            //.wrap(middleware::Auth)
            .service(
                web::scope("/login")
                    .route("/sign/{security_dir}", web::post().to(v1::login::sign))
                    .route("/security_dir", web::get().to(v1::login::get_security_dir))
                    .route("/logout", web::post().to(v1::login::logout)),
            )
            .service(
                web::scope("/log")
                    .service(web::resource("/list").route(web::get().to(v1::log::list_logs)))
                    .service(web::resource("/read").route(web::get().to(v1::log::read_log))),
            )
            .service(web::resource("/file/list").route(web::get().to(v1::file::list)))
            .service(web::resource("/file/roots").route(web::get().to(v1::file::roots)))
            .service(web::resource("/file/content").route(web::get().to(v1::file::content)))
            .service(web::resource("/file/save").route(web::post().to(v1::file::save)))
            .service(web::resource("/user/me").route(web::get().to(v1::user::get_me)))
            .service(
                web::resource("/user/change-password")
                    .route(web::post().to(v1::user::change_password)),
            )
            .service(web::resource("/user/menus").route(web::get().to(v1::user::get_menus)))
            .service(web::resource("/system/metrics").route(web::get().to(v1::metrics::get)))
            .service(web::resource("/os_info").route(web::get().to(v1::os::os_info)))
            .service(
                web::scope("/process")
                    .service(
                        web::resource("/list")
                            .route(web::get().to(v1::process::list_processes)),
                    )
                    .service(
                        web::resource("/kill/{pid}")
                            .route(web::post().to(v1::process::kill_process)),
                    ),
            )
            .service(
                web::scope("/docker")
                    .service(web::resource("/containers")
                        .route(web::get().to(v1::docker::list_containers))
                        .route(web::post().to(v1::docker::create_container)))
                    .service(web::resource("/containers/{id}/start").route(web::post().to(v1::docker::start_container)))
                    .service(web::resource("/containers/{id}/stop").route(web::post().to(v1::docker::stop_container)))
                    .service(web::resource("/containers/{id}/restart").route(web::post().to(v1::docker::restart_container)))
                    .service(web::resource("/containers/{id}/remove").route(web::post().to(v1::docker::remove_container)))
                    .service(web::resource("/containers/{id}/pause").route(web::post().to(v1::docker::pause_container)))
                    .service(web::resource("/containers/{id}/unpause").route(web::post().to(v1::docker::unpause_container)))
                    .service(web::resource("/containers/{id}/exec").route(web::post().to(v1::docker::exec_container)))
                    .service(web::resource("/containers/{id}/logs").route(web::get().to(v1::docker::get_container_logs)))
                    .service(web::resource("/containers/{id}/inspect").route(web::get().to(v1::docker::inspect_container)))
                    .service(web::resource("/containers/{id}/stats").route(web::get().to(v1::docker::container_stats)))
                    .service(web::resource("/images").route(web::get().to(v1::docker::list_images)))
                    .service(web::resource("/images/pull").route(web::post().to(v1::docker::pull_image)))
                    .service(web::resource("/images/prune").route(web::post().to(v1::docker::prune_images)))
                    .service(web::resource("/images/{id}/remove").route(web::post().to(v1::docker::remove_image)))
                    .service(web::resource("/networks").route(web::get().to(v1::docker::list_networks)).route(web::post().to(v1::docker::create_network)))
                    .service(web::resource("/networks/{id}/remove").route(web::post().to(v1::docker::remove_network)))
                    .service(web::resource("/networks/{id}/connect").route(web::post().to(v1::docker::connect_network)))
                    .service(web::resource("/networks/{id}/disconnect").route(web::post().to(v1::docker::disconnect_network)))
                    .service(web::resource("/volumes")
                        .route(web::get().to(v1::docker::list_volumes))
                        .route(web::post().to(v1::docker::create_volume)))
                    .service(web::resource("/volumes/prune").route(web::post().to(v1::docker::prune_volumes)))
                    .service(web::resource("/volumes/{name}").route(web::get().to(v1::docker::inspect_volume)))
                    .service(web::resource("/volumes/{name}/remove").route(web::post().to(v1::docker::remove_volume)))
            )
            .service(
                web::scope("/firewall")
                    .service(web::resource("/status").route(web::get().to(v1::firewall::get_firewall_status)))
                    .service(web::resource("/rules")
                        .route(web::get().to(v1::firewall::list_iptables_rules))
                        .route(web::post().to(v1::firewall::add_iptables_rule)))
                    .service(web::resource("/rules/{chain}").route(web::delete().to(v1::firewall::delete_iptables_rule)))
                    .service(web::resource("/port").route(web::post().to(v1::firewall::enable_port)))
            )
            .service(
                web::scope("/webserver")
                    .service(web::resource("/managed/{name}/discover").route(web::get().to(v1::webserver::discover_managed)))
                    .service(web::resource("/managed/{name}/adopt").route(web::post().to(v1::webserver::adopt_managed)))
                    .service(web::resource("/status").route(web::get().to(v1::webserver::get_webserver_status)))
                    .service(web::resource("/sites")
                        .route(web::get().to(v1::webserver::list_nginx_sites))
                        .route(web::post().to(v1::webserver::create_nginx_site)))
                    .service(web::resource("/sites/{name}").route(web::delete().to(v1::webserver::delete_nginx_site)))
                    .service(web::resource("/sites/{name}/enable").route(web::post().to(v1::webserver::enable_nginx_site)))
                    .service(web::resource("/sites/{name}/disable").route(web::post().to(v1::webserver::disable_nginx_site)))
                    .service(web::resource("/reload").route(web::post().to(v1::webserver::reload_nginx)))
                    .service(
                        web::scope("/apache")
                            .service(web::resource("/status").route(web::get().to(v1::sites::apache_status)))
                            .service(web::resource("/sites")
                                .route(web::get().to(v1::sites::list_apache_sites))
                                .route(web::post().to(v1::sites::create_apache_site)))
                            .service(web::resource("/sites/{name}").route(web::delete().to(v1::sites::delete_apache_site)))
                            .service(web::resource("/sites/{name}/enable").route(web::post().to(v1::sites::enable_apache_site)))
                            .service(web::resource("/sites/{name}/disable").route(web::post().to(v1::sites::disable_apache_site)))
                            .service(web::resource("/reload").route(web::post().to(v1::sites::reload_apache)))
                    )
                    .service(
                        web::scope("/caddy")
                            .service(web::resource("/status").route(web::get().to(v1::sites::caddy_status)))
                            .service(web::resource("/sites")
                                .route(web::get().to(v1::sites::list_caddy_sites))
                                .route(web::post().to(v1::sites::create_caddy_site)))
                            .service(web::resource("/sites/{name}").route(web::delete().to(v1::sites::delete_caddy_site)))
                            .service(web::resource("/sites/{name}/enable").route(web::post().to(v1::sites::enable_caddy_site)))
                            .service(web::resource("/sites/{name}/disable").route(web::post().to(v1::sites::disable_caddy_site)))
                            .service(web::resource("/reload").route(web::post().to(v1::sites::reload_caddy)))
                    )
            )
            .service(
                web::scope("/compose")
                    .service(web::resource("/{project}/credentials").route(web::post().to(v1::compose::credential)))
            )
            .service(
                web::scope("/ssl")
                    .service(web::resource("/providers").route(web::get().to(v1::ssl::list_acme_providers)))
                    .service(web::resource("/accounts")
                        .route(web::get().to(v1::ssl::list_acme_accounts))
                        .route(web::post().to(v1::ssl::register_acme_account)))
                    .service(web::resource("/certificates").route(web::get().to(v1::ssl::list_certificates)))
                    .service(web::resource("/certificates/{domain}")
                        .route(web::get().to(v1::ssl::get_certificate_detail))
                        .route(web::delete().to(v1::ssl::delete_certificate)))
                    .service(web::resource("/issue").route(web::post().to(v1::ssl::issue_certificate)))
                    .service(web::resource("/renew/{domain}").route(web::post().to(v1::ssl::renew_certificate)))
                    .service(web::resource("/deploy").route(web::post().to(v1::ssl::deploy_certificate)))
                    .service(web::resource("/setup").route(web::post().to(v1::ssl::setup_certbot)))
                    .service(web::resource("/upload").route(web::post().to(v1::ssl::upload_certificate)))
                    .service(web::resource("/self-signed").route(web::post().to(v1::ssl::self_signed_certificate)))
            )
            .service(
                web::scope("/monitor")
                    .service(
                        web::resource("")
                            .route(web::get().to(v1::monitor::monitor_sse)),
                    )
                    .service(
                        web::resource("/tickets")
                            .route(web::post().to(v1::monitor::issue_sse_ticket)),
                    ),
            )
            .service(
                web::scope("/installer")
                    .service(web::resource("/list").route(web::get().to(v1::installer::list_software)))
                    .service(web::resource("/install").route(web::post().to(v1::installer::install_software)))
                    .service(web::resource("/uninstall").route(web::post().to(v1::installer::uninstall_software)))
            )
            .service(
                web::scope("/admin")
                    .service(web::resource("/users")
                        .route(web::get().to(v1::admin::list_users))
                        .route(web::post().to(v1::admin::create_user)))
                    .service(web::resource("/users/{id}")
                        .route(web::put().to(v1::admin::update_user))
                        .route(web::delete().to(v1::admin::delete_user)))
                    .service(web::resource("/users/{id}/reset-password").route(web::post().to(v1::admin::reset_password)))
            )
            .service(
                web::scope("/changes")
                    .service(web::resource("/preview").route(web::post().to(v1::changes::preview)))
                    .service(web::resource("/apply").route(web::post().to(v1::changes::apply)))
                    .service(web::resource("/{id}").route(web::get().to(v1::changes::get_change)))
            )
            .service(
                web::scope("/jobs")
                    .service(web::resource("/tickets").route(web::post().to(v1::jobs_stream::ticket)))
                    .service(web::resource("/{id}/events/stream").route(web::get().to(v1::jobs_stream::stream)))
                    .service(web::resource("/{id}").route(web::get().to(v1::changes::get_job)))
                    .service(web::resource("/{id}/reconcile").route(web::post().to(v1::changes::reconcile)))
                    .service(web::resource("/{id}/cancel").route(web::post().to(v1::changes::cancel)))
            )
            .service(
                web::scope("/service")
                    .service(web::resource("/list").route(web::get().to(v1::service::list_services)))
                    .service(web::resource("/{name}/start").route(web::post().to(v1::service::start_service)))
                    .service(web::resource("/{name}/stop").route(web::post().to(v1::service::stop_service)))
                    .service(web::resource("/{name}/restart").route(web::post().to(v1::service::restart_service)))
                    .service(web::resource("/{name}/status").route(web::get().to(v1::service::get_service_status)))
            )
    )
}
