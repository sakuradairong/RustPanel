# CP0 切片 #2/#3/#4/#6/#7/#8：API 路由与宿主调用审计（RP-07/12/09/27）

范围为 `src/api/route.rs::v1()` 注册的全部 109 个 method/path/handler，逐行清单同时存于 [JSON](runner-route-audit.json)。核对命令：`python3 scripts/check-runner-route-audit.py`；该脚本比较实际 scope/resource/route 注册、JSON 和下表的所有列，发现漏项、重复或漂移就失败。集成测试还会逐项通过 Actix 调用 JSON 中 `closed` 的入口（认证管理员、有效 socket 配置及 required 无 socket 两种模式）。权限和副作用列来自源码人工审计；脚本不能证明运行时授权正确或替代 VM 验收。

`AuthUser` 均使用数据库可撤销会话/禁用/token_version/强制改密检查；权限点均在服务端查当前 RBAC。SSE 保留一次性会话绑定票据、配额与流内撤销，Cookie 写请求继续受现有 CSRF 中间件约束。Changes/Jobs 按资源要求 systemd 的 service:write 或 Nginx 的 site:write；包括 GET 查询、reconcile 和 cancel。Nginx discover/adopt 同样要求 site:write，不向 Viewer 增加权限。service 列表和网站/证书旧读取只有认证门禁，尚无细化 read 权限；status 当前沿用 `service:write`，没有虚构新权限。

`runner_mode`：`socket` 为 panel → RunnerClient V1 → Unix socket → 独立 RunnerServer/policy/journal；`closed` 为 runner 模式中返回 501（配置有误为 503），在 RBAC 后、I/O 前拒绝。特例 firewall free-form append 已经发往 runner，但 policy 始终拒绝为 403，清单保留 `socket` 分类并在执行路径注明拒绝。`control` 仅控制 SQLite；`read` 为静态/文件元数据/受限文件/系统只读。`host_write` 表示旧入口的宿主副作用，不把控制库会话或票据写入当作宿主特权写。默认 Local 模式保留既有行为，仅供兼容/开发。

Docker 的全部 26 个入口（含读取）在 runner 模式关闭，底层 `models::docker::docker()` 另有统一防线；面板启动仅检查权限、不连接 Docker daemon，也不要求 daemon 存在，反而拒绝 root 面板、docker 组和可直接写入的常用/DOCKER_HOST Unix socket。file.save 也关闭，保留 dirfd 读取与日志边界，不通过 expert roots 继续提供宿主配置写。SSL 的 GET accounts/certificates/detail 会隐式安装 certbot，certbot 查询还会创建锁/日志，故不能标作纯读。nginx/apache/caddy 状态包含配置测试，也暂关；站点列表仅文件读取可以保留。

runner 默认 generation=1，可用 `RP_RUNNER_GENERATION` 指定正整数安装 epoch；同一请求的 audit params/journal 关联 generation/hash/resource/operation_id。此项只适用于旧兼容入口；#3 Changes/Jobs 从持久化资源高水位分配 generation，取得全局及资源租约，unknown/needs_attention 不释放租约。启用 Jobs 后，旧 service/firewall 写入口也遵守相同持久锁。不得靠提高 generation 绕过 unknown。runner policy 由 root 独立授权，不信浏览器 actor 自报。

| Method | Path | Handler | Permission | Host write | Runner mode | Current / legacy execution path | Remaining slice |
| --- | --- | --- | --- | --- | --- | --- | --- |
| POST | /api/v1/login/sign/{security_dir} | login::sign | public + security_dir + credentials + rate limit + Argon2 quota | no | control | SQLite credentials/sessions; bounded blocking password work | RP-23/session; login compat |
| GET | /api/v1/login/security_dir | login::get_security_dir | public + security_dir | no | read | config read | RP-23/session; login compat |
| POST | /api/v1/login/logout | login::logout | AuthUser (own session) | no | control | SQLite credentials/sessions | RP-23/session; login compat |
| GET | /api/v1/sessions | sessions::list | AuthUser (own active sessions) | no | control | SQLite session metadata; no credentials | — |
| DELETE | /api/v1/sessions/{jti} | sessions::revoke | AuthUser (own session) or user:admin; cookie CSRF | no | control | SQLite scoped revocation transaction; SSE wakeup after commit | — |
| POST | /api/v1/sessions/rotate | sessions::rotate | AuthUser (own session); cookie CSRF | no | control | SQLite revoke/create/sign transaction; protected Cookie; SSE wakeup | — |
| GET | /api/v1/log/list | log::list_logs | log:read | no | read | bounded log roots/dirfd; list metadata | — |
| GET | /api/v1/log/read | log::read_log | log:read | no | read | bounded log roots/dirfd; list metadata | — |
| GET | /api/v1/file/list | file::list | file:read | no | read | dirfd managed roots | — |
| GET | /api/v1/file/roots | file::roots | file:read | no | read | dirfd managed roots | — |
| GET | /api/v1/file/content | file::content | file:read | no | read | dirfd managed roots | — |
| POST | /api/v1/file/save | file::save | file:write | yes | closed | dirfd managed roots; atomic file save + intent | RP-06/RP-07 managed file action |
| GET | /api/v1/user/me | user::get_me | AuthUser (own identity) | no | read | SQLite identity/permissions/sessions | — |
| POST | /api/v1/user/change-password | user::change_password | AuthUser (own identity) | no | control | SQLite password/session transaction; bounded blocking password work | — |
| GET | /api/v1/user/menus | user::get_menus | AuthUser (own identity) | no | read | SQLite identity/permissions/sessions | — |
| GET | /api/v1/os_info | os::os_info | AuthUser | no | read | sysinfo/os metadata | — |
| GET | /api/v1/process/list | process::list_processes | process:read | no | read | sysinfo process list | — |
| POST | /api/v1/process/kill/{pid} | process::kill_process | process:write | yes | closed | Command kill -9 | RP-07 typed process identity/policy |
| GET | /api/v1/docker/containers | docker::list_containers | docker:read | no (Docker host data) | closed | Bollard direct Docker socket | #6/RP-18/30 Docker policy |
| POST | /api/v1/docker/containers | docker::create_container | docker:write | yes | closed | Bollard direct Docker socket | #6/RP-18/30 Docker policy |
| POST | /api/v1/docker/containers/{id}/start | docker::start_container | docker:write | yes | closed | Bollard direct Docker socket | #6/RP-18/30 Docker policy |
| POST | /api/v1/docker/containers/{id}/stop | docker::stop_container | docker:write | yes | closed | Bollard direct Docker socket | #6/RP-18/30 Docker policy |
| POST | /api/v1/docker/containers/{id}/restart | docker::restart_container | docker:write | yes | closed | Bollard direct Docker socket | #6/RP-18/30 Docker policy |
| POST | /api/v1/docker/containers/{id}/remove | docker::remove_container | docker:write | yes | closed | Bollard direct Docker socket | #6/RP-18/30 Docker policy |
| POST | /api/v1/docker/containers/{id}/pause | docker::pause_container | docker:write | yes | closed | Bollard direct Docker socket | #6/RP-18/30 Docker policy |
| POST | /api/v1/docker/containers/{id}/unpause | docker::unpause_container | docker:write | yes | closed | Bollard direct Docker socket | #6/RP-18/30 Docker policy |
| POST | /api/v1/docker/containers/{id}/exec | docker::exec_container | docker:write | yes | closed | Bollard direct Docker socket | #6/RP-18/30 Docker policy |
| GET | /api/v1/docker/containers/{id}/logs | docker::get_container_logs | docker:read | no (Docker host data) | closed | Bollard direct Docker socket | #6/RP-18/30 Docker policy |
| GET | /api/v1/docker/containers/{id}/inspect | docker::inspect_container | docker:read | no (Docker host data) | closed | Bollard direct Docker socket | #6/RP-18/30 Docker policy |
| GET | /api/v1/docker/containers/{id}/stats | docker::container_stats | docker:read | no (Docker host data) | closed | Bollard direct Docker socket | #6/RP-18/30 Docker policy |
| GET | /api/v1/docker/images | docker::list_images | docker:read | no (Docker host data) | closed | Bollard direct Docker socket | #6/RP-18/30 Docker policy |
| POST | /api/v1/docker/images/pull | docker::pull_image | docker:write | yes | closed | Bollard direct Docker socket | #6/RP-18/30 Docker policy |
| POST | /api/v1/docker/images/prune | docker::prune_images | docker:write | yes | closed | Bollard direct Docker socket | #6/RP-18/30 Docker policy |
| POST | /api/v1/docker/images/{id}/remove | docker::remove_image | docker:write | yes | closed | Bollard direct Docker socket | #6/RP-18/30 Docker policy |
| GET | /api/v1/docker/networks | docker::list_networks | docker:read | no (Docker host data) | closed | Bollard direct Docker socket | #6/RP-18/30 Docker policy |
| POST | /api/v1/docker/networks | docker::create_network | docker:write | yes | closed | Bollard direct Docker socket | #6/RP-18/30 Docker policy |
| POST | /api/v1/docker/networks/{id}/remove | docker::remove_network | docker:write | yes | closed | Bollard direct Docker socket | #6/RP-18/30 Docker policy |
| POST | /api/v1/docker/networks/{id}/connect | docker::connect_network | docker:write | yes | closed | Bollard direct Docker socket | #6/RP-18/30 Docker policy |
| POST | /api/v1/docker/networks/{id}/disconnect | docker::disconnect_network | docker:write | yes | closed | Bollard direct Docker socket | #6/RP-18/30 Docker policy |
| GET | /api/v1/docker/volumes | docker::list_volumes | docker:read | no (Docker host data) | closed | Bollard direct Docker socket | #6/RP-18/30 Docker policy |
| POST | /api/v1/docker/volumes | docker::create_volume | docker:write | yes | closed | Bollard direct Docker socket | #6/RP-18/30 Docker policy |
| POST | /api/v1/docker/volumes/prune | docker::prune_volumes | docker:write | yes | closed | Bollard direct Docker socket | #6/RP-18/30 Docker policy |
| GET | /api/v1/docker/volumes/{name} | docker::inspect_volume | docker:read | no (Docker host data) | closed | Bollard direct Docker socket | #6/RP-18/30 Docker policy |
| POST | /api/v1/docker/volumes/{name}/remove | docker::remove_volume | docker:write | yes | closed | Bollard direct Docker socket | #6/RP-18/30 Docker policy |
| GET | /api/v1/firewall/status | firewall::get_firewall_status | firewall:read | no | socket | privileged execute / execute_audited → V1 socket → journal | RP-07/watchdog VM |
| GET | /api/v1/firewall/rules | firewall::list_iptables_rules | firewall:read | no | socket | privileged execute / execute_audited → V1 socket → journal | RP-07/watchdog VM |
| POST | /api/v1/firewall/rules | firewall::add_iptables_rule | firewall:write | yes | socket | V1 apply → policy denies free-form iptables.append | RP-07 semantic rule policy |
| DELETE | /api/v1/firewall/rules/{chain} | firewall::delete_iptables_rule | firewall:write | yes | socket | privileged execute / execute_audited → V1 socket → journal | RP-07/watchdog VM |
| POST | /api/v1/firewall/port | firewall::enable_port | firewall:write | yes | socket | privileged execute / execute_audited → V1 socket → journal | RP-07/watchdog VM |
| GET | /api/v1/webserver/status | webserver::get_webserver_status | AuthUser | possible (config test/log/module effects) | closed | nginx/apache/caddy config test + status commands | #4/RP-27 safe inspect |
| GET | /api/v1/webserver/sites | webserver::list_nginx_sites | AuthUser | no | read | metadata/config reads (nginx/apache/caddy) | #4/RP-27 resource adoption |
| POST | /api/v1/webserver/sites | webserver::create_nginx_site | site:write | yes | closed | direct config write/symlink/delete + test/reload | Use managed discover/adopt + Changes; legacy remains closed |
| DELETE | /api/v1/webserver/sites/{name} | webserver::delete_nginx_site | site:write | yes | closed | direct config write/symlink/delete + test/reload | Use managed discover/adopt + Changes; legacy remains closed |
| POST | /api/v1/webserver/sites/{name}/enable | webserver::enable_nginx_site | site:write | yes | closed | direct config write/symlink/delete + test/reload | Use managed discover/adopt + Changes; legacy remains closed |
| POST | /api/v1/webserver/sites/{name}/disable | webserver::disable_nginx_site | site:write | yes | closed | direct config write/symlink/delete + test/reload | Use managed discover/adopt + Changes; legacy remains closed |
| POST | /api/v1/webserver/reload | webserver::reload_nginx | site:write | yes | closed | direct config write/symlink/delete + test/reload | Use managed discover/adopt + Changes; legacy remains closed |
| GET | /api/v1/webserver/apache/status | sites::apache_status | AuthUser | possible (config test/log/module effects) | closed | nginx/apache/caddy config test + status commands | #4/RP-27 safe inspect |
| GET | /api/v1/webserver/apache/sites | sites::list_apache_sites | AuthUser | no | read | metadata/config reads (nginx/apache/caddy) | #4/RP-27 resource adoption |
| POST | /api/v1/webserver/apache/sites | sites::create_apache_site | site:write | yes | closed | direct config write/symlink/delete + test/reload | #4/RP-27 managed config adapter |
| DELETE | /api/v1/webserver/apache/sites/{name} | sites::delete_apache_site | site:write | yes | closed | direct config write/symlink/delete + test/reload | #4/RP-27 managed config adapter |
| POST | /api/v1/webserver/apache/sites/{name}/enable | sites::enable_apache_site | site:write | yes | closed | direct config write/symlink/delete + test/reload | #4/RP-27 managed config adapter |
| POST | /api/v1/webserver/apache/sites/{name}/disable | sites::disable_apache_site | site:write | yes | closed | direct config write/symlink/delete + test/reload | #4/RP-27 managed config adapter |
| POST | /api/v1/webserver/apache/reload | sites::reload_apache | site:write | yes | closed | direct config write/symlink/delete + test/reload | #4/RP-27 managed config adapter |
| GET | /api/v1/webserver/caddy/status | sites::caddy_status | AuthUser | possible (config test/log/module effects) | closed | nginx/apache/caddy config test + status commands | #4/RP-27 safe inspect |
| GET | /api/v1/webserver/caddy/sites | sites::list_caddy_sites | site:write | no | read | metadata/config reads (nginx/apache/caddy) | #4/RP-27 resource adoption |
| POST | /api/v1/webserver/caddy/sites | sites::create_caddy_site | site:write | yes | closed | direct config write/symlink/delete + test/reload | #4/RP-27 managed config adapter |
| DELETE | /api/v1/webserver/caddy/sites/{name} | sites::delete_caddy_site | site:write | yes | closed | direct config write/symlink/delete + test/reload | #4/RP-27 managed config adapter |
| POST | /api/v1/webserver/caddy/sites/{name}/enable | sites::enable_caddy_site | site:write | yes | closed | direct config write/symlink/delete + test/reload | #4/RP-27 managed config adapter |
| POST | /api/v1/webserver/caddy/sites/{name}/disable | sites::disable_caddy_site | site:write | yes | closed | direct config write/symlink/delete + test/reload | #4/RP-27 managed config adapter |
| POST | /api/v1/webserver/caddy/reload | sites::reload_caddy | site:write | yes | closed | direct config write/symlink/delete + test/reload | #4/RP-27 managed config adapter |
| GET | /api/v1/ssl/providers | ssl::list_acme_providers | AuthUser | no | read | static provider/plugin catalog | RP-07 + RP-08 secret_ref/ACME; #4 deploy |
| GET | /api/v1/ssl/accounts | ssl::list_acme_accounts | AuthUser | possible (autoinstall/locks/log) | closed | find_certbot → ensure_certbot + certbot/OpenSSL; config/cert file writes | RP-07 + RP-08 secret_ref/ACME; #4 deploy |
| POST | /api/v1/ssl/accounts | ssl::register_acme_account | cert:issue | yes | closed | find_certbot → ensure_certbot + certbot/OpenSSL; config/cert file writes | RP-07 + RP-08 secret_ref/ACME; #4 deploy |
| GET | /api/v1/ssl/certificates | ssl::list_certificates | AuthUser | possible (autoinstall/locks/log) | closed | find_certbot → ensure_certbot + certbot/OpenSSL; config/cert file writes | RP-07 + RP-08 secret_ref/ACME; #4 deploy |
| GET | /api/v1/ssl/certificates/{domain} | ssl::get_certificate_detail | AuthUser | possible (autoinstall/locks/log) | closed | find_certbot → ensure_certbot + certbot/OpenSSL; config/cert file writes | RP-07 + RP-08 secret_ref/ACME; #4 deploy |
| DELETE | /api/v1/ssl/certificates/{domain} | ssl::delete_certificate | cert:issue | yes | closed | find_certbot → ensure_certbot + certbot/OpenSSL; config/cert file writes | RP-07 + RP-08 secret_ref/ACME; #4 deploy |
| POST | /api/v1/ssl/issue | ssl::issue_certificate | cert:issue | yes | closed | find_certbot → ensure_certbot + certbot/OpenSSL; config/cert file writes | RP-07 + RP-08 secret_ref/ACME; #4 deploy |
| POST | /api/v1/ssl/renew/{domain} | ssl::renew_certificate | cert:issue | yes | closed | find_certbot → ensure_certbot + certbot/OpenSSL; config/cert file writes | RP-07 + RP-08 secret_ref/ACME; #4 deploy |
| POST | /api/v1/ssl/deploy | ssl::deploy_certificate | cert:deploy | yes | closed | find_certbot → ensure_certbot + certbot/OpenSSL; config/cert file writes | RP-07 + RP-08 secret_ref/ACME; #4 deploy |
| POST | /api/v1/ssl/setup | ssl::setup_certbot | cert:deploy | yes | closed | find_certbot → ensure_certbot + certbot/OpenSSL; config/cert file writes | RP-07 + RP-08 secret_ref/ACME; #4 deploy |
| POST | /api/v1/ssl/upload | ssl::upload_certificate | cert:issue | no (encrypted control DB) | control | in-memory TLS verification → AES-GCM secrets → secret_ref | RP-08 managed TLS deployment / ACME jobs VM |
| POST | /api/v1/ssl/self-signed | ssl::self_signed_certificate | cert:issue | yes | closed | find_certbot → ensure_certbot + certbot/OpenSSL; config/cert file writes | RP-07 + RP-08 secret_ref/ACME; #4 deploy |
| GET | /api/v1/monitor | monitor::monitor_sse | session-bound one-time ticket or Bearer | no | read | bounded SSE; global/per-user quota; drop slow consumers; session recheck | RP-39 VM performance baseline |
| POST | /api/v1/monitor/tickets | monitor::issue_sse_ticket | AuthUser + ticket quota | no | control | SQLite SSE ticket; sysinfo stream | RP-12/jobs SSE |
| GET | /api/v1/installer/list | installer::list_software | app:read | no | read | static catalog | — |
| POST | /api/v1/installer/install | installer::install_software | app:install | yes | closed | web::block + installer shell/package/build commands | RP-07; source installers paused |
| POST | /api/v1/installer/uninstall | installer::uninstall_software | app:uninstall | yes | closed | web::block + installer shell/package/build commands | RP-07; source installers paused |
| GET | /api/v1/admin/users | admin::list_users | AdminUser/user:admin | no | control | SQLite user/role/session transaction | — |
| POST | /api/v1/admin/users | admin::create_user | AdminUser/user:admin | no | control | SQLite user/role/session transaction | — |
| PUT | /api/v1/admin/users/{id} | admin::update_user | AdminUser/user:admin | no | control | SQLite user/role/session transaction | — |
| DELETE | /api/v1/admin/users/{id} | admin::delete_user | AdminUser/user:admin | no | control | SQLite user/role/session transaction | — |
| POST | /api/v1/admin/users/{id}/reset-password | admin::reset_password | AdminUser/user:admin | no | control | SQLite user/role/session transaction | — |
| GET | /api/v1/service/list | service::list_services | AuthUser | no | socket | privileged execute / execute_audited → V1 socket → journal | #3 Jobs/lease generation |
| POST | /api/v1/service/{name}/start | service::start_service | service:write | yes | socket | privileged execute / execute_audited → V1 socket → journal | #3 Jobs/lease generation |
| POST | /api/v1/service/{name}/stop | service::stop_service | service:write | yes | socket | privileged execute / execute_audited → V1 socket → journal | #3 Jobs/lease generation |
| POST | /api/v1/service/{name}/restart | service::restart_service | service:write | yes | socket | privileged execute / execute_audited → V1 socket → journal | #3 Jobs/lease generation |
| GET | /api/v1/service/{name}/status | service::get_service_status | service:write | no | socket | privileged execute / execute_audited → V1 socket → journal | #3 Jobs/lease generation |
| POST | /api/v1/changes/preview | changes::preview | service:write / site:write / docker:write by resource | no | socket | RBAC -> read-only runner observe/hash/policy -> expiring typed plan | RP-12/18/30 VM recovery and health acceptance |
| POST | /api/v1/changes/apply | changes::apply | service:write / site:write / docker:write by resource | yes (async job) | socket | RBAC + baseline -> job/intent/lease -> 202 -> runner checked systemd or atomic Nginx transaction; atomic queue/audit admission limits | RP-12/18/30 VM recovery and health acceptance |
| GET | /api/v1/changes/{id} | changes::get_change | service:write / site:write / docker:write by resource | no | control | RBAC -> persisted change/plan/job | RP-12/18/30 VM recovery and health acceptance |
| GET | /api/v1/jobs/{id} | changes::get_job | service:write / site:write / docker:write by resource | no | control | RBAC -> persisted state/result/events | RP-12/18/30 VM recovery and health acceptance |
| POST | /api/v1/jobs/{id}/reconcile | changes::reconcile | service:write / site:write / docker:write by resource | no | socket | RBAC -> reconciling -> runner inspect only -> durable evidence | RP-12/18/30 VM recovery and health acceptance |
| POST | /api/v1/jobs/{id}/cancel | changes::cancel | service:write / site:write / docker:write by resource | no | control | RBAC -> queued cancellation or running cancellation request | RP-12/18/30 VM recovery and health acceptance |
| GET | /api/v1/webserver/managed/{name}/discover | webserver::discover_managed | site:write | no | socket | RBAC -> runner observe_nginx allowlist/hash/source; no journal or host write | RP-27; native Nginx VM acceptance |
| POST | /api/v1/webserver/managed/{name}/adopt | webserver::adopt_managed | site:write | no | socket | RBAC -> runner observe hash -> explicit baseline/version/audit transaction; no host write | RP-27; native Nginx VM acceptance |
| POST | /api/v1/compose/{project}/credentials | compose::credential | docker:write | no (encrypted control DB) | control | immutable project credential → AES-GCM secrets → secret_ref | RP-08/18/30 VM key provisioning |
| GET | /api/v1/system/metrics | metrics::get | user:admin | no | read | fixed numeric process counters and SQLite queue gauges; no labels or secrets | RP-39 VM performance baseline |
| POST | /api/v1/jobs/tickets | jobs_stream::ticket | AuthUser + service:write or site:write or docker:write | no | control | SQLite one-time session-bound jobs ticket; live ticket cap | — |
| GET | /api/v1/jobs/{id}/events/stream | jobs_stream::stream | one-time jobs ticket + current resource permission | no | read | bounded job_events cursor replay; shared SSE quota; session/permission recheck; rejects query JWT | RP-39 VM performance baseline |

`src/api/v1/mod.rs` 中的 `ping`（Session counter）和 `pid_runing`（进程只读检查）带宏定义但未注册到 v1 scope，因此不是可达 API；本审计明确记录它们，不将死代码当作暴露路由。panel binary 的 `/hello/{name}` 示例入口在 v1 之外，只返回文本，无宿主写。`src/bin/rp.rs` 是独立维护 CLI，不是 HTTP 特权后门。

部署样例见 [panel unit](../deploy/rustpanel.service.example)、[runner unit](../deploy/rp-runner.service.example) 和 [协议/部署说明](runner-protocol.md)。尚未在 Ubuntu 24.04 原生 VM 验收 root:rustpanel 跨 UID/GID、docker deny、systemd hardening、真实 systemd/firewall 命令、策略越权和业务健康；本清单与无害 fixture 集成测试只构成源码/测试证据，不宣称切片 #2 的 VM DoD 或 CP0 已完成。


Nginx 受管写仅走 Changes/Jobs：runner 独立渲染、验证候选、原子发布/fsync、reload、loopback probe；失败回滚配置并验证恢复。旧自由配置、独立 reload 和 symlink enable/disable 路由继续关闭，避免绕过 drift/租约。discover/adopt 不执行 nginx 命令、不写宿主或 journal；adopt 明确提交 observed_hash，只写控制库基线/版本/审计。

切片 #7：Jobs 票据端点只接受 `jobs`，monitor 票据端点仍只接受 `monitor`。流连接不接受 query JWT；Jobs 根据当前资源写权限再次授权。指标限定 `user:admin`，只返回固定数值字段。配额与恢复流程见 [配额、Jobs SSE 与 KEK 轮换](quotas-sse-kek-rotation.md)。
