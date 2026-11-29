# 开发进度与验证记录

日期：2026-10-10（各批次）；本次文档重构 2026-10-11。**原始任务定义保存在历史[开发方案 v0.2](development-plan-v0.2.md)**（RP-01..RP-43 的原始拆分），**当前范围、优先级与阶段划分以新版[开发方案 v0.3](development-plan.md)为准**。规划中的代码基线保留不变；本文件记录后续实施状态，避免把已有源码、设计目标和经过测试的行为混在一起。

## 首批：认证访问边界

| 任务 | 状态 | 本次实现 | 后续边界 |
| --- | --- | --- | --- |
| RP-04 SSL 敏感路由立即认证 | 已实现并验证 | 所有 SSL handler 认证；写操作暂用当前 admin 角色 | 资源范围 RBAC 属 RP-03 |
| RP-02 fail-closed / 禁用检查 | 已实现并验证 | 查询错误/池耗尽返回 503；禁用/不存在/改密拒绝；以 DB 角色授权 | 见 RP-23 会话撤销 |
| RP-25 消除公开密钥默认回退 | 已实现并验证 | 强制独立环境变量、长度/空白/旧默认值校验；监听前拒启 | 实例自动生成/受限文件加载和完整轮换仍需 bootstrap 扩展 |
| RP-05 SSE 一次性票据 | 已实现并验证（见第九批） | 建连认证复用 DB；一次性票据/禁 query JWT/周期撤销见第九批 | — |
| RP-11 可复现依赖 | 部分→本批补齐 deny 门禁 | 提交 Cargo.lock；Rust 1.88；CI `--locked`；`deny.toml` + CI `cargo deny check --deny warnings`（见第十一批） | SBOM、产物签名和双架构属 RP-16 / 后续 |

兼容变更和部署步骤见[安全密钥配置](security-bootstrap.md)。

## 第二批：RP-13 schema 迁移与 SQLite 热备

| 任务 | 状态 | 本次实现 | 后续边界 |
| --- | --- | --- | --- |
| RP-13 版本化 schema 迁移与 SQLite 一致性热备 | 已实现并验证 | `schema_migrations`；空库/旧库采纳；checksum 拒启；`VACUUM INTO` 热备校验 | CLI `rp backup panel` 属 RP-43 |

## 第三批：RP-01 Argon2id 与移除明文初始密码

| 任务 | 状态 | 本次实现 | 后续边界 |
| --- | --- | --- | --- |
| RP-01 Argon2id 与旧用户迁移 | 已实现并验证 | 迁移 `002`；Argon2id；SHA-1 登录即时重哈希；删除 `initial_password`；一次性口令不落库 | 前端强制改密 UX 可继续收紧 |

## 第四批：RP-23 可撤销会话与登录限流

| 任务 | 状态 | 本次实现 | 后续边界 |
| --- | --- | --- | --- |
| RP-23 sessions / 撤销 / 限流 | 已实现并验证 | 迁移 `003`：`sessions` 表 + `token_version`；JWT `sub` 仅 user id，含 `jti`/`iat`/`exp`/`ver`；登录建会话；`/login/logout` 撤销；改密/重置 bump version 并撤销全部会话；账号+IP 登录失败限流 | refresh cookie 轮换、CSRF、kid 多密钥窗口、会话清理定时任务仍可增强；RP-05 SSE 票据未做 |

要点：

- Schema 期望版本：RP-23=**3**，RP-03=**4**，RP-09=**5**，RP-05=**6**，RP-08=**7**。
- 旧版把 password 哈希放进 JWT `sub` 的令牌不再被接受，用户需重新登录。
- 访问令牌不再包含口令字段。

## 第五批：RP-03 资源范围 RBAC

| 任务 | 状态 | 本次实现 | 后续边界 |
| --- | --- | --- | --- |
| RP-03 资源范围 RBAC | 已实现并验证 | 迁移 `004_rbac`：`roles`/`permissions`/`role_permissions`/`user_roles`；内置 admin/operator/viewer；`require_perm` + `AdminUser`（`user:admin`）；installer/sites/firewall/file 写与 nginx 站点写受权限约束；新建用户默认 viewer；权限查 DB 即时生效 | Docker/process/service 写权限可继续收紧；资源实例级范围（按站点/路径）属后续增强 |

## 第六批：RP-06 文件路径边界与原子写

| 任务 | 状态 | 本次实现 | 后续边界 |
| --- | --- | --- | --- |
| RP-06 dirfd 文件边界与写保护 | 已实现并验证 | `path_bounds`：`RP_FILE_ROOTS` / `RP_FILE_EXPERT_MODE`；拒绝 `..`/根外绝对路径/软链；Linux `openat2(RESOLVE_BENEATH\|NO_SYMLINKS)` + dirfd `O_NOFOLLOW` 回退；file list/save/content 越界 403；同目录临时文件 + rename 原子写 | 上传/解压 zip-slip 与压缩炸弹属 C.9；写入经特权 runner 属 RP-07 |

要点：

- 未配置时默认受管根为 `/www` 与 `/var/www`（不是 `/`）；`RP_FILE_EXPERT_MODE=1` 才允许以 `/` 为根。
- 越界与软链逃逸返回 **403**（不再仅用 `contains("..")` 的 400）。

## 第七批：RP-07 受限特权 runner

| 任务 | 状态 | 本次实现 | 后续边界 |
| --- | --- | --- | --- |
| RP-07 受限 runner 与命令执行器 | 已实现并验证 | `src/privileged/`：动作白名单（iptables/ufw/systemctl）；参数校验拒 shell 元字符；`Command::new`+argv；超时+进程组 SIGKILL；输出上限；firewall 与 service 写路径经 runner；`operation_id` 追踪 | 独立二进制 + Unix socket/SO_PEERCRED、主进程降权与 Docker socket 隔离属部署/后续切片；installer/webserver/ssl 命令面可继续迁入 |

要点：

- 注入用例（`;`、`$()`、反引号、换行）在 runner 边界拒绝，不进入 shell。
- job_id 可空；M1 队列（RP-12）再接入。审计 intent 持久化属 RP-09。

## 验证范围

- 既有安全集成测试保留并改为会话 JWT：无凭据 SSL 401、角色 403、禁用/`token_version`/删除用户拒绝、登出后立即失效、池耗尽 503、缺密钥拒启。
- Argon2id / SHA-1 重哈希单测；登录限流单测；迁移到版本 4 + 热备校验。
- 断言访问令牌字符串不含口令哈希。
- Viewer 对 installer install、nginx 建站、firewall 规则写、file save 返回 403。
- 文件路径：`..`/根外路径/软链逃逸 403；受管根内 list 与原子写单测通过。
- Runner：参数注入拒绝；超时杀进程；firewall HTTP 注入 403。
- 审计：intent 落库后才执行；params 脱敏；outbox 可 delivered/retry。

构建和测试命令：`cargo test --locked`；本批结果为 55 个测试全部通过（39 个库测试 + 16 个集成测试）。系统级 TLS、ACME、浏览器回归和跨架构尚未验证。

## 第八批：RP-09 审计 intent / outbox / 脱敏

| 任务 | 状态 | 本次实现 | 后续边界 |
| --- | --- | --- | --- |
| RP-09 审计 intent/outbox/脱敏 | 已实现并验证 | 迁移 `005_audit`：`audit_intents`/`audit_events`/`audit_outbox`；高危动作先持久化 intent，失败则 503 拒绝执行；params/detail 脱敏；结果入 outbox 可重投；firewall/service 经 `execute_audited`，file save 挂 intent | 异步投递 worker、installer/ssl/docker 全覆盖、PTY 会话录制属后续 |

## 第九批：RP-05 一次性 SSE 票据

| 任务 | 状态 | 本次实现 | 后续边界 |
| --- | --- | --- | --- |
| RP-05 一次性 SSE 票据与连接撤销 | 已实现并验证 | 迁移 `006_sse_tickets`；`POST /monitor/tickets` 签发 ≤60s 一次性 stream 绑定票据；`GET /monitor?ticket=` 原子兑换；拒绝 `?token=` 长期 JWT；Bearer 头仍可用；流内周期校验账号禁用并关闭；前端改走票据 | 慢客户端背压/连接配额属后续；jobs SSE 可复用同一表 |

## 验证范围（累计）

- 既有安全集成测试 + file_bounds / privileged_runner / 审计单测。
- SSE：query JWT 401；票据一次性；错 stream 拒绝；兑换后复用 401。

构建和测试命令：`cargo test --locked`；本批结果见各后续批次。系统级 TLS、ACME、浏览器回归和跨架构尚未验证。

## 第十批：RP-10 TLS / bootstrap / CSRF

| 任务 | 状态 | 本次实现 | 后续边界 |
| --- | --- | --- | --- |
| RP-10 TLS/bootstrap/cookie/CSRF | 已实现并验证 | 非 loopback 明文绑定拒启（需显式 `RP_ALLOW_INSECURE_PUBLIC_BIND`，证书环境变量不能启用 TLS）；cookie `Secure`/`HttpOnly`/`SameSite=Lax`；cookie 写请求 Origin/Referer CSRF；`must_change_password` 门禁 + `POST /user/change-password`；示例 host `127.0.0.1` | 进程内 rustls 终结、ACME 面板证书、security_dir 轮换 UI 仍可增强 |

要点：测试累计 **63** 通过（44 库 + 19 集成）。

## 第十一批：RP-11 供应链门禁

| 任务 | 状态 | 本次实现 | 后续边界 |
| --- | --- | --- | --- |
| RP-11 依赖锁定与 cargo-deny | 已实现并验证（deny 门禁） | `deny.toml`：许可白名单、advisory 有期限忽略（rust-crypto / reqwest 0.11 树）、sources 仅 crates.io；CI `supply-chain` 任务固定 `cargo-deny` 0.20.2 并 `cargo deny check --deny warnings`；包 `license` 修正为 SPDX `Apache-2.0` | SBOM/签名/双架构属 RP-16；`multiple-versions=allow` 待 crypto/HTTP 栈清理后收紧；rust-crypto/reqwest 升级后撤销 advisory ignore |

要点：

- 本地验证：`cargo deny check --deny warnings` → advisories/bans/licenses/sources 均 ok。
- 既有 `cargo test --locked` / `--locked` build 门禁保留。

## 第十二批：RP-08 秘密信封加密

| 任务 | 状态 | 本次实现 | 后续边界 |
| --- | --- | --- | --- |
| RP-08 DEK/KEK secrets | 已实现并验证（存储原语） | 迁移 `007_secrets`：`secret_keys`/`secrets`；AES-256-GCM 信封（随机 DEK + KEK wrap）；`RP_MASTER_KEY`（64 hex）或 `RP_MASTER_KEY_FILE`/`/etc/rustpanel/master.key`；缺 KEK 拒启；put/get/rewrap；离线 DB 无明文单测 | 业务面（DB/ACME/S3）全面改走 `secret_ref`、备份导出与 KEK 演练 UI、API token 不可逆 hash 表属后续 |

要点：`cargo test --locked` **73** 通过（53 库 + 20 集成）；schema 期望版本 **7**。

## 第十三批：安全栈合并评审与修复（2026-10-10）

RP-01~RP-13 十一个 PR（#4~#14）按堆叠链逐个评审后合入 `dev`。评审发现两个必须修复的问题，已作为修复提交随对应 PR 合入：

| 发现 | 严重度 | 处置 |
| --- | --- | --- |
| RP-03：22 个 docker handler 与 process kill/list、log list/read 仅 `AuthUser`，viewer 可越权操作宿主 | BLOCKER | 修复提交补挂 `require_perm`（docker:read/write、process:read/write、log:read），新增 viewer 越权拒绝与放行回归测试 |
| RP-06：openat2 只做校验即丢弃 fd，后续按完整路径重开，仅叶子受 `O_NOFOLLOW` 保护，中间目录换软链仍可逃逸 | MAJOR | 修复提交改为 fd 锚定：`open_bound_file` 返回校验时打开的 fd（openat2 `RESOLVE_BENEATH\|NO_SYMLINKS` 优先，逐组件 `openat` 兜底）；目录列举经 `/proc/self/fd` 固定 inode；写入走父目录 fd 的 `openat`+`renameat` 并 fsync 父目录；新增中间目录交换回归测试 |

合并后验证：`cargo test --locked` **76** 通过（53 库 + 23 集成）；dev 树与本地验证树逐字节一致；`build`/`supply-chain` CI 通过。

### 评审遗留项（按优先级）

1. **撤销失败被吞**：`admin.rs`/`user.rs` 改密后 `let _ = sessions::bump_token_version/revoke_all_for_user`——撤销写失败时旧 JWT 仍有效但返回 200，应传播错误。
2. **登录限流内存无上限**：`rate_limit.rs` 对未认证端点的任意用户名/IP 建桶且不淘汰（DoS）；`clear_success` 清空整个 per-IP 桶；`realip_remote_addr()` 信任转发头。
3. **outbox 无投递 worker**：`audit/store.rs` 的 pending/retry 函数无生产调用方（「可重投」未兑现）；事件与 outbox 写入非同事务；结果写失败被吞、intent 停留 pending。
4. **行只增不减**：`sessions`/`sse_tickets`（含已消费/过期）/`audit_outbox` 无清理；`POST /monitor/tickets` 无限流。建议并入 RP-12 jobs。
5. **monitor SSE 阻塞调用**：`poll_next` 在异步线程做阻塞 `pool.get()`+SQLite 查询（每 10s/连接），应改 `web::block`/channel；前端 EventSource 重连会一直复用已消费票据（401 风暴），需重新取票。
6. **RBAC 双真相**：legacy `authority='admin'` 回退恒全权限；admin 更新用户与角色分配非一个事务；operator 的 `cert:issue/deploy` 因 ssl 路由要求 AdminUser 而不可达。
7. **RP-08 无业务调用方**：`secrets` 存储只有测试使用，ACME/TLS 私钥仍明文落盘（`ssl.rs`）；DEK/KEK 明文无 zeroize；`decrypt` 不比对 `key_id`。
8. **杂项**：`verify_sha1` 与 token 口令比较非常数时间（改 `subtle`）；`log.rs read_log` 仍在边界层外接受任意绝对路径；CSRF 中间件因无 cookie 认证流而近乎空转（保留作纵深防御，引入 cookie 流前不得移除）；RP-07 特权隔离（socket runner/降权）与输出上限前置仍未做（已在「接下来」跟踪）；deny advisory ignore 未设期限、`multiple-versions=allow` 待收紧。


## 第十四批：遗留项修复（issues #15–#18、#21）

评审遗留项按 issue 逐个修复合入（每个独立 PR，均附回归测试）：

| Issue | 修复 | PR |
| --- | --- | --- |
| #15 撤销失败被吞 | 改密/重置/禁用/删除全部 \`BEGIN IMMEDIATE\` 事务化，撤销失败整体回滚返回 5xx；删除用户先清 sessions/user_roles（顺带修复 Diesel SQLite 外键强制下删除必 500 的既有 bug） | #22 |
| #16 限流内存无上限 | \`check()\` 零分配；两 map 上限 10k 桶（超限先清过期再按最久未失败淘汰）；per-IP 桶按账号归属清理，成功登录不再重置整个 IP 桶 | #23 |
| #17 outbox/清理 | \`complete_intent\` 事务化；维护任务（30s outbox 投递到面板日志 + 每小时对账/清理：session、票据、90 天审计行）；票据签发每用户 10 张上限（429）；\`audited.rs\`/\`file.rs\` 不再吞结果写错误 | #24 |
| #18 SSE 阻塞 | SSE 体改为 spawn 任务 + mpsc 通道，状态检查与 sysinfo 采集走 \`spawn_blocking\`；前端断线重新取票重连（指数退避、8 次上限） | #25 |
| #19 RBAC 单一真相 | 移除 legacy authority 回退（无角色行即无权限）；ssl 变更端点改走 \`cert:issue\`/\`cert:deploy\`（operator 权限首次可达）；update_user 事务性已在 #22 完成 | #27 |
| #21 杂项 | \`verify_sha1\` 常数时间比较（subtle）；\`read_log\` 纳入 managed-root 边界（log roots 默认 runtime/logs + /var/log，可用 RP_LOG_ROOTS 覆盖）+ 20 万行内存上限；CSRF wrong-Origin 拒绝测试；deny advisory ignore 全部加 2027-03-31 期限；备份校验 SQLite URI 路径编码 | #26 |

当时剩余：#20（secrets 接入业务面）。2026-11-30 切片 #6 已接入 PG 部署和 TLS 加密导入，消除“只有测试调用”的遗留；完整 ACME/TLS 发布及 S3 等扩展仍单独追踪，见文末。

## 第十五批：PR #2 打捞（#28/#29/#30）

8 月的前端大分支（29 commit，标题仅覆盖首个）按拆解方案分三个 PR 落地，原 PR #2 关闭：

| 部分 | 内容 | PR |
| --- | --- | --- |
| A 后端小件 | SSE \`Content-Encoding: identity\`（修复 Compress 中间件缓冲事件流）、负载 1/5/15 统计、进程 PID 搜索 | #28 |
| B Docker 功能面 | create 扩展（端口/env/重启策略白名单/网络模式）、images/volumes prune、one-shot exec（\`docker:write\`） | #29 |
| C 前端主体 | ui.js 共享原语、仪表盘环形仪表、监控时序图、Docker 卡片网格+详情抽屉、应用商店版本选择、文件管理器、系统信息页、登录打磨；SSE 全部改票据流+断线重新取票；保留 Apache/Caddy 站点段 | #30 |

未打捞：WebSocket 交互终端（原实现纯 \`decode_jwt\` + JWT-in-query，不可救药）→ issue #31 按 RP-35 票据化方案重做；分支 AGENTS.md 重写丢弃。

## 接下来

1. #20 后续扩展：PG 部署与 TLS 导入已在切片 #6 接入 secrets；ACME/TLS 发布 Jobs 与其他凭据消费者仍待实现。
2. #31 容器 WebSocket 终端票据化（RP-35 起步）。
2. RP-07 后续：socket runner / 降权部署。
3. RP-23 增强：refresh 轮换与会话过期清理任务。
4. RP-11 后续：SBOM、签名、依赖重复版本收紧；rust-crypto/reqwest 升级后撤销 deny ignore。
5. 将 DB/ACME/S3 凭证接入 RP-08 `secrets` 表。

未完成全部 M0 前，不把已落地修复称为“生产安全已完成”。

## 2026-10-11 审查整改

以 `1a9cc4b` 为整改基线，逐项修复事务回滚、文件句柄与元数据、明文绑定绕过、登录 cookie、首次改密/登出、会话绑定 SSE、首启凭据交付、迁移历史、权限展示、日志 tail、审计未知状态、维护任务连接池和 KEK 文件权限。新迁移 `008_sse_sessions` 将期望 schema 升至 8，不修改历史迁移。

完整问题映射、验证方法、部署影响与剩余边界见 [审查整改记录](review-remediation.md)。界面结构拆分属于后续维护改进；独立 runner、secret_ref 业务接入、refresh 轮换、SBOM/签名仍按原计划推进，本轮不将 M0 标为完成。最终 Rust 全套 117 项、Node 交互测试 5 项通过；JS 语法与差异检查通过。

## 2026-10-11 文档重构记录

将 `docs/development-plan.md` 重构为 v0.3：原 v0.2 全文（约 1120 行）原样保留于 [development-plan-v0.2.md](development-plan-v0.2.md)，仅在顶部加历史定位，RP-01..RP-43 编号与原始需求保留；新版按 CP0–CP3 重排并把旧计划作为历史证据引用，范围调整与验收条件在当前切片中追踪。新增 [rust-panel-advantages.md](rust-panel-advantages.md) 研究稿，README 增加研究链接并区分现状与规划。本轮为纯文档改动，**未新增运行验收、未启动面板**；运行结论仍以前文批次与 [整改记录](review-remediation.md) 为准。补齐 RAII 析构/子进程管理和无 GC 的资源边界，收紧任务恢复、备份一致性、离线维护与跨产品测量契约；README 改为当前交付路线，避免把历史愿景误读为已实现能力。

## 2026-10-11 CI 配置准备修复

最新 PR #29、#30 的检查通过；失败的是 `dev` 推送运行 [38099427556](https://github.com/sakuradairong/RustPanel/actions/runs/38099427556)（`46b6281`）和 [38101025056](https://github.com/sakuradairong/RustPanel/actions/runs/38101025056)（`30ad06e`）。二者构建与供应链检查均成功，`bootstrap_csrf` 的两个测试失败：登录/登出 Cookie 路径读取被忽略的 `config/conf.yaml`，干净检出中缺少此文件，首次初始化 panic 后另一个测试报 `Once panicked`。本地已有配置掩盖了依赖，文档提交只再次触发同一失败。

在临时空目录运行同一测试程序，无配置时复现退出 101；复制已提交的配置样例后，5 项 Cookie/CSRF 测试全部通过。CI 新增 `Prepare test configuration`，在测试前从 `config/conf.yaml.example`、`config/log4rs.yaml.example` 生成运行配置，不引入部署凭据。按该 workflow 步骤在全新临时目录准备配置，再执行 `cargo test --locked --offline --no-run` 生成的所有测试程序，**117 项测试通过**。整套最终在沙箱外验证，因为沙箱不支持所有者回归所需的 UID/GID；首次沙箱内该项失败不作为通过证据。

## 2026-11-29 CP0 PR 切片 #1：runner protocol + journal/inspect（RP-07/09）

范围按 v0.3 的 C/D/F/H/J 契约实施：同 crate 新增独立 Linux binary `rp-runner`，没有 workspace 重排。保留旧面板 `execute_audited` 调用、认证/RBAC/文件边界/审计/SSE 门禁及全部既有测试；控制库 schema 仍为 **8**，迁移 001–008、Cargo.lock 和原有 CI workflow 均未修改。面板切换 socket、降权部署与 Docker socket deny 留给切片 #2，RP-07/09 的此子集不代表完整 CP0 已完成。

实现与配置详见 [Runner V1 协议说明](runner-protocol.md) 和 [最小 policy 样例](../config/runner-policy.json.example)。新增边界：

- `protocol`：V1 `supported_versions` 显式握手；未知版本/字段拒绝；长度前缀帧（请求 16 KiB、响应 397312 bytes）、动作 deadline ≤60 秒、combined output ≤64 KiB、frame I/O ≤2 秒。`HostOperations` 提供 validate/apply/inspect；客户端不自动重试 apply。
- `policy` / `secure_fs`：先从 `SO_PEERCRED` 获取 UID 并授权，不接受 actor 自报；独立动作/resource/unit 白名单；绝对 executable、逐组件禁 symlink、固定 inode FD 执行、固定 argv、清洗环境。自由参数 `iptables.append` 暂拒绝。socket `0660`，支持安装 GID 与 UID allowlist；policy 与 journal 路径必须由 server 控制，不可由 panel 写入。
- `journal`：独立 `0700` 目录 + `0600` 文件，独占 flock、版本/长度/SHA-256 帧校验；accept（含 hash、真实 peer UID、resource generation）**fsync 后才 spawn**，结果 **fsync 后才应答**；accept 失败/容量不足无动作副作用。容量默认 8 MiB、硬上限 256 MiB，执行前预留结果空间；写失败后停止新写入。
- 幂等与恢复：同 ID/hash 返回已有结果且不重跑；异 hash 为 conflict（409 语义）；inspect 只查索引。重放恢复 generation 高水位，拒绝 stale generation；未终结/unknown 操作阻塞该 resource 的新动作，不以 PID 或更大 generation 推断旧动作已停止。结果持久化失败明确 unknown；不声称回滚。截断/损坏 journal 拒启，要求保全证据并人工恢复，不自动删除历史。
- binary：可注入 socket/policy/journal 路径、容量和允许 UID；SIGTERM/SIGINT 排空当前操作并清理 socket；重启先取得 journal 锁，再恢复自身失效 socket。并发 fork 测试暴露的短暂 FD 继承通过显式 flock unlock 修复。

本轮实测环境为 Rust/Cargo **1.88.0**、Linux 受限沙箱。按 CI 规则仅在缺失时从两个 `.example` 复制运行配置，未提交本地 conf/log4rs 配置。离线依赖足够，无须联网回退。

| 检查 | 本轮结果 |
| --- | --- |
| `cargo test --locked --offline`（宿主机完整运行） | **138/138 全部通过，0 失败，0 ignored**（退出 0） |
| 库单测 | 76/76 通过（本切片新增 2 项：双向帧限额、hash 绑定） |
| 新 `runner_protocol` 集成测试 | **19/19 通过** |
| 既有 admin_transactions / bootstrap_csrf | 7/7、5/5 通过 |
| 既有 file_bounds | 4/4 通过（宿主机下 `atomic_write_preserves_existing_mode_and_owner` 通过） |
| 既有 privileged_runner / rbac | 2/2、6/6 通过 |
| 既有 security / sse_tickets / startup | 15/15、2/2、2/2 通过 |
| `cargo clippy --locked --all-targets` | 退出 0；存在原有 warnings，新 runner 源码/测试无诊断 |
| rustfmt（仅本切片文件）/ `git diff --check` | 通过 |

19 项新集成测试覆盖：协议握手与请求版本不匹配；未知 actor 字段；真实 SO_PEERCRED UID 拒绝；请求帧/输出预算/deadline 上限；慢握手；独立策略校验和 hash 篡改拒绝；绝对路径、symlink、policy group-write 拒绝；accept 不可写及容量不足无动作；lost ack 后 inspect、同 ID/hash 重用、异 hash 冲突；重启重放及 stale generation；结果持久化失败 unknown 和同资源阻塞；合计输出超限/超时；环境清洗/固定 argv；journal 独占锁/截断损坏；binary SIGTERM 排空与 SIGKILL 重启；最大 JSON 转义输出与重放。另用子进程 `RLIMIT_FSIZE` + 忽略 SIGXFSZ 注入**真实 EFBIG**：accept partial-write 时无副作用，final partial-write 时已发生的副作用仅执行一次并返回 unknown，不依赖生产测试开关。

（注：此前 Codex 在受限沙箱内初次运行曾因 `/proc/self/uid_map` 映射限制导致既有的 `atomic_write_preserves_existing_mode_and_owner` 报 `EINVAL`，未放宽测试；随后在宿主机完整重跑 `cargo test --locked --offline`，全部 138/138 项通过。）

**尚未进行的验收**：Ubuntu 24.04 原生 VM 的 root:rustpanel 跨 UID/GID 通信和越权拒绝、systemd hardening、panel 非 root/Docker socket deny、真实宿主命令/业务健康、断电/真实磁盘满与 cgroup 子进程核对、人工 reconcile/unblock、journal 留存/压缩、浏览器与性能基线。测试中的 UID 拒绝使用真实 socket peer credentials 配合不包含当前 UID 的允许集；不冒充已完成跨 UID VM 测试。初始 DoD 的协议版本化、lost ack 后只读 inspect 不重跑及 journal 重放已有本轮测试证据，生产权限隔离仍待后续切片。

## 2026-11-29 CP0 PR 切片 #2：非 root 面板接入 socket runner、路由审计与关写（RP-07）

在 `feat/cp0-slice1-runner-protocol-journal` 上继续实现 v0.3 C/D/H/J 的切片 #2 代码范围。**代码与沙箱集成验证已完成；J 节要求的 Ubuntu 24.04 VM deny/权限部署验收尚未完成，不将 RP-07 或 CP0 标为生产已验证。** 历史迁移 001–008、schema **8**、Cargo.lock 与原有 CI workflow 均未修改；未 push、未 reset。测试运行配置仅在缺失时从 `.example` 复制，保持 gitignored、不提交。

新增文件：

- `src/privileged/dispatch.rs`：统一 Local/Socket 执行模式、强制模式配置校验、非 root/Docker 权限启动检查、未迁移入口关写、lost ack 后只读 inspect 与结果关联检查。
- `tests/panel_runner_integration.rs`：12 项真实 Actix 服务 + Unix socket + RunnerServer/policy/journal 集成测试，其中包含独立 `rp-runner` binary 运行/重启，不操作真实 systemd、防火墙、Docker 或安装器。
- `docs/runner-route-audit.md`、`docs/runner-route-audit.json`：全部 method/path/handler 的权限、宿主写、副作用、执行路径和待迁切片清单；`scripts/check-runner-route-audit.py` 核对注册与两份清单。
- `deploy/rustpanel.service.example`、`deploy/rp-runner.service.example`：候选 systemd unit，包含 User/Group、NoNewPrivileges、ProtectSystem、ReadWritePaths、capabilities 和 socket 0660/父目录所有权说明；明确待 VM 验收。

修改文件：

- `src/privileged/{mod,action,protocol,runner,audited}.rs` 与 `src/audit/store.rs`：所有面板 execute 入口统一分发；共享资源名；保留 V1 wire/hash 契约；审计 generation/hash 与 journal 关联；新增 `Outcome::Unknown` 使用现有字段；PolicyDenied/Unauthorized=403，Conflict/StaleGeneration/ResourceBlocked=409，Unknown=502，JournalUnavailable/Transport=503。runner Unknown 或通信结果未确认都不能返回成功；不自动重发 apply。audit 完成失败返回非成功，保留 pending intent 待现有维护对账。
- `src/api/v1/{firewall,service}.rs`：使用统一错误映射；firewall/status 在 runner 模式不再把通信/策略错误吞成 200。execute 与 execute_audited 都走配置的 socket，失败不回退进程内执行。
- `src/api/v1/{docker,file,installer,process,webserver,sites,ssl}.rs`：已有认证/RBAC 后、任何宿主 I/O/阻塞任务之前关写。Docker 读写全部关闭；file.save、installer install/uninstall、process kill、三个 Web server 写/配置测试、SSL 证书生命周期/自动安装查询全部关闭。默认 Local 模式保留既有行为。
- `src/models/docker/mod.rs`：连接工厂再加一道关写/访问护栏；`src/bin/panel.rs`：bootstrap/监听前校验 runner 配置、非 root 和 Docker 隔离；`src/service/init.rs`：runner 模式不再为旧源码安装器创建 `./server` 目录。
- `docs/runner-protocol.md`、本进度文档：补齐环境变量、HTTP/审计状态、部署步骤、兼容边界和未验收项。

路由审计结果：**94/94** 注册项完整匹配；**10** 项进入 socket（其中自由参数 `iptables.append` 固定由 runner policy 拒绝 403）、**59** 项旧入口在 runner 模式关闭、**16** 项仅只读、**9** 项仅控制库操作。59 个关闭入口含 45 个明确宿主写和 14 个 Docker 读取/潜在写副作用的查询；全部通过 HTTP 逐项验证配置 socket 时为 501、REQUIRED=1 无 socket 时为 503。特别发现 SSL GET 查询会隐式安装 certbot、申请锁/日志，nginx/apache/caddy 状态会执行配置测试，因此没有将它们错误归为纯读。尚无新 `service:read` 权限，service status 仍沿用 service:write；旧认证读取门禁如实记录，未虚构资源授权。

配置契约：`RP_RUNNER_SOCKET` 存在即选 socket，即使 `RP_RUNNER_REQUIRED=0`；REQUIRED=1/true 无绝对 socket 或其他错误配置拒绝执行/拒启。UID 默认 0；generation 默认 1，是显式安装 epoch，**不是已实现的 Jobs 租约分配**。面板启动要求 EUID 非 0，拒绝 docker 主/附加组或常见/DOCKER_HOST Unix socket 的直接写权限；仅做权限检查、不连接 daemon、不依赖 Docker 已安装。完整 ACL/rootless/远程端点约束与系统隔离仍需部署验收。

12 项集成验证涵盖：管理员服务动作与审计/journal ID、hash、resource、generation 一致；独立 binary 防火墙动作与重启重放；execute 读取与 execute_audited 写入都经 socket；Viewer 在 RBAC 层拒绝且 journal 不增长；未知 unit/非法 port 语义/自由规则由 runner 独立 policy 拒绝；结果持久化失败为 HTTP 502、intent/event unknown、后续同资源 409；stale generation 409 与真实 SO_PEERCRED peer 拒绝 403；不可连接 socket 即使 PATH 中有可成功的假本地命令也不回退；audit intent/journal 不可写均拒绝动作；真实 socket 代理丢失 apply 应答后仅 inspect，副作用恰有一条；59 个遗留入口两种配置逐项拒绝；缺 socket 的已迁移路由拒绝；错误配置在创建控制库/首启凭据前拒启。

本轮环境：Rust/Cargo **1.88.0**，宿主机完整实测结果：

| 命令 | 退出码 | 通过/失败/忽略 |
| --- | --- | --- |
| `cargo test --locked --offline --test panel_runner_integration` | **0** | **12 / 0 / 0** |
| `cargo test --locked --offline`（宿主机完整运行） | **0** | **150 / 0 / 0**（全部 150 项通过） |
| `cargo clippy --locked --all-targets` | **0** | 不执行测试；仍有既有 warnings；dispatch/runner/audited 与新增集成测试无诊断 |
| `python3 scripts/check-runner-route-audit.py` | **0** | **94/94** 注册项与 Markdown/JSON 分类一致 |
| `rustfmt --edition 2021 --config skip_children=true --check src/privileged/dispatch.rs src/privileged/runner.rs src/privileged/action.rs src/privileged/audited.rs src/privileged/protocol.rs tests/panel_runner_integration.rs` | **0** | 指定文件格式通过 |
| `git diff --check` | **0** | 无新增空白错误 |

宿主机完整分项：库 **76/76**；admin_transactions **7/7**；bootstrap_csrf **5/5**；file_bounds **4/4**；新 panel_runner_integration **12/12**；privileged_runner **2/2**；rbac **6/6**；runner_protocol **19/19**；security **15/15**；sse_tickets **2/2**；startup **2/2**；binary/doc targets 无测试。（注：Codex 初次在受限沙箱内运行曾因 `/proc/self/uid_map` 映射限制导致既有的 `file_bounds::atomic_write_preserves_existing_mode_and_owner` 报 `EINVAL`，未放宽测试；随后在宿主机完整重跑全部 **150/150** 项通过。）

开发过程中的有意红灯记录：服务 tracer 测试在接入前 **0/1、退出 101**（旧路径 HTTP 500；初始测试数据日期格式曾先导致认证 503，修正数据后复现执行路径缺口）；unknown 响应测试在错误映射修复前 **0/1、退出 101**（500≠502）；process kill 关写测试在护栏前 **0/1、退出 101**（200≠503，仅操作测试自己创建的 sleep 子进程）。增量集成套件先后 **1/1、2/2、3/3、5/5** 退出 0；扩展清单初次为 **10/11、退出 101**（把已走 socket 的 append 错归为 legacy closed，修正清单并保留 policy 拒绝测试），单独 `required_or_socket_mode_closes` 重跑 **1/1、退出 0**，最终 **12/12、退出 0**。一次实现编译因 JSON Value 的 `&String` 转换失败退出 101（未运行测试），已修正为 `&str`；不把开发红灯/编译失败算作最终通过证据。

**仍待验收/后续切片**：Ubuntu 24.04 原生 VM 的跨 UID/GID socket 与 Docker deny、root policy/journal 不可写、systemd hardening、真实服务/防火墙动作与 watchdog、业务健康、断电/真实磁盘满和 cgroup 外部进程核对、人工 reconcile/unblock、浏览器与性能基线。systemd 模板仅做源码检查，未冒充已运行 systemd unit；#3 继续 Jobs/lease/recovery，#4 管理 Nginx 原子发布，#6 Docker/Compose/PG 与 secret_ref。没有把 Local 兼容执行或候选模板当作完整非 root 生产部署证据。

## 2026-11-29 CP0 PR 切片 #3：Changes/Jobs 首个 systemd unit 恢复（RP-12/09）

在 `feat/cp0-slice2-panel-runner-routing` / `6548651e3675` 的 150 项基线上实现。状态：**代码已实现，本地恢复集成验证通过；原生 systemd/跨 UID VM 验收尚未完成**。没有推送分支，也未修改/删除既有测试。未把本地 fixture 或 schema 升级当作完整 CP0/生产验证。

### 交付与边界

- 仅新增 `src/repository/sql/009_changes_jobs.sql`，期望 schema **8 → 9**：change_plans、changes、jobs、resource_leases、job_events；状态 CHECK 覆盖全部设计状态，operation/job/change 分别独立。001–008 与 HEAD **逐字节相同**。新增 8→9 升级测试保留前八条历史/checksum、验证备份版本拒绝和第九条篡改拒绝。
- `src/changes/{model,store,mod}.rs`：300s 计划/hash/状态前提、1000 个未应用计划上限、重新授权、幂等键冲突/复用、单写队列、持久 generation、全局及资源租约、状态事件、queued 取消/运行取消请求、轮询 worker 与 inspect-only 恢复。新操作的 intent、计划应用状态、job/lease 在 `BEGIN IMMEDIATE` 中原子写入；状态/结果、审计 event/outbox 和解锁原子落盘。事务/连接不跨外部 await，测试以单连接池在宿主阻塞期间执行控制库写入证明。
- `src/privileged/{protocol,policy,host,socket}.rs`：V1 checked-systemd 扩展，固定只读 show、受 policy 约束的前置 revision 校验、动作后状态证据同 journal fsync。旧请求/hash/journal 仍可重放；旧 runner 对新字段/方法拒绝，不回退。成功不只看 exit 0；不匹配后置状态确认 failed，无法观察为 unknown。畸形应答与丢失应答都不推断动作未执行。
- 120s 租约过期只将 claimed/running/verifying/reconciling 标 unknown，不窃取、不重派发。reconcile **只调用 inspect(original operation_id)**；持久的退出及后置状态证据可得 verified_success，明确失败得 failed，其余 needs_attention，并保留租约。unknown/needs_attention 阻止新写，即使 lease_expires_at 已过。generation 不从时钟推导，也不会因为重试降低/删除。
- `src/api/v1/changes.rs`、`src/api/route.rs`：六个 API 全部通过 AuthUser 与 **service:write**（查询也沿用此权限），apply 返回 **202 + Location + job**。生产 panel 启动一个持久队列 worker；Local 模式不提供新 Changes 执行。`GET jobs` 带状态事件和脱敏 typed result。
- `src/privileged/audited.rs`：启用 Jobs 引擎后，旧 service/firewall 写入口在 intent 事务中取得相同持久锁，不能绕过 queued/unknown/needs_attention；旧兼容入口保留显式安装 epoch，新的 Jobs 分配值至少高于 runner 观测的高水位。`src/audit/store.rs` 保留仍被 jobs 引用的 intent/event/outbox，防止 90 天维护清理破坏恢复依据；新 FK/保留测试覆盖此关系。
- 更新 [协议/API/租约说明](runner-protocol.md) 与 [路由审计](runner-route-audit.md)/JSON：**100/100** method/path/handler 完整匹配。仍保留原有认证、RBAC、CSRF、文件边界、runner 策略与未迁移路由关闭行为。

可回放的状态链：

```text
queued → claimed → running → verifying → succeeded
queued → claimed → running → failed
queued → claimed → running → unknown → reconciling → verified_success
queued → claimed → running → unknown → reconciling → needs_attention
queued → claimed → running → verifying → unknown → reconciling → verified_success
queued → cancelled
```

最后两条分别覆盖控制库结果/审计落盘失败后的恢复，以及执行前取消。运行取消返回 cancel_requested/202，等待 runner 有界自然退出与后置验证，不假装已停止/已回滚；schema 预留 compensating/compensated，本 systemd 切片的 rollback_kind 明确为 none。

### 验证证据

`tests/changes_jobs_recovery.rs` **18/18**：真实 Actix + schema 9 SQLite + RunnerClient + RunnerServer Unix socket + Journal，只有 root policy 所选 systemctl 可执行文件替换为私有无害状态 fixture。覆盖预览零宿主写/零 journal 增长、unit policy/过期/hash 拒绝、202/完整成功事件链、幂等同 hash 复用与异 hash 409、并发提交复用与互斥、真实代理丢弃 fsynced apply ack 后重启 runner 再 inspect、畸形 ack、runner 输出超限 Unknown、后置 probe 失败、明确退出失败/exit 0 后置不匹配、持久 fencing、queued 取消零副作用、运行取消与短事务、Viewer 六路由 403/权限撤销、drift 两次核验、intent 失败原子回滚、结果落盘失败恢复、不存在 journal 证据时保持 needs_attention、后台轮询、旧路由锁互斥与高水位、审计证据留存。成功/恢复路径的宿主动作计数严格为 **1**；inspect 不增加动作计数。相关场景在 18 个测试中组合覆盖，并非虚报独立测试数量。

环境：Rust/Cargo **1.88.0**，宿主机完整实测结果：

| 命令 | 退出码 | 结果 |
| --- | --- | --- |
| `cargo test --locked --offline`（宿主机完整运行） | **0** | **169/169 全部通过，0 失败，0 忽略** |
| `cargo clippy --locked --all-targets` | **0** | 既有 warnings 仍在；新增 Changes/Jobs、runner 扩展与集成测试无新增诊断 |
| `python3 scripts/check-runner-route-audit.py` | **0** | **100/100** 注册项与 Markdown/JSON 一致 |
| `git diff --check` | **0** | 无新增空白错误 |
| 001–008 与 `git show HEAD:<path>` 二进制比较 | **0** | 所有历史迁移原字节不变 |

宿主机完整分项：库 **77/77**；admin_transactions **7/7**；bootstrap_csrf **5/5**；changes_jobs_recovery **18/18**；file_bounds **4/4**；panel_runner_integration **12/12**；privileged_runner **2/2**；rbac **6/6**；runner_protocol **19/19**；security **15/15**；sse_tickets **2/2**；startup **2/2**。相较基线新增 **19** 项（18 集成 + 1 迁移），原有 150 项全部保留。（注：Codex 初次在受限沙箱内运行曾因 `/proc/self/uid_map` 映射限制导致 `file_bounds::atomic_write_preserves_existing_mode_and_owner` 报 `InvalidInput`，未放宽测试；随后在宿主机完整重跑全部 **169/169** 项通过。）

部署/后续限制：匹配 schema 9 的面板与支持 checked-systemd 扩展的 runner 配套升级，root 显式开放已接管 unit 的目标动作与 status 策略。没有系统级自动补偿、人工解锁接口、job 历史清理/归档、SSE/UI 或业务健康探针；active/inactive 是本竖切的 systemd 后置条件。旧兼容入口持有的未知租约需离线核验，不能从 Jobs API 虚构对应作业。Ubuntu 24.04 原生 systemd、跨 UID/GID 权限隔离、断电/磁盘满、cgroup 外部执行身份与浏览器/性能仍待独立验收。

## 2026-11-29 CP0 PR 切片 #4：managed Nginx 原子流程（RP-27）

继续在 `feat/cp0-slice3-changes-jobs-recovery` 的 169 项、schema 9 基线上实施。**代码与无害 fixture 集成验证已完成；真实 Nginx/systemd 的 Ubuntu 24.04 原生 VM 验收尚未完成。** 未执行 git push / git reset，未修改迁移 001–009；原有 169 项测试全部保留（本沙箱的既有 UID/GID 映射失败单独记录，不声称全绿）。

### 实施范围

- 新增 `010_managed_resources.sql`，期望 schema **9 → 10**。在迁移事务内按 FK 依赖顺序保存/重建计划与子表，扩展 Nginx 计划；保留既有计划、job、events、触发器、事件序号和 resource_leases 高水位。资源记录 owner/controller、revision、spec_hash/observed_hash、external_id、原配置/来源；配置版本保存显式 adopt 与成功 commit 的证据。新增外键开启、已有 unknown 作业/事件/租约的 9→10 升级测试，核对 001–009 checksum 不变、数据引用和触发器有效、篡改第十条历史拒启。旧 8→当前版本回归也保留。
- `models/webserver/nginx.rs`：严格结构化 DNS/listen/root 或 proxy_pass/enabled 模型，拒绝未知字段（含任意 extra_config）、控制字符、指令注入、路径穿越、非法 URL。静态目录、可用端口、受管文件位置、主配置和可执行文件由 runner policy 独立限制；禁 symlink/硬链接配置，静态服务也生成 disable_symlinks。
- `privileged/nginx.rs`：accept fsync → 同目录独占候选文件/fsync → 用候选替换受管 include 的临时主配置执行 nginx -t → 备份旧配置/fsync → 原子 rename + 目录 fsync → reload → loopback HTTP 指纹 probe → result fsync。没有 shell，没有面板可指定的 executable/argv/任意路径，没有本地 fallback。校验失败只清理本次创建的临时 inode；已有同名暂存文件和外部替换物不删除。每次子命令 5 秒、合计输出限额 4096 bytes，每个 probe 3 秒/响应 8192 bytes，整体纳入既有 60 秒请求与 120 秒租约边界。
- reload/probe 失败自动恢复备份（或新建前的缺失状态），fsync + reload + 恢复 probe。旧受管配置验证旧指纹；原始被接管配置使用 root policy 的固定恢复探针。恢复全部确认才 `compensated`，明示**仅回滚配置，数据不自动回滚**；补偿失败/外部 drift 为 `needs_attention`，子进程退出未知/持久结果不可得为 `unknown`。保留租约、尚存暂存文件/备份；runner 阻止该 Nginx 实例其他站点的新写。最终证据的 after_hash 为实际安全观测到的磁盘 hash，无法观测时为 null，不用旧 hash 冒充当前状态。
- `changes/nginx.rs` 及现有 Changes/Jobs：discover 只读返回当前配置/hash/source；显式 adopt 必须提交 observed_hash，只记录控制库基线/版本/审计，不写宿主。preview、apply、worker、runner accept 前及候选校验后/发布前检查基线；外部 drift 409、保留外部字节，要求 observe + explicit adopt。adopt 推进 revision 使旧计划失效，未确认作业阻止 adopt。新站点也通过 discover 缺失状态 + adopt 后创建。
- `POST /changes/preview` 接受 nginx_publish + spec；apply 仍为 **202 + Location + job**，复用 get_change/get_job/reconcile/cancel。按资源区分 Nginx `site:write` 和 systemd `service:write`，查询/恢复/取消/幂等重放及 worker 均复核。确认成功后资源版本与 job 状态、审计、租约释放在同一短事务提交；DB 提交失败恢复只 inspect 原 operation，不重复发布/reload。补偿进入 compensating/compensated，原变更审计为 failure；取消仍沿用 queued 立即取消、运行中仅请求的语义。
- [协议与部署说明](runner-protocol.md) 增加 API、完整 policy/include 契约、有限结构化语言、预算、兼容与恢复边界；新增 [Nginx policy 样例](../config/runner-policy-nginx.json.example)，不扩大原默认 status-only 权限。[路由 Markdown](runner-route-audit.md)/[JSON](runner-route-audit.json) 同步为 **102/102**：新增 discover/adopt；旧自由配置/reload/symlink enable/disable 入口在 runner 模式继续关闭。

### 测试与证据

新增 `tests/nginx_managed_flow.rs` **18/18 通过**。使用真实 Actix/RBAC、SQLite、RunnerServer Unix socket、真实 Journal、目录原子写及真正 TCP HTTP listener；只有 policy 所选 nginx executable 是临时目录内的无害 Python fixture，不操作系统 `/etc/nginx`。覆盖正常 preview 零宿主写/零 journal 增长 → 202 → validate/publish/reload/probe → commit、validate 失败旧文件逐字节不变、reload/probe 失败自动 compensated、恢复 reload/probe 失败 needs_attention、受管版本旧指纹恢复、drift 在 preview/apply/入队后/校验中/reload 中不覆盖、显式重新 adopt、丢失/畸形应答后 runner 重启 inspect 不重跑、runner unknown 不假称补偿、控制库配置版本提交失败后的只读恢复、幂等/冲突/持久 fencing、queued cancel、Viewer 全路由 403、仅 site:write 与权限撤销、自由字段/注入/路径/URL/runner 独立策略拒绝、目标/目录/root/main/executable symlink 拒绝、新站点/反代/停用、暂存文件碰撞保留恢复证据。

环境：Rust/Cargo **1.88.0**，宿主机完整实测结果：

| 命令/核对 | 退出码 | 本轮实际结果 |
| --- | --- | --- |
| `cargo test --locked --offline`（宿主机完整运行） | **0** | **188/188 全部通过，0 失败，0 忽略** |
| `cargo clippy --locked --all-targets` | **0** | 既有 warnings 仍在；新增 Nginx/Changes/runner 扩展无新增诊断 |
| `python3 scripts/check-runner-route-audit.py` | **0** | **102/102** 注册项与 Markdown/JSON 一致 |
| `git diff --check` | **0** | 无新增空白错误 |
| 001–009 与 `git show HEAD:<path>` 逐字节比较 | **0** | **9/9** 原字节不变 |

宿主机完整分项：库 **78/78**；admin_transactions **7/7**；bootstrap_csrf **5/5**；changes_jobs_recovery **18/18**；file_bounds **4/4**；nginx_managed_flow **18/18**；panel_runner_integration **12/12**；privileged_runner **2/2**；rbac **6/6**；runner_protocol **19/19**；security **15/15**；sse_tickets **2/2**；startup **2/2**。相较基线新增 **19** 项（18 集成 + 1 迁移），原有 169 项全部保留。（注：Codex 初次在受限沙箱内运行曾因 `/proc/self/uid_map` 映射限制导致 `file_bounds::atomic_write_preserves_existing_mode_and_owner` 报 `InvalidInput`，未放宽测试；随后在宿主机完整重跑全部 **188/188** 项通过。）

开发红灯及修复：首个 discover 路由由 404 建立 RBAC 403 tracer；完整 Nginx flow 初始拒绝未知 policy 字段，接通后通过；开启 FK 的 schema 9 升级暴露直接替换父表导致 COMMIT 外键失败，改为按依赖顺序复制/重建后通过；受管版本回滚测试暴露只用通用恢复探针不够，改为旧指纹验证后通过；同名候选碰撞测试暴露清理可能删除既存恢复文件，改为只清理本次创建且 inode 仍匹配的文件后通过。这些开发失败不计入最终通过数。

**证据边界**：该切片交付受管 Nginx 配置原子流程与可恢复控制数据，不包含任意配置编辑、TLS/ACME、数据回滚或自动 desired-state 持续覆盖。启用实例须由 root 审核专用 include、恢复探针、Nginx PID/log 路径、systemd ReadWritePaths/能力集及配置 0600 读取权限；原 status-only unit 不能直接视为 Nginx 可用部署。外部 root 修改者仍需遵守唯一控制者/维护互斥，检查 hash 不承诺与任意 root 写入之间的原子 CAS。真实 nginx reload、生效时序、跨 UID 隔离、断电/磁盘满、cgroup 与浏览器/性能仍需 Ubuntu 24.04 原生 VM 验收；不宣称 RP-27、CP0 已生产验证。

## 2026-11-29 CP0 PR 切片 #5：本地 manifest 备份 + 离线 CLI 恢复（RP-15/29/43 子集）

状态：**代码已实现；宿主机完整验证 215/215 全部通过（含新增离线端到端 27/27）；尚未进行原生 VM 生产验证。** 基于 `feat/cp0-slice4-managed-nginx-atomic` / `9f69fdf813d828105f20f379bf20cc81de3b7af4`（前轮宿主机 188/188、schema 10）。本轮保持 schema 10，无 migration 011、无新依赖；001–010 与 HEAD 原字节一致。操作说明、格式/一致性、runner 路径与恢复限制见 [本地备份与离线恢复](backup-restore.md)。

交付范围：

- `src/backup/{mod,manifest,restore}.rs`：SQLite `VACUUM INTO` 热备（含已提交 WAL）、可选受管 `.conf` 文件快照；严格 version 1 manifest 记录随机 backup_id、导出区间/创建时间、panel/SQLite/schema 版本、资源来源及逐文件大小/SHA-256、key_id 引用、一致性声明与恢复前置条件。普通包不读取/导出 KEK，只保存密文及引用。文件/目录限制、symlink/hardlink/非普通文件拒绝、0700/0600、同文件系统暂存/fsync/NOREPLACE 发布；导出/校验全部成功才登记最终 manifest。
- `rp status`、`rp backup create/check/restore-drill`、`rp restore` 为真实独立本地 CLI，替换原 `rp.rs` 的占位输出。不初始化面板 HTTP、认证/会话密钥、bootstrap 或迁移。成功/失败均有 JSON 与明确退出码；`status --db` 不读取面板配置。`check` 校验清单、hash、SQLite integrity/FK、完整迁移历史及密钥引用；`--expected-schema` 不提供绕过版本约束的通道。
- `src/maintenance.rs` 与 `src/local_fs.rs`：控制库旁固定 `maintenance.lock` flock；面板 bootstrap 前、Changes 引擎/clone/worker、审计后台及 blocking 任务持共享 guard，热备共享、恢复独占。锁不删除、不用文件存在与否推断持锁。路径组件以 dirfd + NOFOLLOW 打开，发布使用 `renameat2`。
- `privileged::journal::verify_for_restore`：对既有 root journal 取同一目录独占锁并只读 replay，直至恢复结束；runner 尚在线、unknown/NeedsAttention、损坏/截断/缺失 journal 一律拒绝，不创建空证据、不清除 fencing、不重新执行动作。
- `MasterKey::from_file` 复用原受限 KEK loader；演练和正式恢复均逐条实际 unwrap/解密验证 secrets，缺 key、错 key、损坏第二条 secret、引用缺失/伪造均拒绝。只接受显式 key 文件，不从进程环境兜底，不写 plaintext。多 KEK 恢复点需先完成匹配密钥的 rewrap；本接口一次只接收一个 KEK 文件。
- 隔离演练只发布新目录，拒绝源/生产/备份目录重叠，不启动任何服务或 worker，输出 manifest、配置、控制库及恢复报告（校验、恢复点、RTO、未解决 jobs 告警、生产未触碰声明）。正式恢复要求 local root、精确 schema、可恢复的 jobs/intents/leases 状态；先原子保全原目标 main/WAL/SHM/journal 原始字节，再必要的 checkpoint、原子交换、事后校验和目录 fsync。损坏的无 sidecar 原库可保全再替换；不存在的目标也支持创建。正式恢复只替换控制库，配置经演练取出并人工核验后另行受管发布。
- **没有新增或调整 HTTP 路由**，原路由审计 Markdown/JSON 不需变更；认证/RBAC/文件边界/runner/Changes/Nginx 既有测试未删除、修改或放宽。

验证证据（宿主机完整实测）：

| 命令/核对 | 退出码 | 结果 |
| --- | --- | --- |
| `cargo test --locked --offline`（宿主机完整运行） | **0** | **215/215 全部通过，0 失败，0 忽略** |
| `cargo test --locked --offline --test backup_restore_cli` | 0 | **27/27**，真实调用编译后的 rp/panel 与领域接口 |
| `cargo clippy --locked --all-targets` | 0 | 既有 warnings 保留；新增 backup/CLI/维护锁/恢复测试无诊断 |
| `python3 scripts/check-runner-route-audit.py` | 0 | **102/102** 注册项匹配 |
| `git diff --check` | 0 | 无新增空白错误 |
| 001–010 与 `git show HEAD:<path>` 逐字节比较 | 0 | **10/10** 未变；EXPECTED_SCHEMA_VERSION 仍为 10 |

宿主机完整分项：lib **78/78**；admin_transactions **7/7**；新增 backup_restore_cli **27/27**；bootstrap_csrf **5/5**；changes_jobs_recovery **18/18**；file_bounds **4/4**；nginx_managed_flow **18/18**；panel_runner_integration **12/12**；privileged_runner **2/2**；rbac **6/6**；runner_protocol **19/19**；security **15/15**；sse_tickets **2/2**；startup **2/2**。（注：Codex 初次在受限沙箱内运行曾因 `/proc/self/uid_map` 映射限制导致 `file_bounds::atomic_write_preserves_existing_mode_and_owner` 报 `InvalidInput`，未放宽测试；随后在宿主机完整重跑全部 **215/215** 项通过。）

新增测试包含：全部文件 hash/权限及无明文 KEK；热备仅包含 committed WAL；SQLite 篡改/截断/重算 hash 后无效结构；配置篡改、缺文件、坏 manifest/未知字段/重复键/路径穿越/错 schema；缺/错/正确 KEK 与第二条 secret 损坏；maintenance 与 runner flock、真实 journal accept 未 complete、损坏/缺失 journal；面板 bootstrap 前拒启、Changes clone 持锁；源/目标/输出祖先 symlink 和 hardlink；隔离目录已有文件不被坏包改动、源/生产树逐字节未变；未终结 jobs 状态及正式恢复拒绝；无需面板在线的原库保全/恢复、缺失目标创建，以及由独立 Python SQLite 进程异常退出留下的真实 WAL 的保全与替换。

开发过程中，首轮测试编译发现测试直接引用了 crate-private digest，改为测试侧独立计算 SHA-256；端到端红灯暴露 SQLite NOFOLLOW 会同时拒绝源及 VACUUM 目标的 `/proc/self/fd` 内部别名，修复为源路径由 SQLite 自身检查、仅解析私有暂存文件的内部别名后测试通过；最终 clippy 清除了新增的 unit-expression/type-complexity 诊断。这些开发红灯不计入最终通过数。

**证据边界**：本切片完成本地控制库/受管配置快照、独立校验及离线恢复子集，不等于完整 RP-15/29/43 或 CP0 已生产验证。配置声明未静默、跨资源不原子；SHA-256 不是来源签名；本轮没有 HTTP+PG 业务恢复、S3/restic、密钥托管、生产 Nginx reload、跨 UID 权限验收、断电/磁盘满及真实业务 RTO 报告。坏包/错 schema/错 KEK/锁或 journal 拒绝在目标写入前发生；checkpoint/发布后的 I/O 故障仍需按保留的原目标证据处理，不能宣称所有故障都没有副作用。

## 2026-11-30 CP0/CP1 PR 切片 #6：业务 secrets + 受限 Compose/PG 部署（RP-08/18/30 子集）

基于当前 `feat/cp0-slice5-backup-restore-cli` / `cf7694db79ae66181d150fd4ebebb3486561d0d9`、宿主机已验证的 215 项/schema 10。**代码和无害 fixture 集成闭环已交付，真实 Docker/PG/Ubuntu 24.04 VM 验收仍待上机。** 只新增 `011_compose_resources.sql`，期望 schema **11**，001–010 与 HEAD **10/10 逐字节一致**；未执行 git push 或 git reset --hard。

实施范围：

- `src/secrets/`、`api/v1/compose.rs`、`api/v1/ssl.rs`：PG 凭据和导入的 ACME/TLS 证书私钥正式通过业务 API 进入 AES-256-GCM secrets 表，返回不可变的 project-scoped `secret_ref/secret_id`；在同一短事务完成密文和引用审计。TLS 上传以内存 OpenSSL 核对公私钥，拒绝交互式口令提示，不再创建持久 `privkey.pem`。KEK、DEK、密钥读取中间缓冲/业务解密结果与命令输出使用 zeroize，AES/GCM 相关 feature 同时开启；decrypt/rewrap 严格校验 key_id。新依赖声明均复用 lock 中已有版本（aes/zeroize/openssl），无新增下载包版本。旧 Vec 解密 API 保持兼容，业务/备份走 guarded 解密。
- `src/compose.rs`：HTTP + PostgreSQL 16 的有限结构化 Compose 子集；panel 和 runner 分别校验，拒绝 privileged/host network/pid/ipc/cap_add/devices/build/exec、宿主 bind、浮动镜像、任意环境和扩展配置。固定 digest/amd64、loopback HTTP、PG 不发布端口、命名数据卷和文件型 secret。root policy 另校验项目/端口/精确镜像 catalog；PG 镜像或 credential 引用升级拒绝，不能将重新建容器当作数据回滚。没有 down/down -v/删除卷动作。
- `privileged/compose.rs`：接受记录 fsync → 0700 operation 目录/0600 secret 文件 → config validate → 固定 up/stop → 两个服务的镜像/运行/健康后置证据 → 原子 root state → journal result fsync。全部 Docker 原始 stdout/stderr 丢弃并清零，不落日志/journal/API；成功、失败、unknown 均清理操作目录，cleanup 未确认不声称成功。口令不进 argv、环境值或 plain plan。运行中的容器持有其需要的 secret mount inode；文件重建/宿主重启、tmpfs、root key 副本和 signal 崩溃边界在专门文档明确列出。
- `changes/compose.rs` 与既有 Changes/Jobs：preview 无 Docker/解密/journal 写；apply **202**、hash/时效/基线/密文指纹、幂等/conflict、全局互斥、fencing、授权再校验、queued cancel、unknown/inspect 恢复复用原契约。控制库元数据/版本/审计/释放租约原子提交；结果提交失败和丢 ack 不重跑。`compose_project` 使用独立命名的资源 ID `compose/<project>`；schema 10→11 升级回归保存既有 Nginx 资源/版本、未终结 jobs、事件序号（含高水位）、租约、审计引用、密文和 FK/checksum。
- `rp backup create/restore-drill` 使用实际业务 API 产生的 PG/TLS secrets 和受管 Compose 元数据：错 KEK 拒绝且无目标写入、正确 KEK 逐条验证/隔离恢复、不启动服务/不覆盖生产、不包含明文 KEK。此处是**控制数据演练**，不冒充 PG 数据卷/逻辑 dump/globals/应用一致恢复。
- 新增一个凭据导入 HTTP 路由；TLS 上传分类调整为控制库加密操作。Markdown/JSON 路由审计同步 **103/103**。旧直接 Docker、certbot、自由 TLS/Nginx 宿主写入口在 runner 模式保持关闭，未因新接口重新开放。

验证证据（宿主机完整实测，Rust/Cargo **1.88.0**）：

| 命令/核对 | 退出码 | 实际结果 |
| --- | --- | --- |
| `cargo test --locked --offline`（宿主机完整运行） | **0** | **230/230 全部通过，0 失败，0 忽略** |
| `cargo test --locked --offline --test compose_secrets_golden_path` | 0 | **14/14**；真实 Actix + SQLite + KEK + Unix socket/Journal + 无害 Docker fixture |
| `cargo clippy --locked --offline --all-targets` | 0 | 既有 warnings；新增 Compose/secrets/恢复测试无新增诊断 |
| `python3 scripts/check-runner-route-audit.py` | 0 | **103/103** 完整匹配 |
| `git diff --check` | 0 | 无空白错误 |
| 001–010 与 HEAD 二进制比较 | 0 | **10/10** 未变 |

宿主机完整分项：lib **79/79**；admin_transactions **7/7**；backup_restore_cli **27/27**；bootstrap_csrf **5/5**；changes_jobs_recovery **18/18**；compose_secrets_golden_path **14/14**；file_bounds **4/4**；nginx_managed_flow **18/18**；panel_runner_integration **12/12**；privileged_runner **2/2**；rbac **6/6**；runner_protocol **19/19**；security **15/15**；sse_tickets **2/2**；startup **2/2**。相对原 215 项增加 **15** 项（14 集成 + 1 升级），原有测试场景/断言全部保留，除版本断言与新增 optional policy 字段的构造外未放宽旧测试。（注：Codex 初次在受限沙箱内运行曾因 `/proc/self/uid_map` 映射限制导致 `file_bounds::atomic_write_preserves_existing_mode_and_owner` 报 `InvalidInput`，未放宽测试；随后在宿主机完整重跑全部 **230/230** 项通过。）

14 项新增集成测试组合覆盖：相同 KEK 材料但不同 key_id 拒绝；危险 Compose 的 panel/runner 双层拒绝（runner 语义用例重新计算合法 request hash，避免仅测试坏 hash）；完整成功/validate/stop；Viewer 全入口 403/撤权；成功/失败/错 KEK/unknown 的文件清理与零明文；真实丢失 fsynced ack 后重启 inspect；控制库 commit 失败后 inspect 完成版本提交；幂等/conflict/fencing；PG image/credential 升级拒绝；跨项目 secret_ref、TLS key mismatch、路径 symlink、入队后 drift；业务 secrets/受管元数据的真实 CLI 备份和隔离演练。Fixture 故意输出口令到 stdout/stderr，验证控制库/WAL（含 plans/audit）、API、runner journal 和恢复包/报告均无明文。

开发红灯与修复：key_id 别名原先可解密，补齐严格比较；fixture 捕获 tempfile 默认目录权限依赖 umask，改为创建时显式 0700；恢复目标最初位于生产源父目录内，被切片 #5 边界正确拒绝，测试改为真正独立目录并断言错 KEK 的实际错误；SSL 上传增加严格未知字段时影响既有“先授权返回 403”的兼容测试，保留该旧入口对附加字段的忽略语义后 security **15/15** 恢复。未绕过任何权限或备份边界。

**范围与后续**：#20 的“secrets 只有测试调用”已消除，PG 有真实运行时消费者、TLS 有正式加密导入/备份验证；受管 TLS 发布、ACME 签发/续期 Jobs 和其他凭据类型仍是后续扩展，不能宣称完整 RP-08 完结。当前备份没有 PG 数据、roles/globals、quiesce 或应用业务关联数据校验；state/journal 与控制库灾备还需匹配恢复。真实 Docker/Compose/PG16、HTTP 探针、非 root/root 跨 UID、临时 secret mount 生命周期/重启、SIGKILL/断电/磁盘满、VM 浏览器及性能均待上机。因此 v0.3 J #6 的 **VM DoD 尚未达成**，不宣布 CP0/CP1 或生产准入完成。部署/API/升级与生命周期详见 [Compose 与业务 secrets](compose-secrets.md)、[runner 协议](runner-protocol.md)、[备份恢复](backup-restore.md)；root policy 见 [Compose 样例](../config/runner-policy-compose.json.example)。

## 2026-11-30 CP0 横向切片 #7：配额背压、Jobs SSE 与离线 KEK 轮换（RP-39 / RP-08 轮换）

状态：**代码与宿主机完整集成验证已交付（246/246 全过）；VM/生产验收仍待上机。** 基于当前 `feat/cp0-slice6-compose-secrets` 的前轮宿主机 230/230 基线。保持 schema **11**；迁移 001–011 与 HEAD **11/11 逐字节一致**，没有 012，Cargo.toml/Cargo.lock 不变、没有联网下载新 crate。未 push、未 reset。操作与配置详见 [配额、Jobs SSE 与 KEK 轮换](quotas-sse-kek-rotation.md)。

交付范围：

- `limits` 进程共享运行时：启动校验显式配额和安全默认值；Changes 入队事务检查 queued 上限（429、无孤立 change/job/intent/lease，幂等重放保留）；登录/本人改密先取得 semaphore 再进入 blocking，permit 随后台计算结束释放，不随 HTTP 取消提前释放。所有生产池连接设置有界 SQLite busy timeout。
- 审计容量检查在 intent 事务内，计入未投递 outbox 和 pending/unknown intent，达限拒新高危动作（503），已接受结果继续落库。留存清理不再删除未投递或未决审计链，也不删除 job 引用证据。原有两个 housekeeping/retention 测试适配已投递/已完成清理前提，并增加未投递/unknown 必须保留的断言；没有删除或忽略旧测试。
- 认证及 `user:admin` 保护的 `GET /api/v1/system/metrics`：固定数值聚合，无 ID/IP/用户名/路径/secret 标签。请求数/响应生成耗时、实时队列深度、租约过期、真实 runner 拒绝、备份/校验失败、SSE 活动与丢弃、分项及总过载拒绝均有实际采集路径。计数进程内重启清零，独立 rp 计数不伪装为跨进程汇总。
- `POST /api/v1/jobs/tickets` + `GET /api/v1/jobs/{id}/events/stream`：复用 schema 6/8 的一次性会话绑定票据，拒长期 query JWT、复用及跨 stream；按当前资源权限授权。持久化 `job_events.sequence` 按页恢复，`Last-Event-ID` 优先于 `after_seq`；monitor/jobs 共享全局及单用户配额，有界通道满停止生产、立即通知 HTTP 流结束并计数。额度覆盖仍存活的 HTTP 缓冲及已启动的 blocking 查询，避免提前释放导致积压绕过上限。会话撤销/过期、禁用、强制改密/token_version、撤权和 DB 故障均关闭流。
- `rp secrets rotate-kek --db ... --old-kek ... --old-key-id ... --new-kek ... --new-key-id ... [--dry-run]`：显式受限 key 文件、独占 maintenance flock、拒未完成 jobs；原库 raw main/WAL/journal 只读复制到私有目录预检 schema/全部旧 key-id/真实 payload 认证及 rewrap，dry-run 和坏输入不打开原库写连接。实际轮换在单个原库 IMMEDIATE 事务内全表复验、注册新 key、调用现有 rewrap、更新 DEK 包裹及 key_id/时间、退役旧 key；ciphertext/nonce/业务引用不变。严格拒混用旧 key-id/新 id 复用/相同材料，旧 `rewrap_all` 也不再跳过其他 key-id 或忽略坏 payload。KEK/DEK/临时 plaintext zeroize，CLI 仅报告数量、模式、schema 和固定错误，不输出密钥/明文。
- 同步路由清单 **106/106**（新增 metrics、Jobs ticket、Jobs stream），保持所有旧关闭路由、认证/RBAC/CSRF 与 runner 隔离边界。

验证证据（宿主机完整实测，Rust/Cargo **1.88.0**）：

| 命令/核对 | 退出码 | 实际结果 |
| --- | --- | --- |
| `cargo test --locked --offline`（宿主机完整运行） | **0** | **246/246 全部通过，0 失败，0 忽略** |
| `cargo test --locked --offline --test quotas_sse_kek_rotation` | 0 | **16/16**；最终轮换遍历边界修正后定向重跑也通过 |
| `cargo clippy --locked --offline --all-targets` | 0 | 既有 warnings；新增运行时、SSE、metrics、轮换模块与集成套件无诊断 |
| `python3 scripts/check-runner-route-audit.py` | 0 | **106/106** 注册与 Markdown/JSON 完整匹配 |
| `git diff --check` | 0 | 无空白错误 |
| 001–011 与 HEAD 原字节、依赖文件比较 | 0 | **11/11** 未变；无 012，Cargo.toml/Cargo.lock 未变 |

宿主机完整分项：lib **79/79**；admin_transactions **7/7**；backup_restore_cli **27/27**；bootstrap_csrf **5/5**；changes_jobs_recovery **18/18**；compose_secrets_golden_path **14/14**；file_bounds **4/4**；nginx_managed_flow **18/18**；panel_runner_integration **12/12**；privileged_runner **2/2**；新增 quotas_sse_kek_rotation **16/16**；rbac **6/6**；runner_protocol **19/19**；security **15/15**；sse_tickets **2/2**；startup **2/2**。原有 230 项均保留并全部通过，新增 16 项。（注：Codex 初次在受限沙箱内运行曾因 `/proc/self/uid_map` 映射限制导致 `file_bounds::atomic_write_preserves_existing_mode_and_owner` 报 `InvalidInput`，未放宽测试；随后在宿主机完整重跑全部 **246/246** 项通过。）

16 项新增测试覆盖：配置错误/默认值；真实 apply 429 和恢复/幂等；登录/本人改密共用 Argon2 配额；pending/outbox 审计容量及保留/投递恢复；指标 RBAC/纯数字输出/请求采集与实际 lease/runner/backup 事件计数；票据拒 query JWT、复用、双向跨流、Viewer、非法游标；header/query 两种游标补齐与顺序；全局/单用户跨流连接限额及释放；一事件缓冲慢消费者丢弃并重连补齐；禁用/撤销会话/撤权关闭；真实 PG/TLS API 密文经 CLI dry-run→轮换→旧 KEK 拒绝→新 KEK 解密与备份/隔离演练；坏末条 payload/包裹/nonce、混合 key-id、错旧 KEK 时 main/WAL/SHM 原字节不变（含最小 INTEGER 主键，不能遗漏）；第二条 UPDATE 注入失败时先前更新和 key 注册整事务回滚。

开发中出现并已解决的失败：先由缺失 metrics/Jobs 路由和 CLI 命令建立红灯；跨流错误映射误取 CommonError 默认 status_code 导致 500，改为保持其实际响应状态；短轮询与写入竞争暴露 SQLite 默认无等待，生产连接与集成 fixture 添加有界 busy timeout；原 housekeeping 删除未知结果的断言按新安全契约加强；配置样例末行原无换行导致新增 quotas 注释拼接，修复后 startup/维护锁回归通过；慢连接 permit 改为覆盖 HTTP 缓冲与未结束 blocking 工作。这些开发红灯不计入最终通过数。

**证据边界**：完成本切片准入/背压/指标、Jobs SSE 和控制库 KEK 轮换子集；不新增 Job 历史清理，不宣称完成全部 H.1/RP-39 容量与性能基线。管理员用户管理的既有同步 hash、其他阻塞工作总预算、journal/event 总留存、真实代理/TCP 慢消费者性能、Ubuntu 24.04 跨 UID/断电/磁盘满和 PSS/p95 基线仍待独立验收。KEK 轮换不自动安装 panel/root runner 的新 key 文件，也不改 PG 密码或重部署；原备份需要旧 KEK。恢复演练验证控制数据与业务 secret，不代表 PG 数据卷/roles/globals 或应用一致恢复。未宣布 CP0/CP1 生产准入。

## 2026-11-30 CP0 横向切片 #8：多 kid JWT、会话/Cookie 轮换与离线发布验签（RP-23 / RP-16）

本次在 `feat/cp0-slice7-quotas-sse-kek-rotation` 推进横向项；复用 **schema 11**，迁移 **001–011 完全未改**，无新迁移。`Cargo.toml` / `Cargo.lock` 未改，构建、测试与 Clippy 均使用 `--locked --offline`，没有下载 crate。操作协议和运维示例见 [sessions-and-release-verify.md](sessions-and-release-verify.md)。

### 实现范围

- `SecurityKeys` 支持 `RP_SECRET_KEY[_ID]` + `RP_SECRET_KEY_PREV[_ID]`，默认 kid 为稳定 SHA-256 指纹。PREV 与主密钥/SESSION_KEY 必须独立，两个 kid 必须不同；拒绝长度不足、空白、历史公开默认值、非法 ID 和孤立 PREV_ID。密钥缓冲采用 `Zeroizing`，拒启诊断不输出密钥。
- 新 JWT 始终带 active kid，固定 HS256；按 header kid 精确选密钥，PREV 仅验签，未知 kid 401，绝不逐把尝试。无 kid 历史令牌只接受当前主密钥，换主密钥后受控拒绝；文档明确先升级/轮换历史令牌和滚动部署的两阶段密钥预置流程。配置启动时加载，不宣称单进程热加载。
- 新增 `GET /api/v1/sessions`、`DELETE /api/v1/sessions/{jti}`、`POST /api/v1/sessions/rotate`；认证和 Cookie CSRF 保护覆盖三个入口，权限从当前 RBAC 读取。列表仅本人活动会话元数据，不返回凭据。管理 API 的 `jti` 使用 schema 11 已有 `jti_hash`，不增加原始 jti 存储。普通用户删除他人会话与不存在标识统一 404；`user:admin` 可定向撤销其他用户会话。
- rotate 在短 `BEGIN IMMEDIATE` 中再次核验账户/旧会话/token_version，撤销、创建新会话并签发；失败整体回滚，并发重放仅一次成功。返回新标识、新 token 及 `HttpOnly`/`SameSite=Lax`/`Path=/` Cookie（Secure 沿用绑定策略）、禁止缓存；旧 Cookie/JWT 的后续 API 请求立即 401。认证支持 Cookie fallback，辅助 Actix Cookie 改为 `rp_session` 避免同名冲突。
- 撤销、轮换和登出在提交后通知 Monitor/Jobs SSE 重新检查数据库，关闭时清空待发送缓冲并保留 `event: revoked`，未使用票据一并失效；跨进程直接改库仍由原有有界轮询发现。
- `scripts/build-release-manifest.py` 只用 Python 标准库及系统 OpenSSL，稳定排序 JSON/路径，记录 format/schema/runner、文件路径/字节数/SHA-256/类别。输入存在私钥、`.key`、实际 conf.yaml、SQLite 文件及 sidecar、符号链接/硬链接/特殊文件等直接拒绝；支持独立签名或外部 Ed25519 私钥签名并自验。
- `src/release_manifest.rs` + `rp release verify --manifest --root --pubkey [--sig]` 使用已锁定 OpenSSL 做真实 Ed25519 验签。先验原始 manifest 字节，再严格解析和核对版本；拒绝未知字段/类别、重复路径、算法降级、空/坏签名、越界路径、链接、缺文件、字节/hash 不符和清单外混入文件。复用 dirfd/O_NOFOLLOW 路径边界，流式哈希、有界输入、错误脱敏，CLI 无需 panel 配置/数据库/网络。
- 路由清单同步为 **109/109**（原 106 + 3）。

### 验证证据

新增 [sessions_rotation_and_release_verify.rs](../tests/sessions_rotation_and_release_verify.rs) **18/18**：真实旧/新 kid 窗口、未知/错 kid/算法/no-kid 策略；默认 ID 稳定性及非法 PREV 拒启；本人活动列表/定向撤销/跨用户不可探测/管理员撤销和即时撤权；Cookie/CSRF/新旧 token；插入失败事务回滚及并发轮换单赢家；Monitor/Jobs 流在小于原轮询间隔内关闭和待用票据拒绝；生成器→真实系统 OpenSSL Ed25519 签名→真实 rp CLI 离线验签；确定性输出、自定义签名路径、单字节/缺文件/错公钥/坏空缺签名、签名后的版本/字段/路径攻击、链接/清单外文件/硬链接、敏感文件和私钥内容拒绝、EC 降级拒绝。

最终命令结果（2026-11-30，宿主机完整实测）：

- `cargo test --locked --offline`（宿主机完整运行）：**264/264 全部通过，0 失败，0 忽略**（保留原有 246 项并新增 18 项）。（注：Codex 初次在受限沙箱内运行曾因 `/proc/self/uid_map` 映射限制导致 `file_bounds::atomic_write_preserves_existing_mode_and_owner` 报 `InvalidInput`，未放宽断言；随后在宿主机完整重跑全部 **264/264** 项通过。）
- `cargo clippy --locked --offline --all-targets`：退出 0，保留仓库既有警告；新增验签/会话接口/集成测试无新诊断。
- `python3 scripts/check-runner-route-audit.py`：**109/109 registrations match**。
- `git diff --check`：通过。
- `git diff --exit-code -- Cargo.toml Cargo.lock src/repository/sql`：通过，依赖锁和迁移零变更。

开发中修正过测试误用 `/monitor/sse`（实际注册为 `/monitor`）；SSE 终止通道保留既有 revoked 事件并丢弃排队数据，通过原 `sse_tickets` 回归。以上开发中间结果不计入最终通过数。

**证据边界**：完成本切片实现与宿主机完整 264 项回归；仍需跨 UID/真实代理的连续性验收以及发布 CI 的 SBOM、双架构产物和可信公钥分发。确定性 manifest 不等同于可复现编译；验签不执行或安装产物，不宣布 CP0/CP1 生产准入。
