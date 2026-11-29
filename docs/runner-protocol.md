# Runner V1：协议、持久证据与部署边界

CP0 切片 #1（RP-07/09）提供同 crate 的 Linux binary `rp-runner`，以及 `privileged::protocol::HostOperations` 的 socket 客户端 `privileged::socket::RunnerClient`。切片 #2 将面板 firewall/service 的 `execute`、`execute_audited` 统一接入 `privileged::dispatch`，保留 SQLite 审计 intent/outbox 和认证授权门禁；其余未迁移入口在 runner 模式关闭。详见 [路由审计](runner-route-audit.md)。代码/测试存在不代表 Ubuntu 24.04 VM DoD、完整 CP0 或生产准入完成。

## 协议与身份

每个连接处理一个请求：4 字节 big-endian 长度 + JSON，先发送 `{"supported_versions":[1]}`，服务端返回明确的 `selected_version`、自身 `supported_versions` 和限额；随后发送 `{"version":1,"command":{"method":"inspect","params":{"operation_id":"op-1"}}}`。仅明确支持 V1，没有共同版本、请求版本与握手不一致、未知字段/动作均拒绝，不尝试旧协议。动作使用现有 `Action` 枚举的 tagged JSON 表示，不支持客户端指定 executable、argv 模板或环境。

| 边界 | 上限/行为 |
| --- | --- |
| 请求/握手帧 | 16 KiB；读长度后先拒绝超限，再分配内存 |
| 响应帧 | 397312 bytes（64 KiB × 6 + 4096，含 JSON 转义余量） |
| stdout + stderr | 合计 64 KiB；请求可缩小预算；边读边限额，超限终止进程组、返回 `unknown` |
| 动作 wall clock | 执行预算最多 60 秒；超时终止进程组，另给最多 2 秒确认子进程退出，返回 `unknown`（未确认退出时资源仍阻塞） |
| connect / 每次 frame I/O | 2 秒；客户端等待 apply 响应允许动作预算 + 4 秒 |
| 并发 | 全局串行处理一个连接/动作；内核 socket backlog 有限，不创建无限任务/队列 |
| policy | 最多 64 KiB，未知字段拒绝 |
| journal | 默认 8 MiB，可配置容量为 1 byte..256 MiB；还须足够容纳 accept 和预留结果，否则拒绝新操作 |

socket 为 `0660`，父目录必须为 server-owned 且不可被 group/others 写入；`--socket-gid` 指定安装的 panel group。Linux `SO_PEERCRED` UID 在解析握手之前校验，允许集取自 root-owned policy，`--allow-uid`（可重复）显式替换该集合。协议不接受 `actor_id` 等自报身份字段；结果记录实际 peer UID。客户端默认校验 runner UID 为 0，测试或明确的非 root 安装可用 `with_server_uid` 指定。

`request_hash` 是 typed V1 JSON tuple `[1, operation_id, resource, generation, action, timeout_ms, output_limit]` 的 SHA-256（小写 hex）；两端使用 `OperationRequest::new` / `compute_hash`，服务端重新计算。resource 从 action 推导（`service:<unit>`、`services`、`firewall`）且必须一致。hash 仅保证一致性，授权仍独立检查动作 ID、resource allowlist 和 known units。`iptables.append` 的自由扩展参数尚无足够语义策略，socket runner 始终拒绝；其他 typed firewall 动作也需 policy 显式授权。初始样例仅允许指定服务的 status。

policy、可执行文件和其路径组件禁止 symlink，使用逐组件 `openat(O_NOFOLLOW)` 并检查所有者与写权限；中间的 root-owned sticky `/tmp` 允许测试私有目录。可执行 inode 固定为 FD，经 `/proc/self/fd` 执行，避免校验后替换路径；根路径来自服务端，使用固定 argv、`--` 分隔 unit，stdin 关闭、cwd `/`、`env_clear` 后仅注入固定 PATH/LANG/LC_ALL/HOME/SYSTEMD_PAGER/SYSTEMD_COLORS。依赖 Linux `/proc`，不支持在此目录不可用时回退为 PATH 搜索。

## Journal、inspect 与 fencing

journal 完全独立于面板 SQLite，无新增 migration，历史 001–008 不变。目录 `0700`、`operations.log` `0600`、所有者必须是 runner，有目录级独占 `flock`；生产中以 root 运行，因此 panel 无法改写。单独运行非 root runner 可用于本地无特权测试，不会获得宿主 root 权限。

文件为有界长度前缀的 append-only 记录：每帧包含格式版本、SHA-256 checksum 和 JSON payload。启动按序校验所有记录并重建结果索引与每 resource 的 generation 高水位；截断帧、校验错误、不一致历史、超容量一律拒启，保留证据并要求人工恢复，不自动截断或抹除旧记录。

1. 先校验 peer、请求和策略；相同 operation ID + 相同 hash 直接返回既有结果（包括 `unknown`），绝不重跑；异 hash 返回 `conflict`，HTTP adapter 可映射 409。
2. 新请求低于 resource 已持久化 generation 时返回 `stale_generation`（409）。未终结/未知 operation 阻止该 resource 的新动作，即使 generation 更高；不会根据 PID 单独断定旧进程已停。
3. spawn **之前**写 accept（包含完整请求、hash、peer UID、resource、generation）并 `sync_all`。接受记录与高水位在同一帧；预留最坏结果大小。容量不足、写入/fsync 失败、外部改动均拒绝启动，存储异常使该实例停止接受新动作。
4. 动作结束写 complete 并 `sync_all`，成功后才应答。动作已发生而结果无法持久化时返回 `unknown`，保留 accept，不伪造成功或回滚；同 ID 重试仍不执行。真实 partial-write 可能留下截断尾帧，下次启动会拒启并要求人工恢复。
5. `inspect(operation_id)` 只查已重放的内存索引，不写 journal、不 spawn、不重投动作；未知 ID 返回 `not_found`。客户端 transport/deadline 错误不代表动作失败，应保留原 ID 并 inspect；客户端不自动重试 apply。
6. SIGTERM/SIGINT 停止接受新连接，等待当前动作完成和结果持久化后删除 socket。异常退出后先取得 journal 锁，仅清理本 UID 的失效 socket；不替换活 socket/普通文件/symlink。仅有 accept 的操作重放为 `unknown`，资源保持阻塞。

`Succeeded` 只表示命令 exit 0 且结果已持久化，不表示外部业务健康已验证。`Failed` 是已知命令失败；超时、输出超限和持久化失败不推断副作用已撤销。没有自动 exactly-once、自动 reconcile/unblock、journal 淘汰或压缩接口；容量满需先保全证据并进行受控维护，不能通过清空 journal 绕过幂等/fencing。

## 启动形态（待 VM 验收）

先由安装者创建 root-owned、panel 不可写的 socket 父目录（例如 `/run/rustpanel-runner`，`root:rustpanel`、`0750`）、journal 父目录（例如 `/var/lib/rustpanel-runner`），以及 `/etc/rustpanel`。从 [policy 样例](../config/runner-policy.json.example) 安装 policy，核对真实 panel UID、unit 与无 symlink 的绝对 executable。policy 可用 `0600`，journal 最末目录由 runner 创建为 `0700`。

```sh
cargo build --locked --bin rp-runner
./target/debug/rp-runner \
  --socket /run/rustpanel-runner/runner.sock \
  --policy /etc/rustpanel/runner-policy.json \
  --journal-dir /var/lib/rustpanel-runner/journal \
  --socket-gid <installed-panel-gid> \
  --allow-uid <installed-panel-uid>
```

测试使用临时私有路径与无害可执行 fixture，不操作真实 systemd/firewall/Docker。Ubuntu 24.04 systemd unit、root:rustpanel 跨 UID 连通/拒绝、panel 降权、Docker deny、真实断电与磁盘满、外部状态 reconcile 和性能基线均尚未进行 VM 验收。

## 面板执行配置（切片 #2）

| 环境变量 | 语义 |
| --- | --- |
| `RP_RUNNER_REQUIRED` | `1`/`true` 强制 socket；`0`/`false` 或未设置仅允许在未配置 socket 时进入 Local 兼容模式；其他值为配置错误 |
| `RP_RUNNER_SOCKET` | 存在即启用 socket 模式（即使 REQUIRED=0）；必须绝对路径，空字符串或相对路径拒绝，不回退 |
| `RP_RUNNER_UID` | 客户端预期的 runner `SO_PEERCRED` UID，默认 0；只有显式的本地无特权测试/安装才覆盖 |
| `RP_RUNNER_GENERATION` | 正整数，默认 1；旧兼容入口使用的安装 epoch；Jobs 独立按控制库租约和 runner 高水位分配，不因通信失败重派发 |

UID/generation 仅在 socket 模式解析。面板进程环境应由安装者固定，修改后重启；不提供 HTTP 切换。runner policy 与 journal 的根权限来源独立于这些面板配置，actor_id 只写控制库审计、不传给 runner 授权。没有任何请求指定 shell、可执行路径、环境或自由 argv 的协议能力。

`panel` 在创建数据库、交付 bootstrap 凭据和监听 HTTP 前检查配置。socket 模式要求面板 EUID 非 0、主/附加组不含 `docker`；检查 `/run/docker.sock`、`/var/run/docker.sock` 及 `DOCKER_HOST=unix://...` 的有效写权限，具备权限即拒启，无法完成检查同样拒启。检查不连接 Docker daemon，也不要求 Docker 已安装或运行。部署方还必须约束 ACL、自定义/rootless socket、远程 Docker 地址和授权服务；应用的全部直接 Docker handler 与连接工厂在该模式下均已关闭。启动检查是纵深防御，不能替代 OS 权限隔离。

默认未启用 runner 的 Local 模式只为既有安装、开发及旧测试保留进程内执行；它不是非 root 生产部署的安全模式。非 root 生产安装必须显式启用 REQUIRED 和下述 unit，不把普通用户启动旧模式当作已隔离。

宿主写先持久化审计 intent，以同一个 `operation_id` 构造 V1 请求；审计 resource、generation、request_hash 与 journal 对齐。runner 独立执行 peer/policy/resource/unit/fencing 检查。调用失败绝不回退本地：Transport/Deadline 后最多一次只读 inspect，找到并校验相同 ID/hash/resource/generation 的持久结果才能确认；未能确认则记录 `unknown`。不自动重试 apply，HTTP 新请求也不是上次动作的恢复协议；调用方收到 unknown 必须保存返回 ID 并进入人工 inspect/reconcile，不能盲目重发请求。

| runner / adapter 结果 | HTTP | 审计 |
| --- | --- | --- |
| PolicyDenied / Unauthorized | 403 | rejected |
| Conflict / StaleGeneration / ResourceBlocked | 409 | failure（明确拒绝执行） |
| OperationState::Unknown、结果关联不一致 | 502，`success=false`，返回 operation_id | intent.status 与 event.outcome 均为 unknown |
| JournalUnavailable / Overloaded | 503 | failure（未开始动作） |
| Transport / I/O Deadline，inspect 无法确认 | 503，保留 operation_id/runner_code | unknown，不能推断无副作用 |
| 配置不完整/错误、审计 intent 不可写 | 503 | intent 可写时记录拒绝执行结果；intent 不可写则不调用 runner |
| 未迁移 legacy 入口 | 501（配置错误为 503） | 在 I/O 前拒绝，不创建假成功事件 |

其余协议错误沿用 V1 的 400/408/413 分类；面板将通信 Deadline 保守映射为 503。成功意味着命令 exit 0 且 runner 结果持久化；外部业务健康并未因此得到验证。runner Unknown 即使带 exit 0 也不会进入 HTTP 成功分支。审计完成写入失败同样返回非成功，保留 runner journal 和 pending intent，后续维护将 stale pending 标为 unknown；不能重跑宿主动作来补审计。

## systemd 候选部署与 VM 验收边界

[panel unit](../deploy/rustpanel.service.example) 使用 `User=rustpanel`、`Group=rustpanel`、`NoNewPrivileges=yes`、`ProtectSystem=strict`、空 capability 集，仅 `/var/lib/rustpanel` 可写；屏蔽常用 Docker socket 和 runner 私有 policy/journal。工作目录保留相对 `config/`、`public/`、`runtime/`、`data.db3`；安装者先从样例准备配置、前端链接与受限密钥文件。面板仅使用 loopback HTTP，由 HTTPS 反代提供 TLS；反代环境还应设置 `RP_COOKIE_SECURE=1`。

[runner unit](../deploy/rp-runner.service.example) 使用 root EUID、rustpanel GID；systemd 创建 `/run/rustpanel-runner` 为 root:rustpanel 0750，runner 创建 socket 为 root:rustpanel **0660**，panel 对父目录无写权限。journal 父目录及实际 journal 为 root-only。policy 中 `allowed_uids` 必须替换为真实安装 UID，默认示例只授权一个服务的 status；没有默认防火墙写许可。模板空 capability 集与 status-only policy 对齐；启用 firewall 需要 watchdog、显式动作/resource allowlist、按真实命令评估 CAP_NET_ADMIN 和 hardening，而不是直接放宽所有限制。

**待 Ubuntu 24.04 原生 VM 实测**：`systemd-analyze verify/security`；跨 UID/GID socket 连通、0660/父目录不可写、错误 UID/unit/rule 被拒；panel 不在 docker 组且所有可达 Docker socket 的直接访问失败；runner policy/journal 对 panel 不可写；NoNewPrivileges/ProtectSystem/ReadWritePaths 对实际命令有效；真实 systemd/firewall 动作与业务健康；SIGTERM 排空、外部子进程核对、断电/磁盘满与人工 reconcile。模板语法检查或本地 fixture 测试都不替代这些验收。

## 切片 #3：checked systemd、Changes/Jobs 与恢复

新增 `009_changes_jobs`，控制库期望版本 **9**；001–008 保持原字节和 checksum。runner journal 的存储格式仍为 V1，与控制库完全独立。本切片只处理 canonical `.service` 的 start/stop/restart，unit 必须已经由 root policy 的 `known_units` / `resources` 接管。要启用某个写动作，policy 必须同时允许该 `systemctl.start/stop/restart` 和 `systemctl.status`，各自指向安装者审核的绝对 systemctl 路径；默认 status-only 示例不会自动增加写权限。

V1 新增严格的 **checked-systemd 扩展**，不改变既有无扩展请求的 wire/hash 或旧 journal 重放结果：

- `observe_unit { unit }`：runner 使用 status 策略指定的可执行文件，以固定 `show --no-pager --property=Id,LoadState,ActiveState,SubState,InvocationID,StateChangeTimestampMonotonic,FragmentPath,UnitFileState,NeedDaemonReload -- <unit>` 读取属性，最多 5 秒 / 4096 bytes。规范名称、loaded 和无 pending daemon-reload 是前提；state 字段另限 64 个字母数字/连字符。只读观察不 accept、不写 journal、不推进 generation，允许在 Unknown 后观察，但不能据此解锁。
- `OperationRequest.expected_revision`：仅对上述三个 systemd 写动作可用。revision 是按属性名排序的观测属性 JSON 的 SHA-256；不包含 generation。带该字段时 request_hash 为 JSON tuple `["systemd-checked-v1", <旧 V1 tuple 的 UTF-8 byte array>, expected_revision]` 的 SHA-256，防止删除/更换前置条件仍通过 hash 校验。旧 runner 会拒绝未知字段/方法；Changes **不会回退**到无前置条件 apply 或 Local 执行。面板与 runner 应配套升级；旧二进制不能读取含新扩展字段的 journal，应保留匹配的二进制/数据恢复材料。
- runner 在 accept 前重新 show 并比较 revision，drift 时返回 Conflict、零写副作用；没有跨 systemd/控制库的分布式事务，其他宿主管理工具仍需遵守单一控制者约束。
- checked apply exit 0 后再次 show，将 `unit_state {unit,load_state,active_state,sub_state,revision,generation}` 与操作结果一起 fsync 到 journal。probe 失败是 Unknown。非零退出是已确认命令失败，可能有部分副作用。退出码 0 本身仍不证明目标状态：Jobs 进入 verifying 后验证 start/restart 的 active、stop 的 inactive；明确不匹配为 failed，过渡/无法确认状态为 unknown。
- 客户端 checked apply 的应答等待额外包含两个 5 秒 probe（动作最多 60 秒，另有 I/O/退出确认预算）。畸形/超长应答也按应答丢失处理，不能当成已确认拒绝执行。
- `inspect(operation_id)` 完全不变：仅返回已持久证据，不执行 show、不重跑 apply。因此 lost-ack 后的 verified_success 表示 **原操作完成时**的后置条件已有证据，不保证服务此刻仍健康；只有 accept 或 Unknown 证据则 needs_attention，保留锁并等待人工处理。

### API 与租约

六个端点均要求现有 `service:write`，包括查询/恢复/取消；Viewer 返回 403。认证继续使用可撤销会话、禁用和强制改密门禁，生产 Cookie 写请求继续通过 CSRF 中间件。

```text
POST /api/v1/changes/preview
  {"resource_id":"demo.service","action_kind":"restart"}
  -> plan_id, change_id, plan_hash, expected_revision, expires_at,
     redacted_steps, preconditions, rollback_kind="none"
POST /api/v1/changes/apply
  {"plan_id":"...","plan_hash":"...","idempotency_key":"..."}
  -> 202 + Location: /api/v1/jobs/<job_id> + 持久化 job
GET  /api/v1/changes/{id}
GET  /api/v1/jobs/{id}                 # 包含状态转换 events、脱敏 typed result
POST /api/v1/jobs/{id}/reconcile       # inspect only
POST /api/v1/jobs/{id}/cancel
```

preview 有效期 300 秒，最多 1000 个未应用计划，过载返回 429；只读指 **零宿主写副作用**，计划会写控制库。新提交重新检查权限、有效期、hash、实时 revision；相同 key/hash/actor 直接返回既有 job（也包括完成后/计划过期后的重试），不再要求旧 revision 仍是当前状态；同 key 异 hash/actor 返回 409。单个 plan 只能应用一次。幂等 key 与 runner operation_id 限 128 bytes 的字母数字、`-_.`。

`BEGIN IMMEDIATE` 同时写 changes/jobs、audit intent 和两个租约：`host:mutating` 全局锁与 `service:<unit>` 资源锁。generation 是控制库高水位与 runner 已观察高水位的下一值，取消/释放不删除高水位。全局只容纳一个未确认写作业，第二个新提交返回 409，幂等重放不占新队列。runner 再次强制 fencing；时钟不用于推导 generation。

`panel` 在提供 HTTP 前创建一个 Jobs 引擎，启动单个 250ms 轮询 worker。它重新读持久队列，claimed 后复核权限/计划到期，再写 running 并发送稳定 request。每个 DB 阶段在阻塞线程短事务完成，归还连接后才 await runner。状态、change.status、job_events、审计 outcome/outbox 与租约释放原子提交；结果写库失败不会重跑宿主动作。jobs 引用的审计 intent/event/outbox 不参与定期审计清理，恢复证据随 job 保留。

租约有效期 120 秒（超过受限动作与 probe/I/O 预算）。过期的 claimed/running/verifying/reconciling 只变 unknown，**不释放、不换 holder、不再次 apply**。恢复请求用原 operation_id 进入 reconciling；证据充分则 verified_success/failed 并释放，Unknown/NotFound/不可连接/不一致证据则 needs_attention 并保留。运行期丢失 ack 先显式落 unknown，便于调用方观察；没有隐藏的 apply 重试。

queued 取消在同一短事务落 cancelled、释放租约，零宿主副作用。已领取/运行的取消只设置 `cancel_requested=1`，返回 202，等待有界 runner 自然退出和验证；本切片不宣称已向 systemd 撤销请求，不 abort 执行 future，也不把动作成功伪装为 cancelled。没有自动回滚；compensating/compensated 已纳入 schema，尚未实现补偿动作。

启用 Jobs 时持久化全局租约记录；旧 service/firewall **写**入口在 audit intent 事务中使用相同锁，避免绕过未确认 job。旧入口仍使用显式 `RP_RUNNER_GENERATION` 安装 epoch，不自行提高 epoch；Jobs 使用数据库分配值。旧入口的 unknown 保留以原 operation_id 标识的租约，需要离线人工核对；本切片的 Jobs reconcile 只处理 jobs 表中的执行。没有启用 Jobs 引擎的 Local/旧兼容调用保持原行为。

本地测试使用真实 Actix、schema 9 SQLite、RunnerClient/RunnerServer socket 与 Journal，systemctl 可执行文件为 server-owned 无害状态 fixture。没有执行 VM 上的实际系统服务，也未验证断电、磁盘满、cgroup 或跨 UID 部署；这些证据仍需 Ubuntu 24.04 原生验收。

## 切片 #4：managed Nginx 原子流程（RP-27）

控制库新增 `010_managed_resources`，期望 schema **10**；001–009 原字节/checksum 保持不变。010 在同一迁移事务中按外键依赖顺序复制/重建计划及其子表，保留原计划、作业、事件、索引/触发器、事件序号及资源租约高水位。新增 `managed_resources` 与 `managed_config_versions`，记录 owner/controller、revision、结构化 spec_hash、磁盘 observed_hash、来源、adopt 原配置及已提交配置版本。版本与 job success、审计、租约释放在同一个控制库事务提交；DB 失败不重跑宿主动作。

### 安装契约

该动作显式 opt-in，原 status-only policy 不改变。参考 [Nginx policy](../config/runner-policy-nginx.json.example)：安装者固定真实 panel UID、无 symlink 的绝对 nginx executable、主配置、专用站点目录、可用监听端口、静态 root 根及每个站点的恢复探针。`resources` 必须逐个允许 `nginx:<site_id>`；文件只能为 `<sites_dir>/<site_id>.conf`，site_id 限 1–64 个字母数字/下划线/连字符。不接收客户端文件路径、命令参数或 nginx 配置文本。

主配置必须在 http 上下文中包含**独立一行且恰好一次** `include /etc/nginx/rustpanel.d/*.conf;`（路径与 policy 一致），该目录只用于受管 server blocks。安装者负责核对它位于正确上下文、不重复 include 或从其他位置再次引用目标站点；真实 `nginx -t` 是最终语法门禁。原始主配置与其他已有配置是 root 管理的可信部署输入，不是面板上传内容；该切片不支持导入任意主配置或完整 Nginx 配置语言。候选主配置创建在原主配置同目录，保持 nginx 的相对 include 解析基准；执行 `nginx -t -c <temporary-main>`，发布后执行 `nginx -c <policy-main> -s reload`，没有 shell 或 systemctl fallback。

目录、文件、执行路径逐组件 O_NOFOLLOW 并校验 server 所有权/写权限；站点/主配置为单硬链接普通文件，单文件最多 32 KiB，其他站点最多 128、目录条目最多 512。静态 root 必须存在于 allowlist 下、所有组件禁止 symlink；生成配置还包含 `disable_symlinks on`。policy 提供的 executable inode 固定到 FD，子进程继承已有清洗环境、进程组、输出/退出确认边界。

默认 runner systemd 模板仍是 status-only。部署此策略前，需按真实 Nginx 的 PID/log/cache 路径和权限配置受限的 ReadWritePaths（站点目录、主配置目录用于临时校验、nginx 实际运行目录/日志等）及 nginx -t 打开监听端口所需的能力；不能直接将 status-only 模板当作完成 Nginx 部署。安装者应保证 Nginx master 与 runner 能读新生成的 0600 配置，面板不能写这些目录。主线 Ubuntu 24.04 的真实 nginx/systemd/跨 UID 验收仍待完成。

### API 与结构化字段

```text
GET  /api/v1/webserver/managed/example/discover
  -> site, exists, content, observed_hash, source, generation,
     owner="observed"（未接管）或 "managed", revision, spec_hash, baseline, drift
POST /api/v1/webserver/managed/example/adopt
  {"observed_hash":"<discover 返回的磁盘 hash>"}
  -> managed resource（控制库写，绝不写/重载宿主）
POST /api/v1/changes/preview
  {"resource_id":"example","action_kind":"nginx_publish","spec":{
    "server_name":"example.com","listen":80,"root":"/srv/www/example","enabled":true
  }}
POST /api/v1/changes/apply
  {"plan_id":"...","plan_hash":"...","idempotency_key":"..."}
  -> 202 + Location + job
```

后续 get_change/get_job/reconcile/cancel 复用原六个 API；按资源重新检查 `site:write`（systemd 仍是 `service:write`），包含 worker 派发前、幂等重放、查询/恢复/取消。Viewer 全部 403。preview 的零写指零宿主写：它只观察/hash/校验策略并存控制库计划，不运行 nginx -t、不创建候选、不写 journal。discover 连控制库也不写；未接管资源的 observed 状态是只读发现结果，显式 adopt 才持久化 managed 基线。

spec 严格拒绝未知字段（包括 `extra_config`/ssl/index），只允许合法 DNS 名、非零且 allowlisted 的 listen、布尔 enabled、二选一的静态 root 或 `http(s)://host[:port][/literal-path]` proxy_pass。URL 禁止 userinfo、query/fragment、变量、控制字符和路径穿越。root 为绝对字面路径，无空白/控制符/指令分隔符/遍历；runner 独立复核，不信 panel 校验。enabled=false 以受管配置返回 503 停用业务路由，保留监听和指纹健康位置，用于证明停用配置已生效。TLS/ACME 与任意 Nginx 指令不属于此切片。

首次创建也先 discover（exists=false，专用 absence hash）再显式 adopt。已存在文件的 adopt 只记录原字节/来源，不自动执行、不将任意旧文本当成结构化 spec；下一次 preview 显式提供完整目标 spec。adopt 清空旧 spec_hash、推进 revision，从而使旧计划失效。任何未确认 host job 都阻止 adopt，不能用 adopt 解锁 unknown。成功发布后 spec_hash 是规范化结构化 spec 的 SHA-256，observed_hash 是实际渲染文件字节的 SHA-256。

发现目标文件与基线不同，preview/apply 返回 **409 + Nginx drift**，提示先 discover/observe 再显式 adopt；不自动接受外部更改。apply 重查控制库 revision/source/hash；runner accept 前和候选校验后、发布前再次读取磁盘基线，并核对主配置及其他站点快照。补偿前也检查线上文件仍是本操作发布的 hash；第三方变更保留原字节，不强制覆盖。外部 root 管理者仍需遵守唯一控制者/维护互斥，hash 检查并不是与任意 root 写进程之间的原子 CAS 或跨进程 exactly-once 承诺。

### Runner 事务与恢复证据

V1 添加 `nginx_publish {site,spec}`、`observe_nginx {site}` 和可选 `nginx` 结果证据。checked Nginx hash 使用 tuple `["nginx-checked-v1", <原 V1 tuple bytes>, expected_revision]`，expected_revision 必填且为磁盘基线 hash；旧 systemd hash/wire 保持原语义。旧 runner 会拒绝新字段/动作，绝不降级成未检查写。新 journal 的 Compensated/NeedsAttention 需匹配二进制读取，升级和离线恢复必须保留配套产物。

1. 同 operation_id/hash 复用原结果，异 hash 冲突；generation 遵守持久 fencing。accept **fsync 后**才创建候选/执行命令。
2. 将 runner 渲染候选写入站点同目录独占临时文件并 fsync 文件/目录。生成同目录临时主配置，以候选替代目标 include，保留其余站点；隐藏临时文件不匹配线上 `*.conf`。nginx -t 非零时清理候选，不触碰线上配置。
3. 校验成功再次检查 drift，旧文件复制为隐藏备份并 fsync；用同目录 rename 发布，fsync 目录；reload；直接 TCP 到 **127.0.0.1**，发送固定 HTTP GET `/.__rustpanel_health` + 合法 Host，验证状态 200 和精确 spec_hash body。不同配置指纹防止把旧 worker 的 200 当成新配置生效；不使用环境代理、DNS 或 HTTP 重定向。该指纹是非秘密的健康响应，不是访问认证。
4. reload/probe 已知失败时，只有磁盘仍为本次候选才恢复备份（新建站点恢复为缺失），fsync 后 reload + probe。先前受管版本要求旧指纹；任意被接管的旧配置/原文件缺失时使用 root policy 固定的 loopback host/port/path/status 恢复探针，部署者应使该探针代表其预期恢复状态。
5. 恢复全部通过 → runner `compensated`，Jobs `compensating → compensated`，保留旧资源 revision，审计为原变更 failure，明确**仅回滚配置，数据不自动回滚**。恢复失败/外部 drift → `needs_attention`，保留租约；runner 同时阻止该 Nginx 实例其他站点的写入，避免未知配置被另一次 reload 带入。子进程退出未知时不冒险启动竞争的补偿，结果为 `unknown`。
6. 结果包含 before_hash/after_hash/spec_hash、实际完成 stages、probe_verified/configuration_only，随 complete **fsync 后**应答。持久化失败仍是 unknown。Jobs 验证结果关联和指纹后才提交资源版本；通信丢失或 DB commit 失败使用原 operation_id **只读 inspect** 恢复，不执行 nginx、不重复发布/reload。inspect 的证据描述原操作完成时状态；后来产生的 drift 仍由下一次 discover/preview 检测。

事务固定请求预算 60 秒，每次 nginx 子命令最多 5 秒/4096 bytes（最多校验、reload、恢复 reload 三次），每次 probe 总计最多 3 秒、单连接 500ms、响应 8192 bytes；加进程退出确认仍在 120 秒租约范围内。这里的 deadline 不代表能硬中断内核中阻塞的文件系统 fsync。候选和临时主配置在确认终结后按 inode 清理；已有同名暂存文件不会被覆盖或删除；未知/恢复失败时保留尚存暂存文件和备份用于人工恢复，不自动清除 journal/fencing 或断言数据已恢复。运行中 cancel 继续是请求，等待 runner 的有界事务/补偿完成；queued cancel 零宿主副作用。

本地集成使用真实 Actix + SQLite + RunnerServer socket + Journal + 临时目录 + HTTP listener，仅 nginx 可执行文件为无害 fixture。它验证协议、存储、控制流与失败处理，不等同于真实 nginx reload/systemd/断电/磁盘满的 Ubuntu VM 验收。


## 切片 #6：Compose / secrets 扩展

schema **11** 仅新增 `011_compose_resources.sql`；001–010 不变。完整 API、模板、root policy、KEK、操作文件、部署/重启限制和恢复证据见 [Compose 与业务 secrets](compose-secrets.md)。新增 `observe_compose {project}`（root state hash + journal generation，只读）、typed `Action::Compose` 的 validate/deploy/stop/health_check、`OperationResult.compose`。Compose checked hash 使用域 `compose-checked-v1`，包含固定 spec、密文 envelope、generation/执行预算与 expected_revision。旧 runner 拒绝未知动作/字段，面板不降级或本地回退；已有无 Compose 扩展的请求及 journal 重放保持兼容，新 journal 需匹配 binary。

Compose 原始 stdout/stderr 不写 journal，只有结构化项目/spec hash/基线/动作/健康验证/卷保留证据；命令错误或健康未知不伪装失败回滚。`inspect` 只读取原持久结果，不能把读取当前健康当成旧动作已成功。计划采用 `docker:write`，包括查询、取消、恢复与幂等重放，worker 再次复核。新增一个凭据导入路由，并将 TLS 上传改为控制库加密导入；[路由审计](runner-route-audit.md) 为 **103/103**。未迁移的直接 Docker/ACME/TLS 宿主写入口继续关闭。Fixture 测试不代表真实 Docker/PG/VM 验收通过。
