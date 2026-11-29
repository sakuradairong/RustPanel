# Runner V1：协议、持久证据与部署边界

CP0 切片 #1（RP-07/09）提供同 crate 的 Linux binary `rp-runner`，以及 `privileged::protocol::HostOperations` 的 socket 客户端 `privileged::socket::RunnerClient`。旧面板的 `execute_audited`、SQLite 审计 intent/outbox 和认证授权门禁保留；面板路由迁移、非 root 部署与 Docker socket 隔离属于切片 #2。本切片不代表 CP0 或生产准入完成。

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

本轮测试使用临时私有路径与无害可执行 fixture，不操作真实 systemd/firewall/Docker。Ubuntu 24.04 systemd unit、root:rustpanel 跨 UID 连通/拒绝、panel 降权、Docker deny、真实断电与磁盘满、外部状态 reconcile 和性能基线均尚未进行 VM 验收。
