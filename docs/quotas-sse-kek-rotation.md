# 配额、Jobs SSE 与离线 KEK 轮换（切片 #7）

本切片复用 schema **11**，不新增或改写 migration，不增加 crate。测试证据见 [开发进度](development-progress.md)。这不是 VM 性能基线或生产准入结论。

## 配额与拒绝行为

在 `config/conf.yaml` 的顶层 `quotas` 配置；缺省使用以下值，所有 HTTP worker、Changes 和兼容审计写入口共用同一进程运行时，修改后重启。未知字段、零值、超过范围均拒绝启动，不静默钳位。

| 配置 | 默认 | 允许范围 | 达到上限时 |
| --- | --- | --- | --- |
| `max_queued_jobs` | 64 | 1–10000 | apply 返回 429，事务不留下 change/job/intent/lease；等待已有作业完成或取消后重试 |
| `max_password_tasks` | 2 | 1–64 | 登录与本人改密返回 429，不提交 blocking 任务；稍后重试 |
| `max_sse_connections` | 64 | 1–4096 | monitor + jobs 全局共享；返回 429 |
| `max_sse_per_user` | 4 | 1–全局上限 | 同一账号跨会话、跨 stream 累计；返回 429 |
| `sse_buffer_events` | 32 | 1–1024 | 每连接的有界通道满立即断开并增加 `sse_dropped_total` |
| `sse_poll_ms` | 1000 | 10–2000 | Jobs 查询/会话复核间隔；monitor 沿用 2 秒采样/复核 |
| `max_audit_backlog` | 10000 | 1–1000000 | 未投递 outbox + pending/unknown intent 达限，新审计动作返回 503 |

作业配额是入队上限；现有单宿主写租约仍可能更早以 409 阻止并行作业，不增加 runner 写并发。幂等重放已存在 job 不占新额度，即使队列满仍返回原 job；权限仍重查。排队检查与插入在同一 SQLite IMMEDIATE 事务。口令 permit 在提交 blocking 前取得，并随闭包持有到计算结束，取消 HTTP 等待不会提前释放额度或产生无界任务。管理员用户管理中既有同步创建/重置口令路径不属于本切片登录/本人改密适配，后续可迁入同一 blocking 入口。

审计门禁在 `begin_intent` 的事务内检查，覆盖 Jobs、业务 secret 导入、受管 adopt 和兼容审计动作。已接受动作的结果不因容量拒绝，避免执行后丢失结果；unknown 后的 reconcile 可能继续追加审计证据，因此它是**新动作准入阈值**，不是对结果存储的截断线。定时清理只删已投递且不再被 job 引用的旧结果，保留 pending/unknown、未投递 outbox 及对应事件/intent。容量不足时先恢复投递、核查未决动作，禁止删除积压记录“腾空间”。每个生产池连接配置 1 秒 SQLite busy timeout，竞争失败仍拒绝写入。

## 运维指标

`GET /api/v1/system/metrics` 要求可撤销登录会话及 `user:admin`，返回 `Cache-Control: no-store` 的 JSON。字段只有固定名字和数值：

- `requests_total`、`request_duration_us_total`：API 响应生成次数及累计耗时（SSE 是握手耗时，不是连接寿命）。
- `queued_jobs`、`audit_backlog`：实时 SQLite 排队数及未投递 outbox 数；审计准入还计入未决 intent。
- `lease_expired_total`、`runner_rejected_total`、`backup_failed_total`：实际租约恢复、socket runner 拒绝和备份/校验/恢复入口失败计数。
- `sse_active`、`sse_dropped_total`、`overload_rejected_total`，以及固定分类的 `queue_rejected_total`、`password_rejected_total`、`sse_rejected_total`、`audit_rejected_total`。

计数为进程内累计，重启清零，不保存指标历史或动态标签，无 ID/IP/用户名/路径/secret。独立 `rp` 进程的备份失败不会跨进程汇总到在线 panel；CLI 用退出码与 JSON 错误供外部运维采集。无需公网 Prometheus 端点。

## Jobs SSE 与恢复

1. 使用 Authorization Bearer（或符合 CSRF 的 Cookie）请求 `POST /api/v1/jobs/tickets`，JSON `{"stream":"jobs"}`。响应 `data.ticket` 有效期不超过 60 秒，绑定会话与 stream，每用户未消费票据最多 10 张。
2. 以 `GET /api/v1/jobs/<job_id>/events/stream?ticket=<ticket>&after_seq=0` 建立连接。只接受一次性票据，`?token=` 即使同时带合法票据也返回 401。monitor/jobs 跨流票据返回 403，不消费错误 stream 的票据；已消费票据重用返回 401。
3. 每条事件为 `id: <sequence>`、`event: job`、`data: {sequence,state,detail,created_at}`。序号来自持久化 `job_events`，是全库序号，不保证同一个 job 连续。客户端保存最后实际处理的 id。
4. 断线后**重新申请票据**，再用 `after_seq=<已处理id>` 或 `Last-Event-ID` 请求恢复；两者都有时 header 优先，适配 EventSource 更新游标的行为。游标必须为非负 i64。按 `sequence > cursor` 分页补齐；慢消费者断开不会删除事件。应用应按 sequence 去重。

连接每次轮询复核会话有效期、账号禁用/强制改密/token_version 和资源权限；撤销、数据库故障或授权失败结束流。空闲发送注释 heartbeat。满通道立即停止生产并通知 HTTP body 结束，丢弃尚未送出的缓冲；额度保留到 body 结束/销毁且已启动的 blocking 查询退出，避免未释放缓冲绕过上限；终端 job 仍允许连接等待心跳，客户端收到终态可主动关闭。HTTP body 被丢弃时 producer 被取消。限流/鉴权失败后的票据可能已消费，重试须申请新票据。反向代理需允许流式传输；响应设置 `Content-Encoding: identity` 与 `X-Accel-Buffering: no`。

本切片保留全部持久化 job 事件以保证恢复，不新增事件历史删除策略。数据库/runner journal 磁盘容量与性能仍按后续 CP0 基线及保留策略验收；runner 的已有 journal、输出与超时上限继续生效。

## 离线 KEK 轮换

`--old-kek` / `--new-kek` 是**文件路径**，不接受内联密钥；文件遵守既有 loader 契约：当前操作者所有、0600、普通文件、非 symlink，64 hex 或支持的 32 字节原始材料。不要把实际密钥放在 argv、日志或备份包。

停止 panel/workers，完成或 reconcile 所有未结束 job（含 queued/unknown/needs_attention）。轮换与 panel/Changes/备份共用数据库目录的 `maintenance.lock`，必须取得独占 flock；不能凭锁文件存在与否判断状态，也不能删除锁文件。未结束 job 的请求可能嵌入旧密文，故轮换明确拒绝，不能改写其 request hash 或 fencing。

```sh
rp secrets rotate-kek --db /var/lib/rustpanel/control.db \
  --old-kek /secure/old.key --old-key-id business-v1 \
  --new-kek /secure/new.key --new-key-id business-v2 --dry-run

rp secrets rotate-kek --db /var/lib/rustpanel/control.db \
  --old-kek /secure/old.key --old-key-id business-v1 \
  --new-kek /secure/new.key --new-key-id business-v2
```

新旧 key-id 和材料都必须不同，新 key-id 不得复用历史注册。预检在 0700 私有临时目录复制原 main/WAL/journal，验证精确 schema、迁移 checksum、integrity/FK、未决 job、新 key-id，再逐条核对 old_key_id、解包和认证 payload/AAD，最后试做 rewrap。dry-run 返回验证数量，不修改原库与 sidecar。坏密文、错旧 key/ID、混用 key-id、无效 key 文件均在打开原库写连接之前拒绝；临时副本自动清理，KEK/DEK/短暂解密内存 zeroize。

实际写入在原库的单个 IMMEDIATE 事务内重验全表，注册新 key-id，逐条调用现有 `rewrap`，只更新 `wrapped_dek`、`wrap_nonce`、`key_id`、更新时间并退役旧 key-id。ciphertext/nonce、secret ID、purpose/name 与业务引用不变；失败回滚整笔事务。仅输出数量/模式/schema 的 JSON，不打印密钥或明文。此物理零副作用保证覆盖预检拒绝；硬件故障/进程崩溃仍依赖 SQLite 原有恢复契约，不声称任意 I/O 故障不改变文件布局。

成功后由部署方安装 panel 与 root runner 各自受限的新 KEK 副本、同步 key-id 再重启；CLI 不自动替换密钥文件或修改服务配置。旧备份仍需要对应旧 KEK，应独立保管。此操作只重新包裹 DEK，不改变 PG 密码/TLS 私钥，不重部署容器。随后建立新的 `rp backup create` 恢复点，并用 `rp backup restore-drill --kek-file <新文件>` 验证控制数据恢复；业务 PG 数据卷/roles/globals 和应用一致恢复仍属于后续验收。
