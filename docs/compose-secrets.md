# 受限 Compose 与业务 secrets（CP0/CP1 切片 #6）

本切片提供 **HTTP + PostgreSQL 16 的受限部署契约**，通过真实 Actix、SQLite、Unix socket runner、journal 与无害 Docker fixture 验证。**真实 Docker Engine/Compose v2、PG 数据、HTTP 业务及 Ubuntu 24.04 VM 验收仍待上机**。它不等于完整 RP-18/30、PG 逻辑备份恢复或生产准入。

## 业务凭据

- `POST /api/v1/compose/{project}/credentials`，需要 `docker:write`，请求 `{"password":"<16–128 printable ASCII bytes>"}`；返回 **201** 的 `secret_id` / `secret_ref`。每次生成新的 `compose/<project>/<random-id>`，没有明文读取接口或原地覆盖接口。凭据只接受可信 HTTPS 通道，生产 Cookie 写请求继续受 CSRF 保护。
- `POST /api/v1/ssl/upload`，需要 `cert:issue`，接受既有 `name` / `cert` / `key` / 可选 `key_type`；在内存中解析 PEM 并核对公私钥，不调用 shell、不创建 `privkey.pem`。证书和私钥作为一个 TLS bundle 进入 secrets 表，返回 **201 + secret_ref/secret_id**，不再返回文件路径。可导入外部 ACME owner 已签发的证书。新接口响应是有意的兼容变化；旧文件列表/部署接口不会自动发现这些引用，受管 TLS 发布/ACME 签发续期 Jobs 仍需后续接入。旧 certbot/自签名/自由 Nginx 部署路由在 runner 模式继续关闭，不能借上传接口恢复这些宿主写权限。
- 面板使用原 `RP_MASTER_KEY_FILE` / `RP_MASTER_KEY_ID`（或兼容环境配置），KEK 文件仍要求当前进程所有、`0600`。runner 由 root 单独安装同一 KEK 的 root-owned `0600` 副本与相同 key_id；**不共享可写控制库或面板提供的解密路径**。主密钥不进入 runner 请求、plan、普通备份或日志。
- AES-256-GCM 随机 DEK、purpose/name AAD、KEK wrap 沿用原格式。decrypt/rewrap 严格核对 key_id；KEK、DEK、读取密钥的中间缓冲与业务解密结果使用 `Zeroizing`；启用 AES key schedule 与 GCM 临时 key 的 zeroize feature。旧 `decrypt/get_secret -> Vec` 兼容 API 保留，业务 runner/备份验证使用 `decrypt_guarded`；不声称所有调用方、OS swap/core dump 或第三方库内存都已清除。
- 导入在同一短事务保存密文与仅含引用的审计；失败回滚。控制库/计划不写明文口令、私钥。计划只含 secret_ref 和密文记录指纹，入队时重新校验并附带密文 envelope；runner 根据 root policy 校验引用所属项目、purpose 与 key_id，接受记录只保存密文。TLS 与 PG purpose 不能互换。

## 输入与策略

`POST /api/v1/changes/preview`：

```json
{
  "resource_id": "demo",
  "action_kind": "compose_deploy",
  "compose": {
    "services": {
      "http": {
        "image": "registry.example/http@sha256:<64 lowercase hex>",
        "platform": "linux/amd64",
        "ports": ["127.0.0.1:18080:8080"],
        "secrets": ["pg_password"],
        "environment": {"PGHOST":"postgres", "PGUSER":"app", "PGDATABASE":"app", "PGPASSWORD_FILE":"/run/secrets/pg_password"},
        "healthcheck": {"test":["CMD","/usr/local/bin/healthcheck"]}
      },
      "postgres": {
        "image": "postgres:16@sha256:<64 lowercase hex>",
        "platform": "linux/amd64",
        "volumes": ["pg_data:/var/lib/postgresql/data"],
        "secrets": ["pg_password"],
        "environment": {"POSTGRES_USER":"app", "POSTGRES_DB":"app", "POSTGRES_PASSWORD_FILE":"/run/secrets/pg_password"},
        "healthcheck": {"test":["CMD","pg_isready","-U","app","-d","app"]}
      }
    },
    "volumes": {"pg_data":{}},
    "secrets": {"pg_password":{"secret_ref":"<reference from credential import>"}}
  }
}
```

这是 Compose 的有限 JSON 子集，`secret_ref` 由 runner 渲染为 operation 内的 `secrets.file`。不转发任意 YAML，也不支持 include/extends、变量插值、任意环境变量/命令/healthcheck、external volume/network、自定义 volume driver/options 或任意文件 secret。模板拒绝未知字段，因此 privileged、host network/pid/ipc、cap_add（全部）、devices、build、bind mount、exec/entrypoint 都不能表达。镜像必须固定 `@sha256:`，runner 还独立核对 root catalog 的精确镜像、端口、资源与平台。PG 端口不发布，HTTP 只绑定 loopback；卷仅项目私有的 `pg_data`。runner 添加 `no-new-privileges` 与 HTTP 对 PG `service_healthy` 的固定依赖。

HTTP 镜像必须经过安装者审核：支持 `PGPASSWORD_FILE`、实现 `/usr/local/bin/healthcheck` 检查真实 HTTP/数据库访问、以合适的启动用户读取 root-only secret，并对初始化/连接时序负责。`pg_isready` 只证明 PG readiness，不能冒充应用数据一致性或已认证 SQL 查询。示例 digest 为占位，**不能直接作为可运行镜像**；真实 digest/平台、业务探针需 VM 报告记录。

动作仅 `compose_validate`、`compose_deploy`、`compose_stop`、`compose_health_check`。**没有 down、down -v、卷删除、任意 argv 或任意 executable 接口**。停止同样必须 preview/apply。已有项目的 PG 镜像或 secret_ref 发生变化，即使新镜像已在 root allowlist，也拒绝；数据库升级/口令轮换需要单独的备份、显式迁移与恢复契约，不能把重新建容器称为数据回滚。

## 执行、生命周期与恢复

使用 [独立 policy 样例](../config/runner-policy-compose.json.example)，不扩展默认 status-only policy。root 准备 `state_dir` 和 `runtime_dir` 为 `0700`，所有路径组件、KEK、执行文件禁止 symlink；state 文件与 KEK 禁止硬链接。`runtime_dir` 应位于专用 **tmpfs `/run`**，并由部署方禁止 swap/core dump 等泄露路径。Docker CLI 与 Compose plugin 必须是安装者审核版本；plugin 搜索路径、Docker daemon endpoint 和宿主权限也由 root 安装控制。runner 的 systemd ReadWritePaths/网络与 Docker socket 权限需要单独适配验证，现有 status-only unit 不能直接当作 Compose 部署配置。

1. preview 独立做 panel 模型校验、runner policy validate、资源基线与密文指纹检查；不运行 Docker、不解密、不创建凭据文件、不写 runner journal，仅保存控制库计划（300 秒有效期）。
2. apply 复核 `docker:write`、计划 hash/时效、控制库与 runner 配置基线、凭据指纹，返回 **202 + Location**。全局宿主互斥、资源租约、generation/fencing、稳定 operation_id 沿用 Changes/Jobs。worker 领取后再次授权；取消 queued 不物化凭据。
3. runner 接受记录 fsync 后，将选定 envelope 解密到 private `0700` operation 目录中的 `0600` 文件，及时释放内存明文；Compose JSON 只有文件路径和 `_FILE` 变量，口令不进入 argv 或环境值。固定 argv 执行 `config --quiet`；部署 `up --detach --force-recreate --wait --wait-timeout 20 --no-build --pull never`；停止 `stop --timeout 10`；随后 `ps --all --format json` 要求恰好 HTTP/PG 两个匹配镜像的 healthy/running（停止为 exited）。镜像由 root 预先拉取，面板没有自由 pull 权限。
4. 命令分别限制 5 秒 validation、25 秒变更、5 秒状态验证及进程组退出预算；合计在协议 60 秒/Jobs 120 秒租约内。每条命令输出最多 8192 bytes，受请求更小上限约束；**所有原始 stdout/stderr 丢弃并清零**，只将固定 typed evidence 写 journal/控制库。验证失败且没有部署为 failed；部署/停止失败、健康不能确认、state 发布/cleanup 失败为 unknown，不假装已回滚，不销毁卷。
5. 成功后 root state 原子持久化（只含非秘密 spec、运行/停止标记），journal result fsync，控制库成功/版本/审计/释放锁原子提交。same ID/hash 返回既有结果，异 hash conflict，旧 generation 拒绝。已接受的未知动作阻塞新写；丢失应答与 DB 提交失败先记录 unknown，恢复只 inspect 原 journal，不重复部署。持久证据充分才 verified_success，否则 needs_attention 保留锁。
6. 成功和失败均关闭 operation 文件并移除宿主目录；cleanup 未确认则报告 unknown。文件不做覆盖擦除，因为运行中容器可能仍持有 bind-mount inode。**应用运行时 `/run/secrets` 中的秘密是其运行所需数据**；宿主路径已删除不等于容器内存/inode 的密码已抹除，也不承诺 SSD 物理擦除。容器重建必须走新的受管 deploy 重新物化（强制 recreate、保留数据卷），不支持直接 Docker restart/宿主重启后自动恢复已删除的 file-secret 源路径。SIGKILL/断电遗留的 tmpfs 文件须在维护时核验/清理，不能在未知子进程仍可能运行时声称已恢复。这些运行期与重启语义须纳入 VM 验收。

项目外部名固定 `rp-<project>`；root allowlist 是安装者授予 RustPanel 的独占控制权，不接管相同名字的外部 Compose 项目。root state hash 用于配置 drift 检查；容器后置状态在执行时核验，不提供持续 desired-state 或任意外部 root 修改的原子 CAS。恢复 root state/journal 与控制库需使用匹配证据，不能删 journal 或改基线来解锁。

## Schema、备份与证据边界

只新增 `011_compose_resources.sql`，001–010 原字节不变，EXPECTED_SCHEMA_VERSION=11。迁移按 FK 顺序重建扩展约束，保留全部既有 plans/jobs/events、事件自增高水位、Nginx 资源/版本、审计引用、租约和 secrets 密文。Compose 复用 `managed_resources`（资源 ID `compose/<project>`）和 `managed_config_versions`。旧 schema 10 快照用匹配二进制恢复或先走受验证升级，不让 schema 11 二进制绕过离线版本校验。

切片 #5 的 `rp backup create/check/restore-drill` 原契约延续：控制库快照自动含业务 secrets/Compose 元数据，备份不含 KEK，错 KEK 拒绝、正确 KEK 逐条解密验证。演练输出新目录，不启动服务、不覆盖生产。**这不是 PG 数据卷/roles/globals/逻辑 dump 或应用一致恢复**；root runner state/journal、真实镜像、外部 KEK 与 PG 数据仍需独立恢复流程。既有 Nginx sites 快照参数不可用于收集秘密或 Compose runtime 目录。

`tests/compose_secrets_golden_path.rs` 使用真实 Actix/RBAC、schema 11 SQLite、0600 KEK、RunnerServer/Unix socket/Journal，只有 Docker executable 是无害 Python fixture。它故意将口令写 stdout/stderr，检查 control DB/WAL、plans/API、audit/journal、备份/恢复报告零明文；覆盖危险 Compose 双层拒绝、preview→202→deploy→health→succeeded、validate/stop、幂等/conflict/fencing、PG 升级拒绝、Viewer/撤权、文件清理、错 KEK、symlink、TLS 匹配、跨项目引用、丢 ack 后重启 inspect，以及含业务 secrets 的 CLI 演练。最终实际运行数见 [开发进度](development-progress.md)。真实 Docker/PG/VM、TLS 发布、ACME jobs、业务数据恢复和浏览器/性能仍待验收。
