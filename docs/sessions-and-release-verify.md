# CP0 切片 #8：会话轮换与离线发布验签

本切片复用 schema **11**，不改迁移 001–011、不增加迁移或 crate。实现对应 RP-23 与 RP-16 的横向子集；不代表完成 SBOM、双架构可复现编译或 CP0 生产准入。

## JWT 多 kid 验证窗口

| 配置 | 约束 / 用途 |
| --- | --- |
| `RP_SECRET_KEY` | 必填，至少 32 字节、无空白；唯一新 JWT 签发密钥 |
| `RP_SECRET_KEY_ID` | 可选，1–128 个 ASCII 字母、数字、`.`、`_`、`-`；缺省为密钥 SHA-256 的 `sha256-<hex>` 指纹 |
| `RP_SECRET_KEY_PREV` | 可选，至少 32 字节、无空白；仅用于验签，必须与主密钥和 `RP_SESSION_KEY` 不同 |
| `RP_SECRET_KEY_PREV_ID` | 可选，默认采用同一指纹算法；必须与 active kid 不同；没有 PREV 时禁止单独设置 |
| `RP_SESSION_KEY` | 必填，至少 64 字节、无空白，独立于两个 JWT 密钥；供辅助 Actix session 使用 |

所有密钥拒绝历史公开默认值，持有的密钥缓冲采用 `Zeroizing`，验证错误不包含密钥内容。`kid` 不具备信任权限，只用于在两个预配置密钥中**精确选择**；固定 HS256，未知 kid、错误算法或签名都返回 401，绝不尝试其他密钥。新令牌始终携带 active kid。

兼容策略：没有 kid 的旧 JWT **只用当前主密钥验证**，从不尝试 PREV。因此先部署本切片、保留当前主密钥，让客户端重新登录或调用 rotate 获取带 kid 的令牌，再切换主密钥。旧版无 kid 令牌在主密钥切换后须重新登录；这是受控的兼容边界。令牌过期不再使用 JWT 库默认的 60 秒宽限；会话表仍独立检查过期、撤销、禁用和 token_version。

密钥按进程启动时读取，未实现文件监听/热加载。单进程重启的可用性由部署方式负责。多进程滚动部署可按以下顺序保持已带 kid 的会话连续可用：

1. 各节点仍以 A 签发，配置 B 为验证窗口密钥（PREV 字段表示第二把**仅验证**密钥，可用于预置下一代）；先完成这一轮部署。
2. 滚动改为 B 签发、A 验证，保持 A、B 的 kid 在各阶段一致，`RP_SESSION_KEY` 不变。
3. 等待 A 签发的会话过期/主动轮换，再移除 A。窗口通过配置显式关闭，不自动计时。移除 A 立即拒绝后续携带 A kid 的 API 请求。

## 会话管理 API

认证沿用当前数据库状态；Authorization 优先，也支持 `token` Cookie。Cookie 为签名 JWT，设置 `HttpOnly; SameSite=Lax; Path=/`，`Secure` 沿用部署绑定策略。辅助 Actix Cookie 改名为 `rp_session`，避免把 JWT Cookie 当作 Actix 加密状态解析。此切片没有新增长期 refresh token。

| 方法 / 路径 | 行为 |
| --- | --- |
| `GET /api/v1/sessions` | `data` 数组，仅本人的未撤销、未过期会话；字段 `jti`、`created_at`、`expires_at`、`current`；时间采用数据库 UTC 格式；`Cache-Control: no-store` |
| `DELETE /api/v1/sessions/{jti}` | 撤销本人会话或 `user:admin` 撤销指定会话；成功 204；不存在、已无效及普通用户访问他人会话统一 404 |
| `POST /api/v1/sessions/rotate` | 撤销当前会话并创建新会话，返回 `data.jti`、`data.expires_at_unix`、`data.token` 并替换 Cookie；响应禁止缓存 |

**管理标识的含义**：schema 11 实际保存的是 `sessions.jti_hash`。API 字段/路径中的 `jti` 是该 64 位十六进制 SHA-256 管理标识，不是 JWT 内的原始 jti；列表不会回显 JWT、Cookie、IP 或 UA。对撤销请求使用列表返回值；即使知道他人的管理标识，也不能查询其存在性或撤销。rotate 返回的 token 是新颁发凭据，供 Bearer 客户端更新 Authorization；不要把旧 Bearer 与新 Cookie 混用。

Cookie 写请求必须携带与 Host 匹配的 Origin/Referer；缺失或跨源均 403。会话 scope 自带 CSRF 门禁，生产全局中间件也继续保护其他写入口。无 Cookie 的 Bearer API 客户端沿用现有 CSRF 豁免。所有三个入口仍遵循首次强制改密限制。

轮换采用 `BEGIN IMMEDIATE` 短事务，事务内再次检查旧会话、当前账户状态和 token_version，再撤销、创建和签发。插入/签发失败回滚全部操作；并发重放最多一次成功。有效期重新采用配置的 `session_ttl`。提交后旧 JWT/Cookie 的后续 API 请求立即 401。撤销和轮换在提交后唤醒本进程的 Monitor/Jobs SSE，重新检查数据库、丢弃待发送缓冲、发送 `event: revoked` 后关闭；已交付到网络的字节无法撤回。未使用 SSE 票据也失效。外部进程直接改库仍由原有有界轮询发现（Monitor 2 秒；Jobs 按 quota），不宣称跨进程推送。

## 发布 Manifest 与 Ed25519 验签

构建目录必须是静止的 staging 目录，仅放准备发布的产物。生成器只依赖 Python 标准库；签名时调用系统 OpenSSL。源码中读取 schema/runner 常量（当前 11 / 1），文件按相对路径排序，JSON 固定排序、缩进和换行，不写时间戳或绝对路径。同样的输入字节生成同样的 manifest；Ed25519 签名也确定。这不保证 Rust 编译产物跨环境逐字节相同。

```sh
# 签名私钥位于 staging 目录之外；由发布方独立保管。
umask 077
openssl genpkey -algorithm ED25519 -out /secure/release-signing.pem
openssl pkey -in /secure/release-signing.pem -pubout -out /trusted/release-public.pem
python3 scripts/build-release-manifest.py --root ./dist --signing-key /secure/release-signing.pem
rp release verify --manifest ./dist/release-manifest.json --root ./dist --pubkey /trusted/release-public.pem
```

也可分离构建与签名：

```sh
python3 scripts/build-release-manifest.py --root ./dist
openssl pkeyutl -sign -rawin -inkey /secure/release-signing.pem \
  -in ./dist/release-manifest.json -out ./dist/release-manifest.json.sig
rp release verify --manifest ./dist/release-manifest.json --root ./dist \
  --pubkey /trusted/release-public.pem --sig ./dist/release-manifest.json.sig
```

不传 `--sig` 时采用 `<manifest 路径>.sig`。签名是原始 64 字节 Ed25519 签名，覆盖 manifest 的**原始文件字节**（包括换行），不是 JSON 重序列化后的内容。公钥必须通过独立可信渠道固定；不信任发布包自带的替代公钥。CLI 不初始化 panel 全局配置、数据库或网络，成功输出 JSON/退出 0，失败输出脱敏 JSON 到 stderr/退出 1。

格式包含 `format_version: 1`、`signature_algorithm: "ed25519"`、`expected_schema_version`、`runner_protocol_version`，以及每文件 `path`、`bytes`、`sha256`、`category`。类别为 `binary`（panel/rp/rp-runner）、`frontend`（public/）、`config_example`（*.example）或 `other`。

生成器完整扫描目录；发现敏感条目直接失败，不是静默跳过：`*.key`（包括 master.key）、实际 `conf.yaml`、`*.db`/`*.db3`/`*.sqlite`/`*.sqlite3` 及 WAL/SHM/journal、`.env`、常用 SSH 私钥名、PKCS#12/DER 文件、任意文件内的 PEM/OpenSSH 私钥标记。所有符号链接（含悬空链接和目录链接）、硬链接和特殊文件也拒绝。`conf.yaml.example` 可以发布。保留的根目录输出名 `release-manifest.json` 和 `.json.sig` 不参与文件清单，但仍接受扫描；无签名构建会清除旧的默认签名。私钥不能放在构建目录中。

验签器固定 Ed25519，不提供算法降级。先验签，再严格解析（拒绝未知/重复 JSON 字段、重复路径、未知类别、非法 SHA-256）。schema 必须精确相等、runner 协议必须受当前二进制支持。每个产物通过固定目录描述符逐级 `openat(O_NOFOLLOW)` 打开，拒绝 `..`、绝对路径、反斜杠、非规范路径和链接，再流式核对大小和 SHA-256。输入 manifest 限 4 MiB、公钥限 16 KiB、签名限 64 字节；沿用本地维护目录策略，目录不能被组/其他用户写入（root 所有的 sticky /tmp 除外）。验签还遍历整个 root，除本次指定的 manifest/签名旁文件外拒绝未列入清单的文件、链接或特殊条目；公钥放在独立可信目录。验证不是安装器，不覆盖目标文件，不执行产物。

## 验证

`tests/sessions_rotation_and_release_verify.rs` 覆盖真实 Actix 路由、Cookie/CSRF、事务失败注入/并发、Monitor/Jobs SSE、子进程拒启，以及 Python→系统 OpenSSL→真实 rp CLI 验签链路。验签攻击测试用真实私钥重签恶意结构，确保触达结构/版本/路径检查，而非仅被签名门禁挡住。

```sh
cargo test --locked --offline --no-fail-fast
cargo clippy --locked --offline --all-targets
python3 scripts/check-runner-route-audit.py
git diff --check
```

宿主机跨 UID、滚动部署与反向代理环境的连续性，以及发布 CI 的 SBOM/可信公钥分发/双架构产物，仍需独立验收。
