# 本地备份与离线恢复（CP0 切片 #5）

`rp` 直接操作本地文件与 SQLite，不依赖面板 HTTP、登录 token、面板签名/session 环境变量或在线 runner。切片 #5 保持 schema 10；当前切片 #6 仅新增 011，运行二进制要求 **schema 11**，历史迁移 001–010 不变。实现入口为 `src/backup/`、`src/maintenance.rs` 和 `src/bin/rp.rs`。

## 命令

```sh
rp status
rp status --db /var/lib/rustpanel/data.db3

rp backup create --db /var/lib/rustpanel/data.db3 \
  --out /var/backups/rustpanel/recovery-001 \
  --sites-dir /etc/nginx/rustpanel.d --key-id custody-v1

rp backup check --backup /var/backups/rustpanel/recovery-001 --expected-schema 11

rp backup restore-drill --backup /var/backups/rustpanel/recovery-001 \
  --target /var/lib/rustpanel-drills/drill-001 \
  --kek-file /etc/rustpanel/master.key

rp restore --backup /var/backups/rustpanel/recovery-001 \
  --db /var/lib/rustpanel/data.db3 \
  --runner-journal /var/lib/rustpanel-runner/journal \
  --kek-file /etc/rustpanel/master.key
```

成功时 stdout 输出 JSON；失败时 stderr 输出 JSON，退出码非零。`--help` 列出命令。未知、重复或缺值参数拒绝；没有占位 `OK`、自动迁移或 HTTP 回退。

- `status` 默认只读解析当前工作目录的 `config/conf.yaml` 中 `database.path`，无配置则使用 `data.db3`；显式 `--db` 完全绕过配置。报告当前/预期 schema、迁移校验错误、维护锁状态、未终结 jobs、unknown/needs_attention、未解决审计意图及占用租约。独占维护期间不打开数据库，schema 留空。读取状态不会创建维护锁、bootstrap 用户或迁移表。
- `create` 的输出目录必须不存在，父目录须预先存在；建议备份父目录由备份操作者拥有且 `0700`。`--sites-dir` 可省略。它是专用受管 Nginx `.conf` 目录，可递归收集配置文件，不能指向包含 KEK、私钥或任意其他文件的通用配置目录；遇到非 `.conf`、symlink、hardlink、非普通文件即拒绝。不保存空的嵌套子目录。不会读取 KEK 文件或环境变量；`--key-id` 只声明引用，必须与数据库中实际使用的 key_id 一致，省略则从 secrets 表提取。
- `check` 校验 manifest 格式、字段、时间区间、完整文件清单、大小/SHA-256、SQLite integrity/FK、迁移历史/checksum 和密钥引用。`--expected-schema` 是额外断言，不能用它绕过当前二进制的精确 schema 约束。此命令不验证 KEK 可用性；报告明确指向 `restore-drill`。
- `restore-drill` 的目标必须是新目录，且位于备份与 manifest 声明的生产源目录之外。导出 `control.db3`、可选 `sites/`、原 manifest 和 `restore-report.json`。不启动 panel、worker、Nginx、容器或业务进程，因此恢复的队列不会触发外部回调。报告含校验结果、实际导出区间/恢复点、secret 验证数、未解决 jobs 告警、RTO 和 `production_untouched: true`。目录内报告计时到发布前，stdout 的 RTO 包含最终发布。
- `restore` 是**本地 root 维护入口**，只恢复 `--db` 指定的控制库。配置快照先通过演练取出，再人工核对宿主现状后通过受管变更发布；本命令不直接覆盖/reload 生产 Nginx。成功报告中 `configuration_restored: false`、`production_untouched: false`。

## 密钥与兼容性

普通备份只保存 secrets 的密文和 `key_references` 中的 **key_id 引用**，不导出明文 KEK，也不伪造未知的 KEK 指纹。含 secrets 的演练及正式恢复必须提供显式 `--kek-file`；不从 `RP_MASTER_KEY*` 环境变量兜底。复用现有 KEK 文件契约：当前操作者所有、`0600`、普通文件、非 symlink，内容为 64 位 hex 或现有 loader 支持的 32 字节原始密钥。

每一条 secret 都实际执行 AES-GCM unwrap + 带 purpose/name AAD 的解密验证，仅检查 key_id 不算验证成功。缺 key、错 key、损坏 nonce/ciphertext/DEK 均拒绝，plaintext 不写入恢复目录或报告。一个恢复点若仍引用多个 KEK，本 CLI 的单 `--kek-file` 不能解开全部数据，会明确拒绝；先用匹配版本与各历史密钥完成已支持的原子 rewrap，再建立恢复点。

只接受当前二进制支持的 schema 11；schema 10 及更旧版本、未来 schema、缺失历史、篡改历史 checksum 均拒绝，不自动把旧快照灌入运行库。备份中有未终结 jobs、pending/unknown 审计意图或占用租约时，可以在不运行服务的目录中演练，但正式恢复拒绝自动重新启动这些操作；需要先人工核验并取得可恢复状态。

## 维护互斥与 runner

`maintenance.lock` 固定在控制库的父目录，多个控制库若共用目录也共用这把锁。文件 `0600`、单链接、禁止 symlink，**不能删除或换 inode 来“解锁”**：锁状态来自内核 `flock`，不是文件是否存在。

- 面板在 bootstrap/迁移前取得共享锁并保持至服务退出；后台审计维护及已派发的 blocking 任务也持有共享 guard。
- Changes 引擎与全部 clone/worker 持有共享锁；独立构造引擎也要先取得锁，不能绕过离线维护提交 jobs。
- 热备使用共享锁，可与正常面板并存；正式恢复使用非阻塞独占锁。锁冲突报错，CLI 不自动杀进程或停止服务。

生产恢复前，由操作者停止该实例的面板/worker 和 runner。CLI 使用 runner **同一目录上的独占 flock**，只读重放原 `operations.log`，持锁直至恢复结束。running runner、accepted 无 complete 的 unknown、NeedsAttention、截断、checksum/版本错误、journal 缺失均拒绝；不会创建空 journal 或把未知操作当作成功。

`--runner-journal` 的默认值与 `rp-runner` 二进制默认值相同：`/var/lib/rustpanel-runner`。仓库 systemd 示例显式使用 `/var/lib/rustpanel-runner/journal`，因此按该示例部署时必须传这个实际路径。每次选择实际实例的 journal；不要用临时空目录绕过核验，也不要清空旧 journal 的 fencing/幂等证据。CLI 不负责确认残留宿主子进程的业务效果；unknown 必须先人工核验。

## 发布、原目标保全与失败语义

备份先导出到输出父目录中的随机 `0700` 暂存目录，文件 `0600`。SQLite 用 `VACUUM INTO`，包含已提交 WAL、不包含未提交事务，并导出为独立 DELETE-journal 数据库。导出和完整验证均成功后才写最终 `manifest.json`、fsync 文件/目录并用 `renameat2(NOREPLACE)` 发布。失败不登记恢复点，也不覆盖已有目标。验证和恢复先把包复制到私有暂存区，随后只使用已验证的副本，避免校验完成后源文件变动。

正式恢复先完成维护锁、journal、包、schema、secret 及恢复点 jobs 检查，然后在目标父目录原子发布 `before-restore-<随机ID>/`：包含 `original.db3`、存在的 `-wal/-shm/-journal` 原始字节，以及各文件 checksum 的 `original-target.json`。这是**原目标证据**，可能是损坏库，不冒充一个已验证的 manifest 恢复点。即使原目标主文件损坏且没有待处理 sidecar，也能先保全再恢复；未存在的目标也可创建。

若原目标有 SQLite sidecar，保全后才 checkpoint/TRUNCATE 并退出 WAL 模式。失败会中止替换，证据目录保留；孤立 sidecar、仍存活的 SQLite 使用者或无法安全清除的 sidecar 要先人工处理。恢复的新文件保持原目标 UID/GID、权限 `0600`，原子 exchange 后再次校验并 fsync；可检测的发布后校验失败会尝试换回原 inode。checkpoint 后若失败，原目标的物理布局可能已变化，因此不宣称这类 I/O 故障“逐字节未动”。**坏包、错 schema、错 KEK、维护锁和 journal 前置条件失败均发生在原目标备份/checkpoint/替换之前**。

此切片是本机本地文件系统的控制库与配置文件恢复工具。SHA-256 检查包内完整性，不是包来源的签名认证；保管可信 manifest/备份仍由操作者负责。配置未做应用静默，manifest 固定声明 `file_copy_not_quiesced`、`cross_resource_atomic: false`，不声称 DB 与 Nginx 是同一原子恢复点。没有 PostgreSQL/卷恢复、restic/S3、密钥托管、服务健康验收或 HTTP 路由增量；断电/磁盘满、跨 UID、真实 Nginx 与业务恢复 RTO 仍需原生 VM 验收。


切片 #6 的 PG 业务凭据和导入的 TLS 私钥通过 secrets 表纳入同一控制库快照，`managed_resources`/配置版本同时保存 Compose 元数据。新增 golden-path 集成测试实际从业务 API 写入密文、经 runner 部署 fixture，再调用上述 CLI 验证错 KEK 拒绝与正确 KEK 演练。此处恢复的是**控制数据**，不含 PG 数据卷、globals/roles、真实应用一致恢复、runner root state/journal 或自动重新部署；不得将此测试解释为已完成 PostgreSQL 业务灾备。参见 [Compose 凭据生命周期与恢复限制](compose-secrets.md)。

离线统一 KEK 轮换现可使用 `rp secrets rotate-kek`（含 dry-run、维护锁和原子事务），详见 [轮换流程与备份密钥保管](quotas-sse-kek-rotation.md#离线-kek-轮换)。该命令严格拒绝混用 key-id 的库，不能用单个旧 KEK 跳过其他密钥记录；多 KEK 的历史恢复点需分别准备匹配密钥，不能盲目直接轮换。
