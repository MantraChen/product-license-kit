# Product License Kit

PostgreSQL 部署可用 `pnpm start:postgres` 启动带共享限流、节点就绪证明及指定签名计划的参考服务。私有配置、加密备份和空 schema 恢复步骤见 [PostgreSQL 签名轮换](docs/POSTGRES-SIGNING.md)；默认自动执行关闭，不改变 SQLite 产品部署。

## 2026-11-19 集成基线

当前文档按 PR #19 合入的源码 0.7.0 复核；SQLite 迁移 8 与 PostgreSQL 独立迁移 1–6 已实现；接口输入、状态转移、失败及重试规则见 [详细契约](docs/CONTRACTS.md)，文档分工与核对范围见 [文档导航](docs/README.md)。源码与协议版本未因本文更新而改变。

此前已将 Beta 商品与渠道报价代码纳入框架版本管理。0.7.0 为源码版本，未创建发布标签或发布 npm 包。服务端信封仍只信任 Ed25519；设备证明支持 Ed25519 与 RSA-2048/PSS-SHA256，支持 RSA 公钥不等于已验证 TPM 硬件。

Beta 可通过同版 `channel` 商品、带 `channel: beta` 的直购商品或跨版升级商品发放；`requiresChannel: beta` 约束来源版本资格。创建订单及核款均复核资格，补差保留原 Stable 付款来源。详见 [接入指南](docs/INTEGRATION.md) 与 [客户端协议](docs/PROTOCOL.md)。

EXAMBIA 的 WPF/WebView2、TPM 证明/UAC、KOOK 实时身份组、个人 EXE 工厂及 V3/V4 引擎属于产品层，框架没有内置这些产品功能。


一个可复用的产品授权与分发框架。把账号身份、版本权益、订单、设备绑定和分发追溯分开管理，通过适配器接入不同产品与社区平台。

**源码可见，仅允许许可证规定的非商业用途；欢迎提交 PR。** 使用 [PolyForm Noncommercial 1.0.0](LICENSE)，不属于 OSI 定义的开放源代码软件。第三方商用需另行获得授权；贡献前请阅读 [贡献说明](CONTRIBUTING.md) 和 [贡献授权协议](CONTRIBUTOR_AGREEMENT.md)。

## 当前状态

`0.7.0` 是当前源码中的 API 核心与接入参考实现；包含设备自助重置、安全维护、历史授权认领、同版 Beta 资格与最低固定升级价，包含渠道许可证、安全恢复、异常到账处理、显式权益管理、RSA-PSS 设备证明和付费 Beta 补差，未发布 npm 包。它适合非商业实验和扩展开发；生产接入还需要真实身份配置、管理端强认证、支付与交付适配器、备份及运维措施。没有附带真实支付账户、平台部署配置、客户数据或 Windows 产品代码；可选通用 Bot 与门户适配器需要独立配置。

| 能力 | 当前实现 |
| --- | --- |
| 身份 | 可插拔验证器；KOOK access token 服务端验证；本地开发凭据 |
| 注册 | 绑定外部身份的一次性邀请，票据哈希存储，身份必须匹配 |
| 权益 | 多产品、多收费版本、永久权益、可信历史认领、同版 Beta、最低固定升级价 |
| 订单 | 服务端价格快照、人工到账确认、付款流水去重、幂等发货 |
| 设备 | 每账号每设备组一台；跨产品可共用组；Ed25519 或 RSA-2048/PSS-SHA256 持钥证明 |
| 换绑 | 按自然月冷却；成熟后免费资格不失效、不累积；付费/管理员次数 |
| 许可证 | 服务端签名的短期设备许可证；独立客户端验签与作用域检查 |
| 分发 | 用户分发编号、身份历史快照、最终文件哈希、签名清单、追溯查询 |
| 通知 | 事务 outbox 与精确资源引用；同步单 worker；异步租约、退避及结果不明核销 |
| 存储 | 同步 SQLite；异步 PostgreSQL；游标分页；受控离线兼容导入 |
| 门户与 Bot | 可选 PostgreSQL OAuth／MFA／具名权限门户、KOOK 私信交互与一次性注册交接 |
| 管理 | 独立管理员 API、身份变更、赠送次数、撤销权益、审计记录 |

浏览器门户、OAuth 回调、MFA 与具名后台可通过可选的 PostgreSQL 门户适配层接入，见 docs/PORTAL.md；通用 KOOK 私信菜单、购买按钮、一次性网页注册和通知调度见 [Bot 适配](docs/BOT.md)。商户自动到账、Windows TPM 证明、EXE 水印与 Authenticode 签名、对象存储下载仍由相应适配器或宿主提供。分发演示使用带标记的 JavaScript 文件，不能把它当作已实现的 EXE 防破解器。

2026-11-18 已合入的源码提供 [C#／Rust SDK](clients/README.md)，包括 Windows CurrentUser DPAPI 软件身份、SMBIOS 摘要、范围绑定的挑战签名及许可证／分发清单验签。两种语言完成真实本机 HTTP 联调及 DPAPI 双向互读；这些是独立 SDK 源码，未发布包，也不替换 EXAMBIA 的 TPM 产品协议。

源码另提供 [异步业务与 PostgreSQL](docs/POSTGRESQL.md)：AsyncFramework 覆盖账号、订单、权益、设备、分发、审计与通知，现有 HTTP 接口兼容异步实现。SQLite／PostgreSQL 共用业务契约，并通过真实数据库并发及 C#／Rust HTTP 验证。另提供 [共享限流、持久任务与通知核销](docs/COORDINATION.md)，通过独立进程及回环接收器验证。原 Framework 保留同步 SQLite API；EXAMBIA 产品尚未切换数据库。

设备 RSA 仅接受 2048 位、指数 65537、SHA-256/MGF1-SHA256、32 字节 PSS 盐；公钥必须是单一规范 SPKI，签名使用规范无填充 base64url。算法由保存的公钥决定，客户端不能另选降级算法。RSA 支持不代表已验证 TPM，硬件证明须由上层单独实现。服务端许可证、分发和执行凭据仍只接受 Ed25519 签名。

完整功能、互联边界与接入步骤见 [系统手册 Markdown](docs/SYSTEM-GUIDE.md) 和 [Word 版](docs/SYSTEM-GUIDE.docx)。两种格式由同一内容源维护；详细导航见 [文档目录](docs/README.md)。

## 运行

需要 Node.js **24.19.0 或更新的 24.x**、pnpm **11.25.0**。SQLite 使用 Node 内置模块，无需安装本地编译工具链。

```sh
git clone https://github.com/MantraChen/product-license-kit.git
cd product-license-kit
pnpm install --frozen-lockfile
pnpm check
pnpm demo
```

`demo` 启动一个临时本地 HTTP 服务，用内存数据库和随机凭据执行注册、模拟人工付款、升级、绑定设备、签发和验证许可证、生成用户文件。不会真实付款或向 KOOK 发消息。示例文件写入 Git 忽略的 `.data/demo-artifacts/`。

启动持久化 API：

```sh
pnpm build
pnpm run init:local
pnpm start
```

默认地址 `http://127.0.0.1:3100`。健康检查：`GET /health`。初始化会在 `.env` 与 `.data/` 生成随机开发凭据和签名密钥；不会覆盖已有配置。`TOKEN_IDENTITY_PATH` 只能用于本地开发，生产模式拒绝启用。

参考 [API](docs/API.md)、[架构和业务规则](docs/ARCHITECTURE.md)、[接入指南](docs/INTEGRATION.md)、[部署说明](docs/OPERATIONS.md)。

## 适配另一个产品

1. 在 `examples/catalog.json` 的副本中定义产品、收费版本、固定升级价和设备组，设置 `CATALOG_PATH`。金额使用最小货币单位的整数；示例价格仅为测试数据。
2. 决定哪些产品共用设备组。相同组意味着共享一台设备、冷却时间和额外次数；不同组互不影响。
3. 实现 `IdentityProvider.verify`，验证平台凭据后返回稳定用户 ID。不能把用户自己提交的 ID 当作验证结果。
4. 在客户端安全保存设备私钥，接入设备挑战、授权申请与许可证验签。Node 参考 SDK 位于 `src/sdk/`，C#／Rust 源码与接入步骤见 [原生 SDK](clients/README.md)，签名契约见 [协议说明](docs/PROTOCOL.md)。
5. 为实际文件类型实现个性化、平台签名和下载服务。调用分发预留与确认 API，登记最终文件哈希。

框架核心没有硬编码任何产品名称、KOOK ID、银行账户、支付密钥或硬件序列号。KOOK 是可选适配器，收费策略与设备组策略由部署方配置。

## 目录与版本

```text
src/core/          策略、类型、签名
src/service.ts     同步 SQLite 业务用例
src/async-service.ts 异步业务入口
src/adapters/      SQLite、PostgreSQL、协调、身份、门户及 Bot
src/http/          API 边界、认证和输入校验
src/sdk/           Node 客户端参考实现
src/cli/           本地初始化
examples/         虚构产品配置与完整演示
tests/            业务、安全边界、API 与适配器测试
docs/             接入、部署、协议、贡献和版本计划
.github/          CI、PR 模板、维护规则
```

`main` 保存集成代码，短期功能分支通过 PR 合并，`v0.x.y` 标记框架发布。客户产品收费版本、二进制构建版本与框架版本各自独立。实际客户配置、数据库、日志、密钥和用户文件放在仓库外的私有存储。详见 [仓库治理](docs/REPOSITORY.md)。

## 安全边界

本地客户端可以被修改，本框架不能保证不可破解。HWID 只作为非可信变更信号；持有私钥也不等于硬件证明。旧设备撤销后不能刷新许可证，但已签发的离线许可证仍可能使用到到期。默认许可证有效期为 15 分钟，账号版本权益本身没有到期时间。

管理 API 当前使用高熵部署密钥，适合受控服务间调用。不要把管理密钥放进浏览器、客户端或 Bot 消息。生产管理界面应通过独立后台接入 SSO/MFA 和操作员审计。详细边界见 [安全策略](SECURITY.md)。

## 贡献与许可证

可以按许可证进行非商业学习、测试、修改和分发，并提交 Issue / PR。商业用途不能仅凭仓库公开就获得许可。

外部 PR 需要贡献者明确接受贡献授权：贡献者保留自己的著作权，同时授权项目维护者使用贡献，包括商业使用及再许可。这不向其他使用者授予商用权。不同意额外贡献授权时，可讨论问题或维护符合许可证要求的非商业分支，无需提交可合并的代码贡献。

Required Notice: Copyright 2023-2027 MantraChen (https://github.com/MantraChen)

### Optional Beta channel orders

Offers may specify `channel: "beta"`. The `channel` offer kind requires existing Stable ownership of the target edition. Upgrade offers may specify `requiresChannel: "beta"` to require source Beta access. `bestUpgradeOffer(accountId, editionId, channel)` defaults to Stable and selects only matching target-channel offers with verified prerequisites. Beta access includes Stable, and payment rechecks prerequisites in the fulfillment transaction. Same-edition top-ups preserve the original Stable order provenance. Old catalogs and order snapshots without channel fields retain Stable semantics; no database migration is required.

SQLite v6/v7/v8 离线兼容迁移入口、停机保护及中断核查见 [迁移说明](docs/SQLITE-POSTGRES.md)。产品及 V5 数据不在此导入范围。

可选的 PostgreSQL 用户中心、独立管理端、OAuth、MFA 与明确换绑流程见 [门户部署](docs/PORTAL.md)。

## 当前验证与交付边界

2026-11-19 合并前本地 `pnpm check` 103 项、隔离 PostgreSQL 18.7 检查 109 项、demo 和 140 文件公开源码审查通过。GitHub Actions 的 Windows／Ubuntu 作业因账号计费锁定未启动；不能记为远端通过。真实 OAuth、KOOK 消息、商户支付、生产切库、客户端信任过渡及 EXE 正式签名仍需对应环境验收。
