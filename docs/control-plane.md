# 控制面 API 与 Web 控制台

`hbbs` 内置了一个可选的 Web 控制面（无需额外进程），实现了开源客户端已在使用的管理接口，并提供 Web 控制台。

## 启动

```bash
./hbbs --api-port=21114 --api-bind=127.0.0.1 --api-db=/var/lib/rustdesk/api_v1.sqlite3
```

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--api-port` | `21114` | API 与控制台共用的 HTTP 端口 |
| `--api-bind` | `0.0.0.0` | API 监听地址；生产环境建议只监听 `127.0.0.1`，由 Nginx 提供 HTTPS |
| `--api-db` | `api_v1.sqlite3` | 控制面 SQLite 数据库文件，与对等节点数据库分开 |

首次启动会创建管理员 `admin`。若设置了环境变量 `RUSTDESK_ADMIN_PASSWORD` 则使用该密码，否则生成随机密码并在日志中输出一次：

```
API admin user created: admin / <password> (change this password after first login)
```

浏览器访问 `http://<server>:21114/` 即可打开控制台。生产环境建议放在 HTTPS 反向代理之后，并为 `/` 配置 WebSocket/较长超时。

## 功能

- **用户与分组**：创建/禁用用户、重置密码、重置 2FA；分组及组成员管理；OIDC 与 LDAP 登录开关。
- **设备**：展示客户端 `/api/heartbeat` 上报的在线状态、用户、分组、备注，支持禁用设备与下发策略（集中设置、ID 修改、访问控制等策略字段）。
- **通讯录**：个人/共享通讯录，按用户或分组共享（只读、读写、完全控制），标签与 peer 管理。
- **审计日志**：接收客户端审计上报、按类型/用户/设备过滤、备注；控制台写入管理操作审计。
- **分布式中继**：在控制台维护中继服务器；启用列表会立即覆盖 `hbbs -r` 启动参数用于客户端中继地址分发，清空后回退到启动参数。
- **部署与自定义客户端**：生成部署令牌（`/api/devices/deploy`、`/api/devices/cli`）以及带自定义服务器/中继/API/公钥参数的可移植客户端下载文件名与安装脚本。
- **账户安全**：管理员与用户均支持 TOTP 双因素认证（登录失败限流）。

## 主要 API 分组

- 客户端：`/api/login`、`/api/login-options`、`/api/logout`、`/api/currentUser`、`/api/heartbeat`、`/api/sysinfo`、`/api/sysinfo_ver`。
- 通讯录：`/api/ab*`（个人通讯录、共享配置、peer/tags 增删改查）。
- 审计：`/api/audit*`；录屏上传：`/api/record`。
- 登录：`/api/oidc/*`；TOTP 登录返回 `tfa_check`。
- 管理：`/api/admin/*`（用户、分组、设备、通讯录、审计、设置、中继、部署令牌、客户端生成器）。

## 环境变量

| 变量 | 说明 |
| --- | --- |
| `RUSTDESK_ADMIN_PASSWORD` | 初始管理员密码；未设置时随机生成并打印到日志 |
| `RUSTDESK_RECORD_DIR` | 客户端录屏/文件分片保存目录（默认 `records`） |
| `RUSTDESK_RECORD_MAX_SIZE_MB` | 单个录像文件大小上限 MB（默认 `512`，防未认证端点刷盘；长录制部署可调大） |
| `RUSTDESK_PUBLIC_KEY` / `RUSTDESK_KEY_FILE` | 自定义客户端生成器使用的服务器公钥；未设置时读取运行目录 `id_ed25519.pub` |
| `RUSTDESK_API_CORS_ORIGINS` | 跨域部署时允许的浏览器来源白名单，逗号分隔且需带协议（如 `https://console.example.com,https://rd.example.com`）；未设置时 API 仅允许同源访问（控制台由本服务直接提供时无需设置），原生客户端不受影响 |

## 测试

`scripts/` 下提供本地冒烟与集成测试（需要先编译并启动带控制面的 `hbbs`）：

```powershell
./scripts/smoke-api.ps1 -Base http://127.0.0.1:32114 -AdminPassword <password>
node scripts/auth-smoke.mjs
node scripts/oidc-smoke.mjs
node scripts/console-smoke.mjs
node scripts/ldap-smoke.mjs
```

`ldap-smoke.mjs` 使用内置的模拟 LDAP 服务覆盖绑定、搜索、密码校验、重名用户和过滤器注入防护。

单元测试：`cargo test --lib`。