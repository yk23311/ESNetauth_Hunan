# WebUI 接口契约（P3 必须逐字段兼容）

前端已复制到 `portal/`，调用下表的接口。字段名与语义**不得改动**，否则前端会判定不兼容并禁用保存。

## 监听与请求校验

Web 服务在同一端口监听 IPv4 回环 127.0.0.1 和 IPv6 回环 ::1。IPv6 绑定失败时继续提供 IPv4 服务。`web_external_acc` 仅在监听器绑定到非回环地址时放宽来源校验。当前版本仅绑定回环地址，开启此项后仍执行以下校验。

- HTTP/1.1 要求恰好一个非空 `Host`。重复的 `Host`、`Origin`、`Content-Type` 或 `Content-Length` 返回 400。标头值两端的空格和制表符会被移除。
- API 和静态资源均要求 `Host` 为 `127.0.0.1`、`localhost`（大小写不敏感）或代表 IPv6 回环的括号字面量（如 `[::1]`），可带 1–65535 的数字端口。HTTP/1.0 缺少 `Host` 时也会被业务校验拒绝。
- 有 `Origin` 时，其值必须是 `http://` 加请求 `Host` 的同一主机和端口，省略端口按 80 处理。`localhost:8888` 与 `127.0.0.1:8888` 是不同来源。
- POST 路由要求媒体类型为 `application/json`，类型名大小写不敏感，可带参数，如 `application/json; charset=utf-8`。
- 业务校验失败返回 `403 {"error":"forbidden"}`。本机回环接口无额外登录或配对流程。

## 枚举

| 名称 | 取值 |
| --- | --- |
| 日志级别 | `NONE, FATAL, ERROR, WARN, INFO, DEBUG, VERBOSE`（下标 0–6，整数） |
| channel | `windows, linux, android, ios, macos` |
| province | `hunan`（界面仅提供湖南；`guangdong` 仅兼容旧配置） |

## GET /api/v2/config

成功返回 200 和脱敏配置投影。前端据此判断是否支持配置编辑。

```json
{
  "api_version": 2,
  "revision": 0,
  "selected_account_id": "<account id>",
  "config": {
    "enabled": true,
    "web_external_acc": false,
    "log_dir": "logs",
    "log_lv": 4,
    "conn_timeout": 7,
    "op_timeout": 10,
    "web_port": 8888,
    "accounts": [
      {
        "id": "acc-1",
        "username": "190xxxxxxxx",
        "channel": "windows",
        "province": "hunan",
        "portal": "175.12.104.1",
        "portal_port": 10001,
        "mscgip": "",
        "password_set": true
      }
    ]
  }
}
```

硬性约束（前端 `compatibleConfig` 逐条校验）：

- `api_version` 必须等于 2；`revision` 为 0..2147483647 的整数
- `enabled`、`web_external_acc` 为布尔；`log_dir` 为字符串
- `log_lv`、`conn_timeout`、`op_timeout`、`web_port` 为整数
- `accounts` 每项必须有非空且唯一的 `id`，且**不得包含 `password` 字段**（脱敏由后端保证）
- `channel`、`province` 必须在枚举内
- `selected_account_id` 必须命中某个账号 id

## POST /api/v2/config

补丁请求需要 `revision`、已有的 `account_id` 和 `password_action`。`set` 与 `account_set` 可省略，提供时必须是对象，字段沿用 GET 投影。`password_action` 为 `keep` 时保留密码，为 `clear` 时清空密码，为 `set` 时须同时传入非空 `password` 字符串。

```json
{
  "revision": 0,
  "account_id": "acc-1",
  "set": { "enabled": true },
  "account_set": { "username": "190xxxxxxxx" },
  "password_action": "keep"
}
```

提供 `config` 时采用完整配置请求。顶层须有 `api_version: 2`、`revision`、`selected_account_id` 和 `config`。`config.accounts` 是完整账号列表，ID 必须唯一，所选 ID 必须存在。账号按 ID 继承原有字段。省略 `password` 或传入 `"keep"` 会保留密码，其他字符串替换密码，空字符串清空密码。新增账号从默认设置开始。

```json
{
  "api_version": 2,
  "revision": 0,
  "selected_account_id": "acc-1",
  "config": {
    "enabled": true,
    "accounts": [
      { "id": "acc-1", "username": "190xxxxxxxx", "password": "keep" }
    ]
  }
}
```

两种请求均返回 200 和修订号加一的新投影。请求体不是有效 JSON 对象时返回 400，配置字段无效或磁盘配置无法解析时返回 422。修订号不匹配、已达上限，或本次加载后磁盘内容发生变化时返回 409。序列化或文件写入失败时返回 500。保存后调用应用接口可更新运行设置。

## POST /api/applyConfigs

发送 `{"apply":true}`。204 表示已接受应用请求，应用操作由后续服务循环执行。请求体缺少 `apply: true` 时返回 400，已有操作排队或新端口无法绑定时返回 409，磁盘配置无效时返回 422。端口更改生效后使用新地址访问。

## POST /api/connect、/api/disconnect、/api/restartAuth

声明 JSON 媒体类型并发送 `{}`。分别请求连接、断开并暂停自动重连、重新认证。204 表示命令已接收，可通过状态接口和日志查询结果。已有冲突操作时返回 409。认证停用时，连接或重新认证返回带原因的 409。

## GET /api/status/auth

```json
{
  "status": true,
  "reachable": true,
  "offline": false,
  "logout_attempted": false,
  "logout_confirmed": false,
  "logout_pending": false,
  "force_logout_pending": false,
  "force_logout_ok": false,
  "force_logout_store_delete_failed": false,
  "probe": "ok",
  "network": {
    "internet": "up",
    "probe": "ok",
    "stale": false,
    "configured": true,
    "service_reachable": true
  }
}
```

- `probe`（同时位于顶层与 `network.probe`）取值：`ok` / `timeout` / `failed` / `stale`
  - `ok`：最近一次探测收到了有效 HTTP 响应（主探测返回 204/302，或主探测超时/失败后通过内置 IP 直连回退收到任意 HTTP 响应）
  - `timeout`：最近一次探测超时（主探测超时且全部 IP 直连回退均无响应）
  - `failed`：最近一次探测连接/解析失败或返回非 204/302（且全部 IP 直连回退均无响应）
  - `stale`：尚无探测结果或结果已过期（超过 2 倍状态轮询间隔）
- **IP 直连探测回退**：当非回环主探测（默认 `http://connect.rom.miui.com/generate_204`）返回超时或失败时，客户端会使用相同的物理网卡绑定按顺序尝试 `http://223.5.5.5/`、`http://1.1.1.1/`、`http://119.29.29.29/`（单次超时 `min(3000 ms, 配置超时)`）。回退端点为纯 IP 字面量，不经过 DNS 解析，因此在代理/VPN 的 fake-IP TUN 模式下也能正常工作。回退响应中，只有 `302` 且 `Location` 的主机和端口匹配配置门户时判定为需要认证（`internet="captive"`、`probe="ok"`）并照常解析跳转参数；其他任意收到的 HTTP 状态码（`200`/`204`/`301`/`403`/`404`/`5xx` 或非门户 `302`）均判定为互联网可用（`internet="up"`、`probe="ok"`）；全部回退无响应时保留主探测的 `timeout`/`failed` 结果。
- `internet` 取值：`up` / `down` / `captive`
  - `up`：探测新鲜且返回直通（主探测 204 或 IP 直连回退收到非门户 HTTP 响应），**或**引擎处于在线（`status=true`）且会话存活（最近心跳 `KEEP` 在 2 倍心跳间隔内成功，或 `STATE` 在 2 倍状态轮询间隔内返回正常）；单次探测超时不会将存活会话误判为无网/离线
  - `captive`：仅当探测新鲜且返回需要认证（302，含 IP 直连回退捕获到的配置门户 302）**且**引擎未处于在线状态时返回
  - `down`：其他情况（包括离线时的探测超时/失败，或 `stale=true`）
- 前端优先用 `network` 判定联网；缺失时回退到 `/api/status/online` 的状态码。当 `status=true` 且 `internet="up"` 但 `probe` 为 `timeout`/`failed` 时，界面显示“在线（探测超时）”/“在线（探测失败）”而非离线；`probe="stale"` 时保持“状态未知”。
- `reachable=false` 时前端显示“认证服务不可达”。
- `force_logout_pending` 表示最近的强制注销已排队、正在执行或在等待重试。`force_logout_ok` 表示门户确认且会话文件已清理。`force_logout_store_delete_failed` 表示门户确认注销后清理本机文件失败。服务接受新请求时重置两个结果字段。

## GET /api/status/online

**返回 HTTP 状态码，不带 JSON**：

| 状态码 | 前端含义 |
| --- | --- |
| 204 | 互联网正常 |
| 302 | 需要认证 |
| 503 | 离线 |

## GET /api/status/sys

```json
{
  "version": "0.1.0",
  "uptime_ms": 123456,
  "log_level": 4,
  "log_dir": "logs",
  "config_file": "ESNetauth.json",
  "program_enabled": true,
  "configured": true,
  "config_corrupt": false,
  "restart_pending": false,
  "account_count": 1,
  "thread_count": 1,
  "portal_live": "175.12.104.1",
  "portal_live_port": 10001,
  "portal_source": "dhcp",
  "force_auth_pending": false,
  "force_auth_flag": false,
  "manual_offline": false
}
```

## GET /api/logs

无查询参数时返回 200 和日志列表。`mtime` 使用 Unix 秒数。

```json
{
  "dir": "logs",
  "current": "netauth.log",
  "files": [
    { "name": "netauth.log", "size": 10240, "mtime": 1700000000, "current": true }
  ]
}
```

## GET /api/logs?file=…

文件名仅接受 `netauth.log` 或 `netauth.log.1`，支持百分号编码。成功返回 200 和 `text/plain; charset=utf-8`，正文为原始日志文本。文件不存在、不可读、超过 8 MiB 或参数无效时返回 404。

## POST /api/forceLogout

声明 JSON 媒体类型并发送 `{}`。`202 {"queued":true}` 表示请求已排队。服务每次循环至多尝试一次，最多尝试三次，失败后分别等待 1 秒和 2 秒。等待门户响应期间仍可读取状态。没有会话可注销，或已有强制注销或配置应用在处理时，返回带原因的 409。

服务优先注销内存中的会话。读取磁盘 `session.json` 时，门户主机、端口和账号必须匹配运行配置。服务根据保存的 MAC 和 IPv4 重新查找唯一的当前网卡，并使用查到的接口索引。超过 24 小时的记录仅可通过手动强制注销重试。无法唯一确认网卡时保留文件并跳过发送。门户确认注销后暂停自动重连。结果见 `/api/status/auth` 和日志。`session.json` 含有门户票据，请勿分享。

## 静态资源

`GET /` 和 `GET /assets/**` 提供界面资源。指定 `--portal` 时优先读取磁盘资源，打开的文件须解析到该目录内。`config.json`、当前配置文件、`session.json`、`netauth.log*` 和 `*.na-tmp-*` 等内部文件不会作为静态资源返回。磁盘资源缺失或禁止读取时查找内嵌副本，无副本时返回 404。

## 错误响应

业务错误的响应类型为 `application/json; charset=utf-8`。解析器拒绝的请求、已知路径上的不支持方法，以及找不到的静态资源可只返回状态码。

| 状态码 | JSON 正文或含义 |
| --- | --- |
| 400 | `{"error":"invalid_request"}`。HTTP 标头或请求行无效时正文为空。 |
| 403 | `{"error":"forbidden"}`，来源或 POST 媒体类型未通过校验。 |
| 404 | `{"error":"not_found"}`，API 路径或日志不可用。 |
| 405 | 已知 API 路径不支持该方法，正文为空。 |
| 409 | `{"error":"conflict"}`，修订号或操作冲突。带具体原因时返回 `{"error":"request_refused","message":"…"}`。 |
| 413 | HTTP 请求体超过上限，正文为空。 |
| 422 | `{"error":"invalid_configuration"}`，配置读入或验证失败。 |
| 431 | HTTP 标头超过上限，正文为空。 |
| 500 | `{"error":"internal_error"}`，保存或生成响应失败。解析阶段的内部错误正文为空。 |
