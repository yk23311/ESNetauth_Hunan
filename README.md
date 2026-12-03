# ESNetauth_Hunan

湖南电信校园网 Windows 客户端。控制台 `ESNetauth_Hunan.exe` 和本机 Web 服务 `ESNetauth_Hunan_web.exe` 共用 C11 会话引擎，支持门户探测、取票、RN 注册、认证、心跳和注销。

## 目录结构

| 目录 | 内容 |
| --- | --- |
| `build/` | **产品构建**，默认不含测试：只有两个 exe 与静态库 |
| `build-tests/` | **测试构建**：全部 `test_*.exe` 都在这里，不污染产品目录 |
| `dist/` | 本机运行目录：两个 exe + `README.md`（含本机 `config.json`，不要直接分发） |
| `src/core/` | 纯可移植核心（协议、加密、配置、会话） |
| `src/port/win32/` | 平台适配层 |
| `src/apps/` | 应用壳（`console` / `websrv`） |
| `portal/` | 前端源码（已编译进 exe，仅备查与调试） |
| `tests/` | 离线用例与合成加密向量 |

## 构建（Windows）

需要 CMake 3.20+、MinGW-w64 GCC 14.2 和 Ninja。将这些工具加入当前 PowerShell 的 `PATH` 后，在检出的项目根目录运行以下命令。

**产品构建**（默认，不含测试）：

```powershell
$build = '.\build'
$gcc = (Get-Command gcc.exe).Source
$ninja = (Get-Command ninja.exe).Source

cmake -S . -B $build -G Ninja "-DCMAKE_C_COMPILER=$gcc" "-DCMAKE_MAKE_PROGRAM=$ninja" -DCMAKE_BUILD_TYPE=Release
cmake --build $build
cmake --install $build --prefix .\dist
```

**测试构建**（独立目录）：

```powershell
cmake -S . -B .\build-tests -G Ninja "-DCMAKE_C_COMPILER=$gcc" "-DCMAKE_MAKE_PROGRAM=$ninja" -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build .\build-tests
ctest --test-dir .\build-tests --output-on-failure --timeout 30
```

MinGW-w64 GCC x64 的测试构建包含 132 项测试。Release 构建启用 C11、`-Wall -Wextra -Werror`，所有 exe 静态链接（不依赖 MinGW 运行时 DLL）。

可在 PowerShell 中运行 `tools/gen_vectors.ps1`，用 .NET AES 从 XML 重新生成测试密文。

## 安全边界

- **门户只信配置**：探测返回的 302 跳转只有在主机与端口等于 `portal`/`portal_port` 时才被采用；其他地址一律忽略并回退到配置的门户，账号密码不会跟随重定向。
- **网页接口只服务本机**。API 和静态资源要求回环 `Host`，有 `Origin` 时要求其主机和端口与请求一致。POST 要求 `application/json`。`web_external_acc` 仅在监听非回环地址时放宽校验。当前版本只监听回环，开启此项也只能从本机访问。
- **认证停用时拒绝认证命令**：`POST /api/connect`、`/api/restartAuth` 返回 409 并说明原因。
- 门户与探测请求强制绑定物理网卡（IP_UNICAST_IF + 源地址）；绑定失败即失败，不回退代理
- **残留会话文件含有门户票据**。两个客户端都会在发出 AUTH 前把票据和门户地址保存到配置文件同目录的 `session.json`。AUTH 返回后记录会更新为已校验的注销地址。心跳、状态查询与注销地址必须和认证门户的主机、端口一致。客户端尽力将会话文件的访问权限限制为当前 Windows 用户。请勿分享或提交会话文件。
- 配置文件里的密码是明文保存，请限制目录权限；不要把 `config.json` 或日志提交到仓库。测试全部离线，使用本地文件、内存传输、假时钟和 Windows 回环地址 `127.0.0.1`、`::1`；系统无 IPv6 回环时相关用例会记录原因并跳过。

实际绕过 TUN 的路由行为须在连接校园网并开启代理/VPN TUN 的 Windows 主机上验证。

## Web 服务

双击 `ESNetauth_Hunan_web.exe` 或在项目根目录运行以下命令。示例中的 `$build` 默认为 `.\build`，也可设为 `.\dist` 运行已安装的程序。默认端口为 `8888`，可在浏览器打开 [http://127.0.0.1:8888/](http://127.0.0.1:8888/) 或 [http://localhost:8888/](http://localhost:8888/)。

```powershell
& "$build/ESNetauth_Hunan_web.exe"
```

前端资源编译进 exe，可从任意工作目录打开页面。默认读取当前目录的 `config.json`，首次启动时可创建空配置。已有配置可以作为位置参数传入。用 `--portal` 指定磁盘覆盖目录时，服务优先读取对应的磁盘文件，缺失的文件回退到内嵌副本。指定的目录不存在时，终端会提示并使用内嵌资源。

```powershell
& "$build/ESNetauth_Hunan_web.exe" '.\config.json' --portal '.\portal'
```

服务在同一端口监听 `127.0.0.1` 和 `::1`。IPv6 监听失败时会打印警告，仍可用 `127.0.0.1` 访问。启动时会显示资源来源和两个浏览器地址，并在一秒内自检 `GET /` 是否返回 `200`。监听失败时终端会打印 Winsock 错误码和说明，可修改配置文件中的 `web_port` 后重启。运行中应用新端口后，用终端打印的新地址重新打开界面。

进入设置页，填写账号和密码，启用认证后点击“保存并应用”。网页状态和日志每 3 秒刷新，日志页默认打开当前日志。启用了认证但缺少账号或密码时，网页显示等待配置，终端和日志提示一次，补齐后保存并应用即可开始连接。按 Ctrl+C 时终端显示“正在注销...”，尝试注销后退出。

## 控制台

不带参数运行等同于 `run .\config.json`，双击可执行文件即可启动。当前目录没有 `config.json` 时会生成一份模板，提示填写账号和密码并把 `enabled` 改成 `true`；配置文件存在但认证停用时，启动信息会说明这一点。

```powershell
& "$build/ESNetauth_Hunan.exe" --help
& "$build/ESNetauth_Hunan.exe" --check-config '.\config.json'
```

控制台读取的配置文件必须存在。最小配置是 `{}`，会采用下表默认值。`accounts` 中由 `selected_account_id` 选定的账号交给会话引擎，旧版顶层账号字段可直接读取并投影为一个账号。首次检查时，缺失或为空的 `client_id` 会生成 UUIDv4 并原子写回，保留文件里其他字段。检查成功返回 `0`，配置错误返回 `1`，命令参数错误返回 `2`。

| 字段 | 默认值 |
| --- | --- |
| `enabled` | `false` |
| `username`、`password`、`mscgip` | 空字符串 |
| `channel`、`province` | `windows`、`hunan` |
| `portal`、`portal_port` | `175.12.104.1`、`10001` |
| `client_id` | 首次加载时生成 |
| `log_lv`、`log_dir` | `4`、`./` |
| `web_port`、`web_external_acc` | `8888`、`false` |
| `conn_timeout`、`op_timeout` | `7`、`10` 秒 |

### 探测与认证

```powershell
& "$build/ESNetauth_Hunan.exe" once
& "$build/ESNetauth_Hunan.exe" run '.\config.json'
```

`once` 默认向 `http://connect.rom.miui.com/generate_204` 发出一次 HTTP GET，打印直通、需要认证、连接失败或超时。204 和 302 返回 `0`，失败和超时返回 `1`。它可以带配置路径作为门户回退配置。

`run` 默认读取当前目录的 `config.json`。填写 `username` 和 `password`，将 `enabled` 设为 `true` 即可在启动时联网。运行时按 `C` 连接、`D` 断开、`R` 重新认证，按 `Q` 或 Ctrl+C 注销并停止。退出时注销未确认返回 `1`。

两个程序都实时输出配置、探测、认证、心跳故障、自动恢复和注销事件，每 60 秒汇报认证、联网、会话时长和下次心跳倒计时。没有认证会话时，时长和倒计时显示为“—”。日志追加到 `log_dir` 下的 `netauth.log`，按 `log_lv` 过滤。

`once` 和 `run` 均可用 `--probe-url <http-url>` 指定探测入口。离线验证可直接运行 CTest，它会创建所需的回环服务器并执行控制台探测。

## 故障排查

- **开启代理/VPN TUN（fake-IP 模式）时的 IP 直连探测回退**：开启 fake-IP TUN 后，系统解析器可能对默认探测域名 `http://connect.rom.miui.com/generate_204` 返回 `198.18.0.0/15` 假地址，导致绑定物理网卡的主探测超时或失败。此时客户端会自动按顺序回退到内置 IP 字面量探测列表：`http://223.5.5.5/`（AliDNS）、`http://1.1.1.1/`（Cloudflare）、`http://119.29.29.29/`（DNSPod），沿用相同的物理网卡绑定，单次超时不超过 3 秒。由于直接使用 IP 字面量，完全绕过 DNS 解析，在 fake-IP TUN 环境下仍可正常工作。回退请求若收到 `302` 且 `Location` 主机与端口匹配配置的门户地址，仍会判定为需要认证并解析跳转参数；收到其他任意 HTTP 状态码（如 `200`/`204`/`301`/`403`/`404`/`5xx` 或非门户 `302`）均判定为互联网可用；全部回退均无响应时保留主探测结果（超时/失败）。每个会话周期首次通过 IP 直连探测成功时记录一次 `INFO` 日志（`域名探测超时，改用 IP 直连探测（<host>）`），全部失败触发连续超时告警时追加`（已尝试 IP 直连）`。
- **单次探测超时不等于断网**：客户端已认证在线且心跳/状态检查正常时，单次外网探测超时不会判定为无网或离线。引擎会先在 2 秒后快速重试探测，连续 3 次超时才输出 `WARN` 日志（`探测连续 3 次超时（已绑定网卡 …），稍后继续重试`；若已尝试 IP 直连回退则追加`（已尝试 IP 直连）`）；网页在此期间通过 `probe` 字段显示“在线（探测超时）”（连接失败时显示“在线（探测失败）”），探测结果过期时保持“状态未知”。
- **代理/VPN 提示仅适用于绑定失败**：日志中的“若开启了代理/VPN，请关闭或改为直连”只针对已绑定物理网卡后的连接/解析失败，纯探测超时不会输出代理/VPN 提示。

如果网页显示未认证但仍能上网，门户可能保留了上次的会话。Web 服务启动时最多尝试注销三次，重试间隔依次为 1 秒和 2 秒。

启动时只使用最近 24 小时内、与当前门户和账号匹配的记录。保存的 MAC 和 IPv4 必须匹配唯一的当前网卡。跳过或清理失败时保留 `session.json`，可在仪表盘点击“强制注销”排队重试。手动请求也会校验门户、账号和网卡。门户确认注销后会清理文件，删除失败时网页和日志会单独提示。

[P1 实现与验收报告](docs/03-P1实现说明.md) · [P2 实现与验收报告](docs/07-P2实现说明.md) · [P3 实现与验收报告](docs/08-P3实现说明.md)
