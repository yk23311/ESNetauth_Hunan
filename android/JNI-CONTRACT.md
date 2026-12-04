# Android JNI 契约（C 层 ↔ Kotlin 层）

两端必须严格按本文件实现，互不改动对方文件。

## 包与类

- 包名：`com.esnetauth.hunan`
- Java 类：`com.esnetauth.hunan.NativeClient`（Kotlin 与 JNI 注册名一致）
- 动态库：`libnetauth.so`（`System.loadLibrary("netauth")`）

## 原生方法（全部 static）

```java
public final class NativeClient {
    static { System.loadLibrary("netauth"); }

    /** 创建引擎；configPath、logDir 必须是绝对路径。失败返回 0。 */
    public static native long create(String configPath, String logDir, String probeUrl);
    public static native void destroy(long handle);

    public static native void connect(long handle);      // NA_COMMAND_CONNECT
    public static native void disconnect(long handle);   // NA_COMMAND_DISCONNECT（注销）
    public static native void reauth(long handle);       // NA_COMMAND_REAUTH（强制重认证）

    /** 推进引擎一次；由后台线程约每 1000 ms 调用。可能阻塞到网络超时（最长 op_timeout）。 */
    public static native void tick(long handle);

    /** 状态快照 JSON，见下。 */
    public static native String statusJson(long handle);

    /** 最近 N 行日志（UTF-8，换行分隔）。 */
    public static native String logTail(long handle, int lines);

    /** 强制注销残留会话；返回结果 JSON：{"ok":true|false,"cleaned":true|false,"message":"..."} */
    public static native String forceLogout(long handle);
}
```

## statusJson 字段

```json
{
  "state": "idle|probing|online|retry|manual|stopped",
  "authenticated": true,
  "internet": "up|captive|down|unknown",
  "probe": "ok|timeout|failed|stale",
  "linkIp": "100.67.x.x",
  "linkName": "wlan0",
  "server": "175.12.104.1:10001",
  "sessionSeconds": 1234,
  "message": "中文状态说明",
  "logoutPending": false,
  "forceLogoutPending": false
}
```

字段缺失时 Kotlin 侧按空字符串/false 处理。数值字段用 JSON number。

## 配置与日志

- 配置文件：`<filesDir>/config.json`，格式与 Windows 端一致（`enabled`、`portal`、`portal_port`、`province`、`accounts[]`、`conn_timeout`、`op_timeout`、`log_dir`、`log_lv`）。`web_port` 可省略。
- 日志目录：`<filesDir>/logs`，文件名 `netauth.log`。
- Kotlin 负责在首次启动时写出默认配置（门户 `175.12.104.1:10001`，province `hunan`，`enabled=false`）。

## 线程与生命周期

- `create/destroy/connect/disconnect/reauth/statusJson/logTail/forceLogout` 都是快速返回（`forceLogout` 最长约 2 次门户超时）。
- `tick` 是唯一可能长时间阻塞的调用：由 Service 中的单线程 HandlerThread 每秒调用，不能放在主线程。
- 同一 handle 的所有调用串行（Service 的 HandlerThread + 主线程只读 status 时加锁）。
- 进程退出前必须 `destroy`；Service 停止时先 `disconnect`（用户点断开）再 `destroy`。

## Android 平台层要求（C 侧）

- `na_pf_tcp_connect_from`：`socket()` + `setsockopt(IPPROTO_IP, IP_UNICAST_IF, htonl(ifindex))` + 绑定源 IPv4 + 非阻塞 connect（超时控制）。
- `na_pf_udp_send`：同样设置 `IP_UNICAST_IF`，绑定源地址。
- 网卡选择：优先 `wlan0`（或默认路由所在接口）；通过 `getifaddrs()` 取 IPv4/MAC，解析 `/proc/net/route` 取默认网关；找不到就失败并报错，不静默。
- 时间：`clock_gettime(CLOCK_MONOTONIC)` 与 `gettimeofday`。
- 文件：`open/read/write/rename/unlink/stat`，原子替换用 `rename` 到同目录临时名再 `rename`。
- 不使用任何第三方库；只链接 `log`、`android`（如需）与 C 运行库。

## 构建布局（文件所有权）

| 路径 | 负责人 |
| --- | --- |
| `android/app/src/main/cpp/**`（CMakeLists.txt、*.c、*.h） | Codex（C/NDK） |
| `android/settings.gradle.kts`、`android/build.gradle.kts`、`android/gradle.properties`、`android/gradle/**`、`android/app/build.gradle.kts`、`android/app/src/main/AndroidManifest.xml`、`android/app/src/main/java/**`、`android/app/src/main/res/**` | Gemini（Kotlin/App） |
| 集成、真机测试 | 主代理 |

Gradle 关键参数：`compileSdk=36`、`minSdk=26`、`targetSdk=36`、`ndkVersion="28.2.13676358"`、`abiFilters += "arm64-v8a"`、`externalNativeBuild.cmake.path = "src/main/cpp/CMakeLists.txt"`。
