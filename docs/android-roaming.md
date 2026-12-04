# 安卓端漫游与 Wi-Fi 状态日志

安卓端内置 `RoamMonitor`，把 Wi-Fi 状态、换 AP、IP 变化和认证事件写入应用私有日志，用于分析密集 AP 部署下漫游导致的掉线。

## 文件位置

- `files/logs/wifi-events.log`：漫游与网络事件（1 MiB 轮转为 `wifi-events.log.1`）
- `files/logs/netauth.log`：原有的认证文本日志

取日志的两种方式：

```powershell
# adb 直接取
adb exec-out run-as com.esnetauth.hunan cat files/logs/wifi-events.log > wifi-events.log
```

或使用界面「导出漫游日志」按钮通过系统分享面板导出。

## 行格式

```
yyyy-MM-dd HH:mm:ss.SSS | EVENT | detail
```

| 事件 | 含义 |
| --- | --- |
| `WIFI_STATE` | Wi-Fi 开关或连接状态变化 |
| `SUPPLICANT` | 关联/四次握手等 supplicant 状态 |
| `NET_AVAILABLE` / `NET_LOST` | 网络出现/消失 |
| `LINKPROPS` | IPv4、掩码、网关、接口变化 |
| `CAPS` | INTERNET/VALIDATED/CAPTIVE 能力变化 |
| `BSSID_CHANGE` | 换 AP（含前后 BSSID、SSID、频段、RSSI） |
| `IP_CHANGE` | IPv4/网关变化 |
| `RSSI` | 信号变化（换 AP 或变化 ≥10 dBm 时才记录） |
| `POLL_ANOMALY` | 轮询发现异常（如权限不足导致 BSSID 被隐去） |
| `AUTH` | 连接请求、探测结果、取票/认证成功或失败（含 Error-Code） |

`02:00:00:00:00:00` 这类占位 BSSID 不会产生 `BSSID_CHANGE` 事件。

## 分析

```powershell
python tools\roam_report.py wifi-events.log
```

输出内容包括：事件计数、换 AP 次数、IP 变化次数、断链次数与时长、最近若干次换 AP/断链明细，以及认证事件。

## 用途

- 量化漫游频率（每小时换 AP 次数）
- 判断换 AP 是否伴随 IP 变化
- 对照认证事件，确认掉线是会话失效、重新认证失败，还是 Wi-Fi 本身断开