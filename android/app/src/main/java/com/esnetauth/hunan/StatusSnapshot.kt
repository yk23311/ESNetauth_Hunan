package com.esnetauth.hunan

import org.json.JSONObject

data class StatusSnapshot(
    val state: String = "",
    val authenticated: Boolean = false,
    val internet: String = "",
    val probe: String = "",
    val linkIp: String = "",
    val linkName: String = "",
    val server: String = "",
    val sessionSeconds: Long = 0L,
    val message: String = "",
    val logoutPending: Boolean = false,
    val forceLogoutPending: Boolean = false,
) {
    fun authDisplayText(serviceRunning: Boolean): String {
        if (!serviceRunning && state.isEmpty()) return "服务未运行"
        if (forceLogoutPending) return "正在强制注销"
        if (logoutPending) {
            return if (authenticated) "正在注销" else "存在残留会话（可点击强制注销）"
        }
        return when (state) {
            "online" -> if (authenticated) "已认证（在线）" else "在线"
            "probing" -> "正在探测/认证"
            "retry" -> "等待重试"
            "manual" -> "手动待机"
            "idle" -> if (authenticated) "已认证" else "空闲（未认证）"
            "stopped" -> "已停止"
            else -> if (authenticated) "已认证" else "未认证"
        }
    }

    fun internetDisplayText(): String {
        return when (internet) {
            "up" -> when (probe) {
                "timeout" -> "在线（探测超时）"
                "failed" -> "在线（探测失败）"
                "stale" -> "在线（待探测）"
                else -> "已联网"
            }
            "captive" -> "需要校园网认证"
            "down" -> "无网络连接"
            "unknown" -> "状态未知"
            else -> "—"
        }
    }

    fun sessionDurationText(): String {
        if (!authenticated || sessionSeconds < 0L) return "—"
        val total = sessionSeconds
        val hours = total / 3600L
        val minutes = (total % 3600L) / 60L
        val seconds = total % 60L
        return if (hours > 0L) {
            String.format("%02d:%02d:%02d", hours, minutes, seconds)
        } else {
            String.format("%02d:%02d", minutes, seconds)
        }
    }

    fun linkIpDisplayText(): String {
        return when {
            linkIp.isNotEmpty() && linkName.isNotEmpty() -> "$linkIp ($linkName)"
            linkIp.isNotEmpty() -> linkIp
            linkName.isNotEmpty() -> "— ($linkName)"
            else -> "—"
        }
    }

    fun serverDisplayText(fallbackPortal: String, fallbackPort: Int): String {
        if (server.isNotEmpty()) return server
        return if (fallbackPortal.isNotEmpty()) "$fallbackPortal:$fallbackPort" else "—"
    }

    fun notificationText(serviceRunning: Boolean): String {
        val base = "${authDisplayText(serviceRunning)} · ${internetDisplayText()}"
        return if (message.isNotEmpty()) "$base — $message" else base
    }

    companion object {
        val EMPTY = StatusSnapshot()

        private val ERROR_CODE_105_REGEX =
            Regex("""Error-Code\s*[:=]?\s*105\b""", RegexOption.IGNORE_CASE)

        fun isTerminalTypeConflict(text: String?): Boolean {
            if (text.isNullOrBlank()) return false
            return text.contains("认证失败") && ERROR_CODE_105_REGEX.containsMatchIn(text)
        }

        internal fun isNonConflictAuthOutcome(text: String?): Boolean {
            if (text.isNullOrBlank()) return false
            if (isTerminalTypeConflict(text)) return false
            return text.contains("认证失败") ||
                text.contains("认证成功") ||
                text.contains("自动恢复成功") ||
                text.contains("配置已应用") ||
                text.contains("强制注销完成") ||
                text.contains("已注销") ||
                text.contains("注销成功")
        }

        fun fromJson(json: String?): StatusSnapshot {
            if (json.isNullOrBlank()) return EMPTY
            return try {
                val obj = JSONObject(json)
                StatusSnapshot(
                    state = obj.optStr("state"),
                    authenticated = obj.optBoolean("authenticated", false),
                    internet = obj.optStr("internet"),
                    probe = obj.optStr("probe"),
                    linkIp = obj.optStr("linkIp"),
                    linkName = obj.optStr("linkName"),
                    server = obj.optStr("server"),
                    sessionSeconds = obj.optLong("sessionSeconds", 0L),
                    message = obj.optStr("message"),
                    logoutPending = obj.optBoolean("logoutPending", false),
                    forceLogoutPending = obj.optBoolean("forceLogoutPending", false),
                )
            } catch (_: Exception) {
                EMPTY
            }
        }

        private fun JSONObject.optStr(key: String): String =
            if (isNull(key)) "" else optString(key, "")
    }
}

data class ForceLogoutResult(
    val ok: Boolean,
    val cleaned: Boolean,
    val message: String,
) {
    companion object {
        fun fromJson(json: String?): ForceLogoutResult {
            if (json.isNullOrBlank()) {
                return ForceLogoutResult(ok = false, cleaned = false, message = "强制注销无响应")
            }
            return try {
                val obj = JSONObject(json)
                ForceLogoutResult(
                    ok = obj.optBoolean("ok", false),
                    cleaned = obj.optBoolean("cleaned", false),
                    message = if (obj.isNull("message")) "" else obj.optString("message", ""),
                )
            } catch (e: Exception) {
                ForceLogoutResult(
                    ok = false,
                    cleaned = false,
                    message = "解析强制注销结果失败: ${e.message ?: json}",
                )
            }
        }
    }
}
