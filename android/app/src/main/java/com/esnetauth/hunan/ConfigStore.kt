package com.esnetauth.hunan

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.nio.charset.StandardCharsets

data class AppConfig(
    val enabled: Boolean = false,
    val username: String = "",
    val password: String = "",
    val portal: String = DEFAULT_PORTAL,
    val portalPort: Int = DEFAULT_PORTAL_PORT,
    val province: String = DEFAULT_PROVINCE,
    val macPreferLocal: Boolean = DEFAULT_MAC_PREFER_LOCAL,
    val connTimeout: Int = DEFAULT_CONN_TIMEOUT,
    val opTimeout: Int = DEFAULT_OP_TIMEOUT,
    val logLv: Int = DEFAULT_LOG_LV,
    val logDir: String = "",
) {
    override fun toString(): String =
        "AppConfig(enabled=$enabled, username=$username, password=***, portal=$portal, " +
            "portalPort=$portalPort, province=$province, " +
            "macPreferLocal=$macPreferLocal, connTimeout=$connTimeout, opTimeout=$opTimeout, " +
            "logLv=$logLv, logDir=$logDir)"

    companion object {
        const val DEFAULT_PORTAL = "175.12.104.1"
        const val DEFAULT_PORTAL_PORT = 10001
        const val DEFAULT_PROVINCE = "hunan"
        const val DEFAULT_MAC_PREFER_LOCAL = true
        const val DEFAULT_CONN_TIMEOUT = 7
        const val DEFAULT_OP_TIMEOUT = 10
        const val DEFAULT_LOG_LV = 4
        const val DEFAULT_ACCOUNT_ID = "acc-1"
        const val DEFAULT_PROBE_URL = "http://connect.rom.miui.com/generate_204"
    }
}

object ConfigStore {
    private val ioLock = Any()

    fun configFile(context: Context): File = File(context.filesDir, "config.json")

    fun logsDir(context: Context): File = File(context.filesDir, "logs")

    fun logFile(context: Context): File = File(logsDir(context), "netauth.log")

    fun ensureInitialized(context: Context): AppConfig = synchronized(ioLock) {
        val dir = logsDir(context)
        if (!dir.exists()) {
            dir.mkdirs()
        }
        val file = configFile(context)
        if (!file.exists()) {
            val defaults = AppConfig(logDir = dir.absolutePath)
            saveLocked(context, defaults, incrementRevision = false)
            return defaults
        }
        return loadLocked(context)
    }

    fun load(context: Context): AppConfig = synchronized(ioLock) {
        ensureInitialized(context)
    }

    fun isAuthEnabled(context: Context): Boolean = synchronized(ioLock) {
        val file = configFile(context)
        if (!file.exists()) return false
        return loadLocked(context).enabled
    }

    fun isMacPreferLocal(context: Context): Boolean = synchronized(ioLock) {
        val file = configFile(context)
        if (!file.exists()) return AppConfig.DEFAULT_MAC_PREFER_LOCAL
        return loadLocked(context).macPreferLocal
    }

    fun save(context: Context, config: AppConfig): Result<AppConfig> = synchronized(ioLock) {
        runCatching {
            val dir = logsDir(context)
            if (!dir.exists()) {
                dir.mkdirs()
            }
            val normalized = config.copy(
                portal = config.portal.trim().ifEmpty { AppConfig.DEFAULT_PORTAL },
                portalPort = config.portalPort.coerceIn(1, 65535),
                province = config.province.trim().ifEmpty { AppConfig.DEFAULT_PROVINCE },
                logDir = dir.absolutePath,
            )
            saveLocked(context, normalized, incrementRevision = true)
            normalized
        }
    }

    private fun loadLocked(context: Context): AppConfig {
        val defaultLogDir = logsDir(context).absolutePath
        val root = readJsonObjectOrNull(configFile(context))
            ?: return AppConfig(logDir = defaultLogDir)

        val selectedId = root.optStr("selected_account_id")
        val accounts = root.optJSONArray("accounts")
        val accountObj = findSelectedAccount(accounts, selectedId)

        val enabled = when {
            root.has("enabled") && !root.isNull("enabled") -> root.optBoolean("enabled", false)
            accountObj != null -> accountObj.optBoolean("enabled", false)
            else -> false
        }

        val source = accountObj ?: root
        val username = source.optStr("username")
        val password = source.optStr("password")
        val portal = source.optStr("portal").ifEmpty { AppConfig.DEFAULT_PORTAL }
        val portalPort = source.optInt("portal_port", AppConfig.DEFAULT_PORTAL_PORT)
            .coerceIn(1, 65535)
        val province = source.optStr("province").ifEmpty { AppConfig.DEFAULT_PROVINCE }
        val macPreferLocal = if (root.has("mac_prefer_local") && !root.isNull("mac_prefer_local")) {
            root.optBoolean("mac_prefer_local", AppConfig.DEFAULT_MAC_PREFER_LOCAL)
        } else {
            AppConfig.DEFAULT_MAC_PREFER_LOCAL
        }
        val connTimeout = root.optInt("conn_timeout", AppConfig.DEFAULT_CONN_TIMEOUT)
            .coerceIn(1, 120)
        val opTimeout = root.optInt("op_timeout", AppConfig.DEFAULT_OP_TIMEOUT)
            .coerceIn(1, 300)
        val logLv = root.optInt("log_lv", AppConfig.DEFAULT_LOG_LV).coerceIn(0, 5)
        val logDir = root.optStr("log_dir").ifEmpty { defaultLogDir }

        return AppConfig(
            enabled = enabled,
            username = username,
            password = password,
            portal = portal,
            portalPort = portalPort,
            province = province,
            macPreferLocal = macPreferLocal,
            connTimeout = connTimeout,
            opTimeout = opTimeout,
            logLv = logLv,
            logDir = logDir,
        )
    }

    private fun saveLocked(context: Context, config: AppConfig, incrementRevision: Boolean) {
        val file = configFile(context)
        val existing = readJsonObjectOrNull(file)
        val root = existing ?: JSONObject()

        val prevRevision = existing?.optInt("revision", 0) ?: 0
        val nextRevision = if (incrementRevision && prevRevision < Int.MAX_VALUE) {
            prevRevision + 1
        } else {
            prevRevision.coerceAtLeast(0)
        }

        val selectedId = root.optStr("selected_account_id")
            .ifEmpty { AppConfig.DEFAULT_ACCOUNT_ID }

        val existingAccounts = root.optJSONArray("accounts")
        val accounts = JSONArray()
        var updatedSelected = false
        if (existingAccounts != null) {
            for (i in 0 until existingAccounts.length()) {
                val item = existingAccounts.optJSONObject(i) ?: continue
                item.remove("channel")
                val itemId = item.optStr("id").ifEmpty { item.optStr("_id") }
                if (!updatedSelected && (itemId == selectedId || (itemId.isEmpty() && i == 0))) {
                    updateAccountJson(item, selectedId, config)
                    updatedSelected = true
                }
                accounts.put(item)
            }
        }
        if (!updatedSelected) {
            val acc = JSONObject()
            updateAccountJson(acc, selectedId, config)
            accounts.put(acc)
        }

        root.put("revision", nextRevision)
        root.put("selected_account_id", selectedId)
        if (!root.has("client_id") || root.isNull("client_id")) {
            root.put("client_id", "")
        }
        root.put("enabled", config.enabled)
        root.put("mac_prefer_local", config.macPreferLocal)
        if (!root.has("web_external_acc") || root.isNull("web_external_acc")) {
            root.put("web_external_acc", false)
        }
        root.put("log_lv", config.logLv.coerceIn(0, 5))
        root.put("log_dir", config.logDir.ifEmpty { logsDir(context).absolutePath })
        root.put("conn_timeout", config.connTimeout.coerceIn(1, 120))
        root.put("op_timeout", config.opTimeout.coerceIn(1, 300))
        root.put("accounts", accounts)

        // Remove legacy flat account keys so accounts[] + selected_account_id stays authoritative.
        root.remove("username")
        root.remove("password")
        root.remove("password_set")
        root.remove("portal")
        root.remove("portal_port")
        root.remove("province")
        root.remove("channel")
        root.remove("mscgip")

        val payload = (root.toString(2) + "\n").toByteArray(StandardCharsets.UTF_8)
        writeAtomic(file, payload)
    }

    private fun updateAccountJson(acc: JSONObject, accountId: String, config: AppConfig) {
        acc.put("id", accountId)
        acc.put("username", config.username)
        acc.remove("channel")
        acc.put("province", config.province.ifEmpty { AppConfig.DEFAULT_PROVINCE })
        acc.put("portal", config.portal.ifEmpty { AppConfig.DEFAULT_PORTAL })
        acc.put("portal_port", config.portalPort.coerceIn(1, 65535))
        if (!acc.has("mscgip") || acc.isNull("mscgip")) {
            acc.put("mscgip", "")
        }
        acc.put("password", config.password)
        acc.put("password_set", config.password.isNotEmpty())
    }

    private fun findSelectedAccount(accounts: JSONArray?, selectedId: String): JSONObject? {
        if (accounts == null || accounts.length() == 0) return null
        if (selectedId.isNotEmpty()) {
            for (i in 0 until accounts.length()) {
                val item = accounts.optJSONObject(i) ?: continue
                val id = item.optStr("id").ifEmpty { item.optStr("_id") }
                if (id == selectedId) return item
            }
        }
        return accounts.optJSONObject(0)
    }

    private fun readJsonObjectOrNull(file: File): JSONObject? {
        if (!file.exists() || !file.isFile) return null
        return try {
            val text = file.readText(StandardCharsets.UTF_8)
            if (text.isBlank()) null else JSONObject(text)
        } catch (_: Exception) {
            null
        }
    }

    private fun writeAtomic(target: File, bytes: ByteArray) {
        val parent = target.parentFile ?: throw IllegalStateException("Missing parent directory")
        if (!parent.exists()) {
            parent.mkdirs()
        }
        val tmp = File(parent, "${target.name}.tmp.${System.nanoTime()}")
        try {
            FileOutputStream(tmp).use { out ->
                out.write(bytes)
                out.fd.sync()
            }
            if (!tmp.renameTo(target)) {
                FileOutputStream(target).use { out ->
                    out.write(bytes)
                    out.fd.sync()
                }
                tmp.delete()
            }
        } catch (e: Exception) {
            tmp.delete()
            throw e
        }
    }

    fun readLogFileTail(context: Context, maxLines: Int = 200): String {
        val file = logFile(context)
        if (!file.exists() || !file.isFile) return ""
        return try {
            val lines = file.readLines(StandardCharsets.UTF_8)
            val from = (lines.size - maxLines).coerceAtLeast(0)
            lines.subList(from, lines.size).joinToString("\n")
        } catch (_: Exception) {
            ""
        }
    }

    private fun JSONObject.optStr(key: String): String =
        if (isNull(key)) "" else optString(key, "")
}
