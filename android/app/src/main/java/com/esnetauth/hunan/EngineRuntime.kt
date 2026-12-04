package com.esnetauth.hunan

import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

object EngineRuntime {
    const val ROOT_MISSING_HINT =
        "未取得本机 MAC，将使用门户返回的 MAC（无需 root）；授予 root 可选择使用本机 MAC"

    private val opSeq = AtomicLong(0L)
    private val rootHintNotified = AtomicBoolean(false)

    @Volatile
    var isServiceRunning: Boolean = false

    @Volatile
    var latestStatusJson: String = ""

    @Volatile
    var latestStatus: StatusSnapshot = StatusSnapshot.EMPTY

    @Volatile
    var latestLogTail: String = ""

    @Volatile
    var activeOpId: Long = 0L

    @Volatile
    var activeOpLabel: String? = null

    @Volatile
    var nativeError: String? = if (NativeClient.isLoaded()) {
        null
    } else {
        "未加载原生库 libnetauth.so：${NativeClient.getLoadError() ?: "文件缺失或架构不匹配"}"
    }

    @Volatile
    var lastEventMessage: String? = null

    @Volatile
    var lastEventSeq: Long = 0L

    @Volatile
    var rootMissingHint: String? = null

    @Volatile
    private var serviceRef: ESNetauthService? = null

    val isOperationInFlight: Boolean
        get() = activeOpId != 0L

    fun attachService(service: ESNetauthService) {
        serviceRef = service
        isServiceRunning = true
    }

    fun detachService(service: ESNetauthService) {
        if (serviceRef === service) {
            serviceRef = null
            isServiceRunning = false
            clearOperation()
        }
    }

    fun beginOperation(label: String): Long {
        val id = opSeq.incrementAndGet()
        activeOpId = id
        activeOpLabel = label
        return id
    }

    fun endOperation(opId: Long) {
        if (opId == 0L || activeOpId == opId) {
            activeOpId = 0L
            activeOpLabel = null
        }
    }

    fun clearOperation() {
        activeOpId = 0L
        activeOpLabel = null
    }

    fun updateStatusJson(json: String?) {
        val text = json.orEmpty()
        latestStatusJson = text
        latestStatus = StatusSnapshot.fromJson(text)
    }

    fun updateLogTail(logs: String?) {
        latestLogTail = logs.orEmpty()
    }

    fun recordEvent(message: String) {
        lastEventMessage = message
        lastEventSeq = opSeq.incrementAndGet()
    }

    fun notifyRootMissingOnce() {
        if (rootHintNotified.compareAndSet(false, true)) {
            rootMissingHint = ROOT_MISSING_HINT
        }
    }

    fun clearRootMissingHint() {
        rootMissingHint = null
    }

    fun hasTerminalTypeConflict(
        serviceRunning: Boolean = isServiceRunning,
        status: StatusSnapshot = latestStatus,
        logTail: String = latestLogTail,
    ): Boolean {
        if (status.authenticated || status.state == "online" || status.state == "stopped") {
            return false
        }
        if (StatusSnapshot.isTerminalTypeConflict(status.message)) {
            return true
        }
        if (!serviceRunning || StatusSnapshot.isNonConflictAuthOutcome(status.message)) {
            return false
        }
        if (logTail.isBlank()) return false
        val lines = logTail.lineSequence().toList()
        for (i in lines.lastIndex downTo 0) {
            val line = lines[i]
            if (StatusSnapshot.isTerminalTypeConflict(line)) return true
            if (StatusSnapshot.isNonConflictAuthOutcome(line)) return false
        }
        return false
    }

    fun requestStatusRefresh() {
        serviceRef?.requestStatusRefresh()
    }

    fun requestLogRefresh(lines: Int = 200) {
        serviceRef?.requestLogRefresh(lines)
    }
}
