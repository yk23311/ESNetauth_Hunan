package com.esnetauth.hunan

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.PowerManager
import android.os.SystemClock
import android.util.Log
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean

class ESNetauthService : Service() {

    private var workerThread: HandlerThread? = null
    private var workerHandler: Handler? = null
    private var wakeLock: PowerManager.WakeLock? = null
    private var engineHandle: Long = 0L
    private var tickScheduled: Boolean = false
    private var linkRefreshScheduled: Boolean = false
    @Volatile
    private var stopping: Boolean = false
    private var lastNotificationText: String = ""
    private var networkCallbackRegistered: Boolean = false
    private var lastPushedLinkInfo: PushedLinkInfo? = null
    private var lastLinkRefreshElapsedMs: Long = 0L
    private var lastCommandAction: String? = null
    private var pendingRetryAction: String? = null
    private var linkErrorRetryConsumed: Boolean = false
    private var lastObservedEngineHandle: Long = 0L
    private var lastObservedEngineLogs: List<String> = emptyList()
    private var lastObservedStatus: StatusSnapshot? = null

    private val statusRefreshQueued = AtomicBoolean(false)
    private val logRefreshQueued = AtomicBoolean(false)

    private data class PushedLinkInfo(
        val ipv4: String,
        val gateway: String,
        val mac: String,
        val ifindex: Int,
        val ifname: String,
    )

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            if (stopping) return
            refreshLinkInfoOnWorker(
                network = network,
                linkProperties = null,
                networkCapabilities = null,
                force = false,
                reason = "network-available",
            )
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            if (stopping) return
            refreshLinkInfoOnWorker(
                network = network,
                linkProperties = linkProperties,
                networkCapabilities = null,
                force = false,
                reason = "link-properties-changed",
            )
        }

        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
            if (stopping) return
            refreshLinkInfoOnWorker(
                network = network,
                linkProperties = null,
                networkCapabilities = networkCapabilities,
                force = false,
                reason = "capabilities-changed",
            )
        }

        override fun onLost(network: Network) {
            if (stopping) return
            refreshLinkInfoOnWorker(
                excludedNetwork = network,
                force = false,
                reason = "network-lost",
            )
        }
    }

    private val linkRefreshRunnable = object : Runnable {
        override fun run() {
            if (stopping) {
                linkRefreshScheduled = false
                return
            }
            refreshLinkInfoOnWorker(reason = "timer")
            val handler = workerHandler
            if (!stopping && handler != null) {
                handler.postDelayed(this, LINK_REFRESH_INTERVAL_MS)
            } else {
                linkRefreshScheduled = false
            }
        }
    }

    private val linkErrorRetryRunnable = Runnable {
        val retryAction = pendingRetryAction
        pendingRetryAction = null
        if (stopping || retryAction == null || engineHandle == 0L) return@Runnable
        if (retryAction == ACTION_CONNECT && EngineRuntime.latestStatus.authenticated) {
            Log.i(LinkInfoProvider.LOG_TAG, "Skipping scheduled $retryAction retry: already authenticated")
            return@Runnable
        }
        Log.i(LinkInfoProvider.LOG_TAG, "Retrying $retryAction after forced link info refresh")
        when (retryAction) {
            ACTION_CONNECT -> executeConnectOnWorker(isRetry = true)
            ACTION_REAUTH -> executeReauthOnWorker(isRetry = true)
            ACTION_FORCE_LOGOUT -> executeForceLogoutOnWorker(isRetry = true)
        }
    }

    private val tickRunnable = object : Runnable {
        override fun run() {
            if (stopping) {
                tickScheduled = false
                return
            }
            val handle = engineHandle
            if (handle != 0L) {
                safeNativeCall("tick") {
                    NativeClient.tick(handle)
                }
                refreshStatusOnWorker()
            }
            val handler = workerHandler
            if (!stopping && handler != null) {
                handler.postDelayed(this, TICK_INTERVAL_MS)
            } else {
                tickScheduled = false
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        EngineRuntime.attachService(this)
        RoamMonitor.start(this)
        ensureNotificationChannel()
        enterForeground("正在启动认证服务...")

        val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager
        if (pm != null) {
            wakeLock = pm.newWakeLock(
                PowerManager.PARTIAL_WAKE_LOCK,
                "$packageName:ESNetauthEngine"
            ).apply {
                setReferenceCounted(false)
                try {
                    acquire()
                } catch (e: SecurityException) {
                    Log.w(TAG, "Unable to acquire wake lock", e)
                }
            }
        }

        val thread = HandlerThread("esnetauth-engine")
        thread.start()
        workerThread = thread
        val handler = Handler(thread.looper)
        workerHandler = handler
        registerNetworkCallback()
        handler.post {
            if (!stopping) {
                ensureLinkRefreshLoopRunningOnWorker()
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action ?: ACTION_START
        val opId = intent?.getLongExtra(EXTRA_OP_ID, 0L) ?: 0L

        if (stopping) {
            EngineRuntime.endOperation(opId)
            return START_NOT_STICKY
        }

        if (action != ACTION_STOP) {
            RoamMonitor.start(this)
        }

        if (!NativeClient.isLoaded()) {
            val err = "无法加载 libnetauth.so：${NativeClient.getLoadError() ?: "动态库缺失"}"
            EngineRuntime.nativeError = err
            EngineRuntime.recordEvent(err)
            EngineRuntime.endOperation(opId)
            enterForeground(err)
            stopSelf(startId)
            return START_NOT_STICKY
        }

        val handler = workerHandler
        if (handler == null) {
            EngineRuntime.endOperation(opId)
            stopSelf(startId)
            return START_NOT_STICKY
        }

        when (action) {
            ACTION_START -> {
                handler.post {
                    try {
                        cancelPendingLinkErrorRetryOnWorker()
                        linkErrorRetryConsumed = false
                        ensureEngineCreatedOnWorker()
                        refreshStatusOnWorker()
                        refreshLogOnWorker(DEFAULT_LOG_LINES)
                        ensureTickLoopRunningOnWorker()
                        ensureLinkRefreshLoopRunningOnWorker()
                    } finally {
                        EngineRuntime.endOperation(opId)
                    }
                }
            }

            ACTION_RELOAD -> {
                handler.post {
                    try {
                        cancelPendingLinkErrorRetryOnWorker()
                        linkErrorRetryConsumed = false
                        lastCommandAction = null
                        recreateEngineOnWorker()
                        refreshStatusOnWorker()
                        refreshLogOnWorker(DEFAULT_LOG_LINES)
                        ensureTickLoopRunningOnWorker()
                        ensureLinkRefreshLoopRunningOnWorker()
                        if (engineHandle != 0L) {
                            EngineRuntime.recordEvent("配置已保存并重新加载引擎")
                        } else {
                            EngineRuntime.recordEvent("配置已保存，但重新加载引擎失败")
                        }
                    } finally {
                        EngineRuntime.endOperation(opId)
                    }
                }
            }

            ACTION_CONNECT -> {
                handler.post {
                    try {
                        cancelPendingLinkErrorRetryOnWorker()
                        linkErrorRetryConsumed = false
                        lastCommandAction = ACTION_CONNECT
                        executeConnectOnWorker(isRetry = false)
                    } finally {
                        EngineRuntime.endOperation(opId)
                    }
                }
            }

            ACTION_DISCONNECT -> {
                handler.post {
                    try {
                        cancelPendingLinkErrorRetryOnWorker()
                        linkErrorRetryConsumed = false
                        lastCommandAction = null
                        val handle = engineHandle
                        if (handle != 0L) {
                            safeNativeCall("disconnect") {
                                NativeClient.disconnect(handle)
                            }
                            safeNativeCall("tick") {
                                NativeClient.tick(handle)
                            }
                            refreshStatusOnWorker()
                            refreshLogOnWorker(DEFAULT_LOG_LINES)
                            EngineRuntime.recordEvent("已发送断开注销指令")
                        } else {
                            EngineRuntime.recordEvent("引擎尚未启动，无需断开")
                        }
                    } finally {
                        EngineRuntime.endOperation(opId)
                    }
                }
            }

            ACTION_REAUTH -> {
                handler.post {
                    try {
                        cancelPendingLinkErrorRetryOnWorker()
                        linkErrorRetryConsumed = false
                        lastCommandAction = ACTION_REAUTH
                        executeReauthOnWorker(isRetry = false)
                    } finally {
                        EngineRuntime.endOperation(opId)
                    }
                }
            }

            ACTION_FORCE_LOGOUT -> {
                handler.post {
                    try {
                        cancelPendingLinkErrorRetryOnWorker()
                        linkErrorRetryConsumed = false
                        lastCommandAction = ACTION_FORCE_LOGOUT
                        executeForceLogoutOnWorker(isRetry = false)
                    } finally {
                        EngineRuntime.endOperation(opId)
                    }
                }
            }

            ACTION_STOP -> {
                stopping = true
                handler.removeCallbacks(tickRunnable)
                handler.removeCallbacks(linkRefreshRunnable)
                handler.removeCallbacks(linkErrorRetryRunnable)
                tickScheduled = false
                linkRefreshScheduled = false
                pendingRetryAction = null
                handler.post {
                    try {
                        shutdownEngineOnWorker(disconnectFirst = true)
                        EngineRuntime.updateStatusJson("")
                        EngineRuntime.recordEvent("认证服务已停止")
                    } finally {
                        EngineRuntime.endOperation(opId)
                        stopSelf()
                    }
                }
                return START_NOT_STICKY
            }

            else -> {
                EngineRuntime.endOperation(opId)
            }
        }

        return START_STICKY
    }

    override fun onTimeout(startId: Int, fgsType: Int) {
        Log.w(TAG, "Foreground service timeout reached (fgsType=$fgsType); shutting down cleanly")
        stopping = true
        val handler = workerHandler
        handler?.removeCallbacks(tickRunnable)
        handler?.removeCallbacks(linkRefreshRunnable)
        handler?.removeCallbacks(linkErrorRetryRunnable)
        tickScheduled = false
        linkRefreshScheduled = false
        pendingRetryAction = null
        handler?.post {
            shutdownEngineOnWorker(disconnectFirst = true)
            stopSelf(startId)
        } ?: stopSelf(startId)
    }

    override fun onDestroy() {
        stopping = true
        RoamMonitor.stop()
        unregisterNetworkCallback()
        val handler = workerHandler
        val thread = workerThread
        workerHandler = null
        workerThread = null

        if (handler != null && thread != null) {
            handler.removeCallbacks(tickRunnable)
            handler.removeCallbacks(linkRefreshRunnable)
            handler.removeCallbacks(linkErrorRetryRunnable)
            tickScheduled = false
            linkRefreshScheduled = false
            pendingRetryAction = null
            val latch = java.util.concurrent.CountDownLatch(1)
            val posted = handler.post {
                try {
                    shutdownEngineOnWorker(disconnectFirst = true)
                } finally {
                    latch.countDown()
                }
            }
            if (posted) {
                try {
                    latch.await(SHUTDOWN_WAIT_MS, java.util.concurrent.TimeUnit.MILLISECONDS)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                }
            }
            thread.quitSafely()
        }

        wakeLock?.let {
            try {
                if (it.isHeld) it.release()
            } catch (_: RuntimeException) {
            }
        }
        wakeLock = null

        stopForeground(STOP_FOREGROUND_REMOVE)
        EngineRuntime.detachService(this)
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    fun requestStatusRefresh() {
        val handler = workerHandler ?: return
        if (stopping) return
        if (!statusRefreshQueued.compareAndSet(false, true)) return
        handler.post {
            statusRefreshQueued.set(false)
            if (!stopping) {
                refreshStatusOnWorker()
            }
        }
    }

    fun requestLogRefresh(lines: Int = DEFAULT_LOG_LINES) {
        val handler = workerHandler ?: return
        if (stopping) return
        if (!logRefreshQueued.compareAndSet(false, true)) return
        handler.post {
            logRefreshQueued.set(false)
            if (!stopping) {
                refreshLogOnWorker(lines)
            }
        }
    }

    private fun ensureEngineCreatedOnWorker(): Long {
        if (engineHandle != 0L) return engineHandle
        if (!NativeClient.isLoaded()) return 0L

        val config = ConfigStore.ensureInitialized(this)
        val configPath = ConfigStore.configFile(this).absolutePath
        val logDir = ConfigStore.logsDir(this).absolutePath

        refreshLinkInfoOnWorker(force = true, reason = "engine-create")

        val created = safeNativeCall("create") {
            NativeClient.create(configPath, logDir, AppConfig.DEFAULT_PROBE_URL)
        } ?: 0L

        if (created == 0L) {
            if (EngineRuntime.nativeError == null) {
                EngineRuntime.nativeError = "NativeClient.create 返回 0，请检查配置与日志"
            }
            updateNotification("引擎初始化失败")
            return 0L
        }

        engineHandle = created
        lastObservedEngineHandle = created
        lastObservedEngineLogs = emptyList()
        lastObservedStatus = null
        EngineRuntime.nativeError = null
        if (config.enabled && lastCommandAction == null) {
            lastCommandAction = ACTION_CONNECT
        }
        if (config.enabled) {
            RoamMonitor.note("AUTH", "connect requested (auto-start)")
        }
        return created
    }

    private fun executeConnectOnWorker(isRetry: Boolean) {
        val handle = ensureEngineCreatedOnWorker()
        if (handle == 0L) return
        RoamMonitor.note("AUTH", if (isRetry) "connect requested (retry)" else "connect requested")
        refreshLinkInfoOnWorker(reason = if (isRetry) "retry-connect" else "pre-connect")
        safeNativeCall("connect") {
            NativeClient.connect(handle)
        }
        safeNativeCall("tick") {
            NativeClient.tick(handle)
        }
        refreshStatusOnWorker()
        refreshLogOnWorker(DEFAULT_LOG_LINES)
        ensureTickLoopRunningOnWorker()
        ensureLinkRefreshLoopRunningOnWorker()
        EngineRuntime.recordEvent(if (isRetry) "链路刷新后已自动重试连接" else "已发送连接指令")
    }

    private fun executeReauthOnWorker(isRetry: Boolean) {
        val handle = ensureEngineCreatedOnWorker()
        if (handle == 0L) return
        RoamMonitor.note("AUTH", if (isRetry) "reauth requested (retry)" else "reauth requested")
        refreshLinkInfoOnWorker(reason = if (isRetry) "retry-reauth" else "pre-reauth")
        safeNativeCall("reauth") {
            NativeClient.reauth(handle)
        }
        safeNativeCall("tick") {
            NativeClient.tick(handle)
        }
        refreshStatusOnWorker()
        refreshLogOnWorker(DEFAULT_LOG_LINES)
        ensureTickLoopRunningOnWorker()
        ensureLinkRefreshLoopRunningOnWorker()
        EngineRuntime.recordEvent(if (isRetry) "链路刷新后已自动重试强制重认证" else "已发送强制重认证指令")
    }

    private fun executeForceLogoutOnWorker(isRetry: Boolean) {
        val handle = ensureEngineCreatedOnWorker()
        if (handle == 0L) return
        refreshLinkInfoOnWorker(reason = if (isRetry) "retry-force-logout" else "pre-force-logout")
        val resultJson = safeNativeCall("forceLogout") {
            NativeClient.forceLogout(handle)
        }
        val parsed = ForceLogoutResult.fromJson(resultJson)
        RoamMonitor.note("AUTH", "force_logout ok=${parsed.ok} cleaned=${parsed.cleaned}")
        val summary = buildString {
            append(if (parsed.ok) "强制注销完成" else "强制注销失败")
            if (parsed.cleaned) append("（已清理残留会话）")
            if (parsed.message.isNotEmpty()) {
                append("：")
                append(parsed.message)
            }
        }
        refreshStatusOnWorker()
        refreshLogOnWorker(DEFAULT_LOG_LINES)
        ensureTickLoopRunningOnWorker()
        ensureLinkRefreshLoopRunningOnWorker()
        EngineRuntime.recordEvent(summary)
    }

    private fun registerNetworkCallback() {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        val handler = workerHandler ?: return
        try {
            val request = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .removeCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .build()
            cm.registerNetworkCallback(request, networkCallback, handler)
            networkCallbackRegistered = true
        } catch (e: Exception) {
            Log.w(TAG, "Unable to register network callback", e)
        }
    }

    private fun unregisterNetworkCallback() {
        if (!networkCallbackRegistered) return
        networkCallbackRegistered = false
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        try {
            cm.unregisterNetworkCallback(networkCallback)
        } catch (e: Exception) {
            Log.w(TAG, "Unable to unregister network callback", e)
        }
    }

    private fun refreshLinkInfoOnWorker(
        network: Network? = null,
        linkProperties: LinkProperties? = null,
        networkCapabilities: NetworkCapabilities? = null,
        excludedNetwork: Network? = null,
        force: Boolean = false,
        reason: String = "refresh",
    ) {
        val preferLocalMac = ConfigStore.isMacPreferLocal(this)
        val info = LinkInfoProvider.collect(
            context = this,
            network = network,
            linkProperties = linkProperties,
            preferLocalMac = preferLocalMac,
            networkCapabilities = networkCapabilities,
            excludedNetwork = excludedNetwork,
        )
        applyLinkInfoOnWorker(
            info = info,
            preferLocalMac = preferLocalMac,
            force = force,
            reason = reason,
        )
    }

    private fun applyLinkInfoOnWorker(
        info: LinkInfo,
        preferLocalMac: Boolean,
        force: Boolean,
        reason: String,
    ) {
        val effectiveMac = if (preferLocalMac) info.mac else ""
        if (!preferLocalMac) {
            EngineRuntime.clearRootMissingHint()
        } else if (info.ifname.isNotEmpty() && effectiveMac.isEmpty()) {
            EngineRuntime.notifyRootMissingOnce()
        } else if (effectiveMac.isNotEmpty()) {
            EngineRuntime.clearRootMissingHint()
        }

        val current = PushedLinkInfo(
            ipv4 = info.ipv4,
            gateway = info.gateway,
            mac = effectiveMac,
            ifindex = info.ifindex,
            ifname = info.ifname,
        )
        val nowElapsed = SystemClock.elapsedRealtime()
        val prev = lastPushedLinkInfo
        val changed = prev != current
        val withinSkipWindow = prev != null &&
            (nowElapsed - lastLinkRefreshElapsedMs) in 0L until LINK_REFRESH_SKIP_WINDOW_MS
        if (!force && !changed && withinSkipWindow) {
            return
        }

        if (changed || force) {
            LinkInfoProvider.logLinkInfo(info.copy(mac = effectiveMac), reason)
        }
        if (!NativeClient.isLoaded()) return

        val ok = safeNativeCall("setLinkInfo") {
            NativeClient.setLinkInfo(info.ipv4, info.gateway, effectiveMac, info.ifindex, info.ifname)
            true
        } == true
        if (ok) {
            lastPushedLinkInfo = current
            lastLinkRefreshElapsedMs = nowElapsed
        }
    }

    private fun cancelPendingLinkErrorRetryOnWorker() {
        pendingRetryAction = null
        workerHandler?.removeCallbacks(linkErrorRetryRunnable)
    }

    private fun handleLinkOrInterfaceErrorIfNeeded(status: StatusSnapshot) {
        if (stopping || engineHandle == 0L) return

        if (status.authenticated || status.state == "online") {
            linkErrorRetryConsumed = false
            cancelPendingLinkErrorRetryOnWorker()
            return
        }

        val message = status.message
        if (!isLinkOrInterfaceError(message)) return
        if (linkErrorRetryConsumed || pendingRetryAction != null) return

        linkErrorRetryConsumed = true
        val retryAction = resolveRetryAction(status)
        val retryNote = if (retryAction != null) {
            " and scheduling $retryAction retry in ${LINK_ERROR_RETRY_DELAY_MS}ms"
        } else {
            ""
        }
        Log.w(
            LinkInfoProvider.LOG_TAG,
            "Engine status reported link/interface error: $message; forcing link refresh$retryNote"
        )

        refreshLinkInfoOnWorker(force = true, reason = "link-error")

        if (retryAction != null) {
            pendingRetryAction = retryAction
            workerHandler?.removeCallbacks(linkErrorRetryRunnable)
            workerHandler?.postDelayed(linkErrorRetryRunnable, LINK_ERROR_RETRY_DELAY_MS)
        }
    }

    private fun resolveRetryAction(status: StatusSnapshot): String? {
        val last = lastCommandAction
        if (last == ACTION_CONNECT || last == ACTION_REAUTH || last == ACTION_FORCE_LOGOUT) {
            return last
        }
        if (status.forceLogoutPending) {
            return ACTION_FORCE_LOGOUT
        }
        if (status.state == "probing" || status.state == "retry") {
            return ACTION_CONNECT
        }
        return null
    }

    private fun recreateEngineOnWorker() {
        val wasAuthenticated = EngineRuntime.latestStatus.authenticated
        shutdownEngineOnWorker(disconnectFirst = wasAuthenticated)
        ensureEngineCreatedOnWorker()
    }

    private fun shutdownEngineOnWorker(disconnectFirst: Boolean) {
        val handle = engineHandle
        if (handle == 0L) return
        engineHandle = 0L
        lastObservedEngineHandle = 0L
        lastObservedEngineLogs = emptyList()
        lastObservedStatus = null
        if (disconnectFirst) {
            safeNativeCall("disconnect") {
                NativeClient.disconnect(handle)
            }
            safeNativeCall("tick") {
                NativeClient.tick(handle)
            }
        }
        safeNativeCall("destroy") {
            NativeClient.destroy(handle)
        }
    }

    private fun ensureTickLoopRunningOnWorker() {
        val handler = workerHandler ?: return
        if (stopping || tickScheduled || engineHandle == 0L) return
        tickScheduled = true
        handler.postDelayed(tickRunnable, TICK_INTERVAL_MS)
    }

    private fun ensureLinkRefreshLoopRunningOnWorker() {
        val handler = workerHandler ?: return
        if (stopping || linkRefreshScheduled) return
        linkRefreshScheduled = true
        handler.postDelayed(linkRefreshRunnable, LINK_REFRESH_INTERVAL_MS)
    }

    private fun refreshStatusOnWorker() {
        val handle = engineHandle
        if (handle == 0L) return
        val json = safeNativeCall("statusJson") {
            NativeClient.statusJson(handle)
        }
        if (json != null) {
            EngineRuntime.updateStatusJson(json)
            val status = EngineRuntime.latestStatus
            observeAuthEventsOnWorker(handle, status)
            val text = status.notificationText(serviceRunning = true)
            updateNotification(text)
            handleLinkOrInterfaceErrorIfNeeded(status)
        }
    }

    private fun observeAuthEventsOnWorker(handle: Long, status: StatusSnapshot) {
        try {
            if (handle != lastObservedEngineHandle) {
                lastObservedEngineHandle = handle
                lastObservedEngineLogs = emptyList()
                lastObservedStatus = null
            }

            val rawLogs = safeNativeCall("logTail") {
                NativeClient.logTail(handle, DEFAULT_LOG_LINES)
            }
            val currentLines = if (rawLogs.isNullOrEmpty()) {
                emptyList()
            } else {
                rawLogs.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.toList()
            }
            val newLines = extractNewLogLines(lastObservedEngineLogs, currentLines)
            lastObservedEngineLogs = currentLines

            var sawProbe = false
            var sawAuthOk = false
            var sawSessionRestored = false
            var sawManualNote = false

            for (line in newLines) {
                when {
                    line == "取票成功" -> {
                        RoamMonitor.note("AUTH", "ticket ok")
                    }
                    line.startsWith("认证成功") -> {
                        sawAuthOk = true
                        val portalMatch = PORTAL_HOST_PORT_REGEX.find(line)?.groupValues?.getOrNull(1)
                        val detail = if (!portalMatch.isNullOrEmpty()) "auth ok portal=$portalMatch" else "auth ok"
                        RoamMonitor.note("AUTH", detail)
                    }
                    line.startsWith("认证失败") -> {
                        val code = ERROR_CODE_REGEX.find(line)?.groupValues?.getOrNull(1) ?: "unknown"
                        when {
                            line.contains("取票") -> {
                                RoamMonitor.note("AUTH", "ticket fail Error-Code=$code")
                            }
                            line.contains("RN 注册") -> {
                                RoamMonitor.note("AUTH", "auth fail stage=rn Error-Code=$code")
                            }
                            line.contains("门户认证") -> {
                                RoamMonitor.note("AUTH", "auth fail stage=portal Error-Code=$code")
                            }
                            line.contains("会话参数无效") -> {
                                RoamMonitor.note("AUTH", "auth fail stage=invalid_session Error-Code=$code")
                            }
                            line.contains("会话清理记录") -> {
                                RoamMonitor.note("AUTH", "auth fail stage=session_store Error-Code=$code")
                            }
                            else -> {
                                RoamMonitor.note("AUTH", "auth fail Error-Code=$code")
                            }
                        }
                    }
                    line == "互联网可用" -> {
                        sawProbe = true
                        RoamMonitor.note("AUTH", "probe result: open")
                    }
                    line == "需要认证" -> {
                        sawProbe = true
                        RoamMonitor.note("AUTH", "probe result: captive")
                    }
                    line.startsWith("域名探测超时") -> {
                        sawProbe = true
                        RoamMonitor.note("AUTH", "probe result: dns_timeout_ip_fallback")
                    }
                    line.startsWith("探测超时") || (line.startsWith("探测连续") && line.contains("超时")) -> {
                        sawProbe = true
                        RoamMonitor.note("AUTH", "probe result: timeout")
                    }
                    line.startsWith("探测失败") || (line.startsWith("探测连续") && line.contains("失败")) -> {
                        sawProbe = true
                        RoamMonitor.note("AUTH", "probe result: failed")
                    }
                    line.startsWith("心跳失败") -> {
                        val io = REPLY_IO_REGEX.find(line)?.groupValues?.getOrNull(1) ?: "unknown"
                        val http = HTTP_STATUS_REGEX.find(line)?.groupValues?.getOrNull(1) ?: "unknown"
                        val code = ERROR_CODE_REGEX.find(line)?.groupValues?.getOrNull(1) ?: "unknown"
                        RoamMonitor.note("AUTH", "keep fail io=$io http=$http Error-Code=$code")
                    }
                    line.startsWith("会话已失效") -> {
                        val io = REPLY_IO_REGEX.find(line)?.groupValues?.getOrNull(1) ?: "unknown"
                        val http = HTTP_STATUS_REGEX.find(line)?.groupValues?.getOrNull(1) ?: "unknown"
                        val code = ERROR_CODE_REGEX.find(line)?.groupValues?.getOrNull(1) ?: "unknown"
                        RoamMonitor.note("AUTH", "state fail (session expired) io=$io http=$http Error-Code=$code")
                    }
                    line.startsWith("自动恢复开始") -> {
                        RoamMonitor.note("AUTH", "state fail: auto-recovery triggered")
                    }
                    line.startsWith("自动恢复成功") -> {
                        sawSessionRestored = true
                        val detail = if (line.contains("互联网可用")) {
                            "session restored (internet open)"
                        } else {
                            "session restored (auto-recovery)"
                        }
                        RoamMonitor.note("AUTH", detail)
                    }
                    line.contains("恢复会话") || line.contains("会话已恢复") -> {
                        sawSessionRestored = true
                        RoamMonitor.note("AUTH", "session restored")
                    }
                    line.startsWith("残留会话无法自动注销") -> {
                        RoamMonitor.note("AUTH", "session restore skipped (stale session)")
                    }
                    line.startsWith("认证重试已用尽") -> {
                        sawManualNote = true
                        RoamMonitor.note("AUTH", "manual state (retries exhausted)")
                    }
                    line.startsWith("自动恢复放弃") -> {
                        sawManualNote = true
                        RoamMonitor.note("AUTH", "manual state (auto-recovery abandoned)")
                    }
                }
            }

            val prev = lastObservedStatus
            lastObservedStatus = status

            if (!sawProbe && prev != null &&
                (prev.probe != status.probe || prev.internet != status.internet) &&
                status.probe.isNotEmpty() && status.probe != "stale"
            ) {
                val oldInternet = prev.internet.ifEmpty { "unknown" }
                val newInternet = status.internet.ifEmpty { "unknown" }
                val oldProbe = prev.probe.ifEmpty { "stale" }
                RoamMonitor.note(
                    "AUTH",
                    "probe result: internet=$oldInternet->$newInternet probe=$oldProbe->${status.probe}"
                )
            }

            if (status.state == "manual" && prev?.state != "manual" && !sawManualNote) {
                val prevState = prev?.state?.ifEmpty { "<none>" } ?: "<none>"
                RoamMonitor.note("AUTH", "manual state ($prevState -> manual)")
            }

            if (!sawAuthOk && !sawSessionRestored && prev != null && !prev.authenticated && status.authenticated) {
                RoamMonitor.note("AUTH", "session restored (online sessionSeconds=${status.sessionSeconds})")
            }
        } catch (_: Throwable) {
        }
    }

    private fun refreshLogOnWorker(lines: Int) {
        val handle = engineHandle
        if (handle == 0L) {
            EngineRuntime.updateLogTail(ConfigStore.readLogFileTail(this, lines))
            return
        }
        val logs = safeNativeCall("logTail") {
            NativeClient.logTail(handle, lines)
        }
        if (logs != null) {
            EngineRuntime.updateLogTail(logs)
        }
    }

    private inline fun <T> safeNativeCall(op: String, block: () -> T): T? {
        return try {
            block()
        } catch (e: LinkageError) {
            val msg = "JNI 调用 $op 失败：${e.message ?: e.javaClass.simpleName}"
            Log.e(TAG, msg, e)
            EngineRuntime.nativeError = msg
            EngineRuntime.recordEvent(msg)
            updateNotification(msg)
            null
        } catch (e: Throwable) {
            val msg = "引擎操作 $op 异常：${e.message ?: e.javaClass.simpleName}"
            Log.e(TAG, msg, e)
            EngineRuntime.recordEvent(msg)
            null
        }
    }

    private fun ensureNotificationChannel() {
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        val existing = manager.getNotificationChannel(CHANNEL_ID)
        if (existing != null) return
        val channel = NotificationChannel(
            CHANNEL_ID,
            "校园网认证状态",
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = "显示湖南电信校园网认证服务运行状态"
            setShowBadge(false)
        }
        manager.createNotificationChannel(channel)
    }

    private fun buildNotification(statusText: String): Notification {
        val launchIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pendingIntent = PendingIntent.getActivity(
            this,
            0,
            launchIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(statusText)
            .setStyle(Notification.BigTextStyle().bigText(statusText))
            .setSmallIcon(R.drawable.ic_stat_netauth)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(pendingIntent)
            .build()
    }

    private fun enterForeground(statusText: String) {
        lastNotificationText = statusText
        val notification = buildNotification(statusText)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun updateNotification(statusText: String) {
        if (statusText == lastNotificationText) return
        lastNotificationText = statusText
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        try {
            manager.notify(NOTIFICATION_ID, buildNotification(statusText))
        } catch (e: SecurityException) {
            Log.w(TAG, "Unable to update notification", e)
        }
    }

    companion object {
        private const val TAG = "ESNetauthService"
        private const val CHANNEL_ID = "esnetauth_status"
        private const val NOTIFICATION_ID = 1001
        private const val TICK_INTERVAL_MS = 1000L
        private const val LINK_REFRESH_INTERVAL_MS = 10_000L
        private const val LINK_REFRESH_SKIP_WINDOW_MS = 5_000L
        private const val LINK_ERROR_RETRY_DELAY_MS = 3_000L
        private const val DEFAULT_LOG_LINES = 200
        private const val SHUTDOWN_WAIT_MS = 3000L

        private val ERROR_CODE_REGEX = Regex("""Error-Code\s*[:=]?\s*(-?\d+)""", RegexOption.IGNORE_CASE)
        private val HTTP_STATUS_REGEX = Regex("""HTTP\s+(-?\d+)""", RegexOption.IGNORE_CASE)
        private val REPLY_IO_REGEX = Regex("""\b(received|timeout|failed)\b""", RegexOption.IGNORE_CASE)
        private val PORTAL_HOST_PORT_REGEX = Regex("""https?://([^/\s]+)""", RegexOption.IGNORE_CASE)

        internal fun extractNewLogLines(previous: List<String>, current: List<String>): List<String> {
            if (current.isEmpty()) return emptyList()
            if (previous.isEmpty()) return current
            val maxOverlap = minOf(previous.size, current.size)
            for (overlap in maxOverlap downTo 1) {
                var matched = true
                val prevStart = previous.size - overlap
                for (i in 0 until overlap) {
                    if (previous[prevStart + i] != current[i]) {
                        matched = false
                        break
                    }
                }
                if (matched) {
                    return if (overlap == current.size) emptyList() else current.subList(overlap, current.size)
                }
            }
            return current
        }

        internal fun isLinkOrInterfaceError(message: String): Boolean {
            val trimmed = message.trim()
            if (trimmed.isEmpty()) return false
            if (trimmed.startsWith("使用注入的网卡信息")) return false

            val lower = trimmed.lowercase(Locale.US)
            if (lower.contains("eaddrnotavail") ||
                lower.contains("address not available") ||
                trimmed.contains("未找到可用的校园网网卡") ||
                trimmed.contains("无法确认原网卡") ||
                trimmed.contains("源地址已失效")
            ) {
                return true
            }

            val mentionsLinkOrInterface = trimmed.contains("网卡") ||
                trimmed.contains("链路") ||
                trimmed.contains("接口") ||
                trimmed.contains("源地址") ||
                lower.contains("link") ||
                lower.contains("interface") ||
                lower.contains("ifindex")

            if (!mentionsLinkOrInterface) return false

            return trimmed.contains("失败") ||
                trimmed.contains("错误") ||
                trimmed.contains("异常") ||
                trimmed.contains("超时") ||
                trimmed.contains("无效") ||
                trimmed.contains("失效") ||
                trimmed.contains("缺失") ||
                trimmed.contains("无法") ||
                trimmed.contains("未找到") ||
                trimmed.contains("未获得") ||
                lower.contains("error") ||
                lower.contains("fail") ||
                lower.contains("invalid") ||
                lower.contains("stale") ||
                lower.contains("unavailable") ||
                lower.contains("missing") ||
                lower.contains("not found") ||
                lower.contains("cannot") ||
                lower.contains("unable") ||
                lower.contains("timeout")
        }

        const val ACTION_START = "com.esnetauth.hunan.action.START"
        const val ACTION_STOP = "com.esnetauth.hunan.action.STOP"
        const val ACTION_CONNECT = "com.esnetauth.hunan.action.CONNECT"
        const val ACTION_DISCONNECT = "com.esnetauth.hunan.action.DISCONNECT"
        const val ACTION_REAUTH = "com.esnetauth.hunan.action.REAUTH"
        const val ACTION_FORCE_LOGOUT = "com.esnetauth.hunan.action.FORCE_LOGOUT"
        const val ACTION_RELOAD = "com.esnetauth.hunan.action.RELOAD"

        private const val EXTRA_OP_ID = "extra_op_id"

        fun dispatchAction(
            context: Context,
            action: String,
            opLabel: String? = null,
        ): Boolean {
            val appCtx = context.applicationContext
            if (action == ACTION_STOP && !EngineRuntime.isServiceRunning) {
                EngineRuntime.recordEvent("认证服务未运行")
                return false
            }

            val opId = if (opLabel != null) EngineRuntime.beginOperation(opLabel) else 0L
            val intent = Intent(appCtx, ESNetauthService::class.java).apply {
                this.action = action
                if (opId != 0L) {
                    putExtra(EXTRA_OP_ID, opId)
                }
            }

            return try {
                if (action == ACTION_STOP) {
                    appCtx.startService(intent)
                } else {
                    appCtx.startForegroundService(intent)
                }
                true
            } catch (e: Exception) {
                Log.e(TAG, "Failed to dispatch service action $action", e)
                EngineRuntime.endOperation(opId)
                EngineRuntime.recordEvent("无法启动前台服务：${e.message ?: e.javaClass.simpleName}")
                false
            }
        }
    }
}
